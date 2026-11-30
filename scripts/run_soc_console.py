"""Run the host console from an explicitly selected private configuration file."""
from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Start the loopback SOC console; model startup requires --model-config.")
    parser.add_argument("--config", required=True, type=Path, help="Absolute local JSON configuration path")
    parser.add_argument("--model-config", type=Path, help="Optional absolute private JSON for a CLI-owned fixed-model lifetime")
    parser.add_argument("--stop-file", type=Path, help="Optional absent absolute local stop signal; preserves graceful model cleanup")
    arguments = parser.parse_args(argv)
    if arguments.stop_file is not None and (not arguments.stop_file.is_absolute() or
            not arguments.stop_file.parent.is_dir() or arguments.stop_file.exists() or arguments.stop_file.is_symlink()):
        parser.error("stop-file requires an absolute absent path in an existing directory")
    from dashboard.bootstrap import ConsoleBootstrapError, configure_host_console

    try:
        application, status = configure_host_console(arguments.config)
    except ConsoleBootstrapError:
        print(json.dumps({"error": "HOST_CONSOLE_CONFIGURATION_INVALID"}), file=sys.stderr)
        return 2
    import uvicorn

    from dashboard.host_model import optional_host_model

    try:
        with optional_host_model(application, arguments.model_config):
            print(json.dumps(application.state.host_console_bootstrap, ensure_ascii=False), flush=True)
            try:
                if arguments.stop_file is None:
                    uvicorn.run(application, host="127.0.0.1", port=status["port"], lifespan="off",
                                access_log=False, log_level="warning")
                else:
                    server = uvicorn.Server(uvicorn.Config(application, host="127.0.0.1", port=status["port"], lifespan="off",
                        access_log=False, log_level="warning"))
                    finished = threading.Event()
                    def watch():
                        while not finished.wait(0.2):
                            if arguments.stop_file.exists() or arguments.stop_file.is_symlink():
                                server.should_exit = True
                                return
                    watcher = threading.Thread(target=watch, name="soc-console-stop", daemon=True)
                    watcher.start()
                    try:
                        server.run()
                    finally:
                        finished.set()
                        watcher.join(timeout=1)
            except KeyboardInterrupt:
                # Uvicorn re-raises SIGINT after its own graceful shutdown.
                # Leave the owned model context normally so cleanup is recorded.
                pass
    except Exception:  # noqa: BLE001 - CLI failures never print private native/configuration details.
        print(json.dumps({"error": "HOST_CONSOLE_SERVE_UNAVAILABLE"}), file=sys.stderr)
        return 2
    if application.state.host_console_bootstrap.get("model_status") == "CLEANUP_UNVERIFIED":
        print(json.dumps({"error": "HOST_OWNED_MODEL_CLEANUP_UNVERIFIED"}), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
