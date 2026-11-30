"""Ship final digest-only audit records into an existing Wazuh 4.14.7 queue.

No external listener, credentials, image pull or service startup. Docker access
is privileged local operator access. Wazuh/ES reception requires separate proof.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.ai.gateway.audit import GatewayAuditError
from analyzer.ai.gateway.siem import PROVENANCES, relay_once
from dashboard.audit import InspectionAuditLog

QUEUE_SENDER = '''import json,socket,sys
rows=json.load(sys.stdin)
assert type(rows) is list and 0<len(rows)<=64
sock=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM)
sock.settimeout(5)
try:
 sock.connect('/var/ossec/queue/sockets/queue')
 for row in rows:
  raw=json.dumps(row,separators=(',',':'),allow_nan=False).encode()
  assert len(raw)<=4096 and row['integration']=='aegis_gateway_audit_v1'
  message=b'1:ai-gateway-audit:'+raw
  assert sock.send(message)==len(message)
finally:
 sock.close()
print(len(rows))
'''


def main(argv=None, *, stop_event=None, ready_event=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path)
    parser.add_argument("--state", required=True, type=Path)
    parser.add_argument("--docker", required=True, type=Path)
    parser.add_argument("--manager-id", required=True)
    parser.add_argument("--provenance", choices=sorted(PROVENANCES), default="NOT_VERIFIED")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--follow-seconds", type=int, default=0)
    mode.add_argument("--follow", action="store_true", help="Follow until explicitly stopped")
    parser.add_argument("--quiet-idle", action="store_true")
    args = parser.parse_args(argv)
    try:
        if (not re.fullmatch(r"[a-f0-9]{64}", args.manager_id) or
                not 0 <= args.follow_seconds <= 28800 or
                any(not p.is_absolute() for p in (args.source, args.state, args.docker)) or
                not args.docker.is_file()):
            raise ValueError
        command = [str(args.docker), "--context", "desktop-linux"]

        def send(events):
            inspected = subprocess.run([*command, "inspect", "--format",
                "{{.Name}}|{{.Config.Image}}|{{.State.Running}}|{{.Id}}", args.manager_id],
                capture_output=True, timeout=10, check=True).stdout.decode().strip()
            if inspected != f"/soc-wazuh-manager|wazuh/wazuh-manager:4.14.7|true|{args.manager_id}":
                raise ValueError
            result = subprocess.run([*command, "exec", "-i", args.manager_id,
                "/var/ossec/framework/python/bin/python3", "-c", QUEUE_SENDER],
                input=json.dumps(events, allow_nan=False).encode(), capture_output=True, timeout=15, check=True)
            if result.stdout.strip() != str(len(events)).encode():
                raise ValueError

        # Existing OS-lock implementation checks plain paths and ancestors.
        lock = InspectionAuditLog(args.state)
        started, total, read_failures = time.monotonic(), 0, 0
        with lock._mutex, lock._locked(create=True):
            while True:
                if stop_event is not None and stop_event.is_set():
                    break
                try:
                    result = relay_once(args.source, args.state, send, provenance=args.provenance)
                    read_failures = 0
                    total += result["events_queued"]
                    if not args.quiet_idle or result["records_advanced"]:
                        print(json.dumps({**result, "total_events_queued": total}), flush=True)
                    if ready_event is not None:
                        ready_event.set()
                except GatewayAuditError:
                    # The writer uses a nonblocking OS lock. Temporary source
                    # unavailability is unknown, not a successful empty batch.
                    read_failures += 1
                    print(json.dumps({"status": "SOURCE_OR_CURSOR_UNAVAILABLE", "events_queued": None,
                                      "consecutive_failures": read_failures}), flush=True)
                    if not (args.follow or args.follow_seconds) or read_failures >= 3:
                        raise
                if not args.follow and (args.follow_seconds == 0 or time.monotonic() - started >= args.follow_seconds):
                    break
                delay = 2 if args.follow else min(2, max(0, args.follow_seconds - (time.monotonic() - started)))
                if stop_event is not None:
                    stop_event.wait(delay)
                else:
                    time.sleep(delay)
        return 2 if read_failures else 0
    except KeyboardInterrupt:
        return 130
    except Exception:  # noqa: BLE001 - Never expose raw input or native stderr.
        print("GATEWAY_AUDIT_RELAY_UNAVAILABLE", file=sys.stderr)
        return 2


@contextmanager
def running_relay(source, config, *, on_failure, worker=None):
    """One gateway-owned worker. Failure stops acceptance; shutdown joins it.

    This is an application lifetime, not OS boot registration or WORM storage.
    A forced host/process stop can leave a duplicate delivery for later resume.
    """
    worker = main if worker is None else worker
    stop, ready = threading.Event(), threading.Event()
    result = {"exit_code": None}
    args = ["--source", str(source), "--state", str(config["state"]),
            "--docker", str(config["docker"]), "--manager-id", config["manager_id"],
            "--provenance", config["provenance"], "--follow", "--quiet-idle"]

    def run():
        try:
            result["exit_code"] = worker(args, stop_event=stop, ready_event=ready)
        except Exception:  # noqa: BLE001 - Native/source details stay private.
            result["exit_code"] = 2
        finally:
            if not stop.is_set():
                result["exit_code"] = 2
                on_failure()

    thread = threading.Thread(target=run, name="gateway-audit-relay", daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 30
        while not ready.wait(0.1):
            if not thread.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError("GATEWAY_RELAY_START_UNAVAILABLE")
        if not thread.is_alive():
            raise RuntimeError("GATEWAY_RELAY_START_UNAVAILABLE")
        yield result
    finally:
        stop.set()
        thread.join(timeout=30)
        if thread.is_alive() or result["exit_code"] != 0:
            raise RuntimeError("GATEWAY_RELAY_STOP_UNVERIFIED")


if __name__ == "__main__":
    raise SystemExit(main())
