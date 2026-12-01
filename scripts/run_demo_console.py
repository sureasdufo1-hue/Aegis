#!/usr/bin/env python3
"""One-click read-only local demo launcher for Aegis SOC Console.

Starts the loopback SOC console (127.0.0.1:8878) using only repository-bundled
measured evidence and sanitized security-audit demo snapshots — no 4VM lab,
Docker stack, Ollama server, or private operator credentials required.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "localhost"])
    parser.add_argument("--port", type=int, default=8878)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("--port must be between 1024 and 65535")

    os.environ["LLM_PROVIDER"] = ""
    import uvicorn

    from dashboard.app import app

    print(
        f"[Aegis SOC Demo] Starting read-only loopback console at http://{args.host}:{args.port}/\n"
        f"  - Dashboard:           http://{args.host}:{args.port}/\n"
        f"  - CTEM Audit JSON:     http://{args.host}:{args.port}/api/console/security-audit\n"
        f"  - 3-State HTML Report: http://{args.host}:{args.port}/api/console/security-audit/report?format=html\n"
        f"  - Press Ctrl+C to stop.",
        flush=True,
    )
    uvicorn.run(app, host=args.host, port=args.port, lifespan="off", access_log=False, log_level="warning")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
