#!/usr/bin/env python3
"""CLI & daemon to synchronize Deception SOC EDL feed to soc-gateway nftables.

Safe by default: generates an atomic `runtime/edl_gateway_sync.nft` ruleset and
updates `runtime/edl_sync_status.json` with full protected-asset filtering.
Pass `--ssh-target user@10.77.10.1 --apply` to validate (`nft -c -f -`) and
atomically push to a live `soc-gateway` VM.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.edl_firewall_sync import DEFAULT_TABLE_NAME, sync_edl_to_gateway


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync Deception SOC EDL feed to soc-gateway nftables")
    parser.add_argument("--edl-url", help="HTTP URL of EDL feed (e.g. http://127.0.0.1:8878/api/console/deception-feed.txt)")
    parser.add_argument("--watchlist", default="runtime/deception_watchlist.json", help="Local watchlist JSON fallback")
    parser.add_argument("--nft-out", default="runtime/edl_gateway_sync.nft", help="Output atomic nftables file path")
    parser.add_argument("--status-out", default="runtime/edl_sync_status.json", help="Sync status JSON path")
    parser.add_argument("--ssh-target", help="soc-gateway SSH target (e.g. socadmin@10.77.10.1)")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--ssh-key", help="SSH private key for soc-gateway")
    parser.add_argument("--table-name", default=DEFAULT_TABLE_NAME, help="Isolated nftables table name")
    parser.add_argument("--apply", action="store_true", help="Push & atomically apply to soc-gateway over SSH")
    parser.add_argument("--poll-seconds", type=float, default=60.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    def _run_once() -> None:
        status = sync_edl_to_gateway(
            watchlist_path=Path(args.watchlist) if not args.edl_url else None,
            edl_url=args.edl_url,
            nft_output_path=Path(args.nft_out),
            status_path=Path(args.status_out),
            ssh_target=args.ssh_target,
            ssh_port=args.ssh_port,
            ssh_key=Path(args.ssh_key) if args.ssh_key else None,
            apply=args.apply,
            table_name=args.table_name,
        )
        print(json.dumps(status.to_dict(), ensure_ascii=False))

    if args.once:
        _run_once()
        return 0

    while True:
        try:
            _run_once()
        except Exception as exc:
            print(json.dumps({"error": str(exc)}), file=sys.stderr)
        time.sleep(max(5.0, args.poll_seconds))


if __name__ == "__main__":
    raise SystemExit(main())
