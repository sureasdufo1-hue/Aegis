#!/usr/bin/env python3
"""One-way read-only pull collector for Highpass Production Web Server telemetry.

Pulls bounded tail of Caddy structured JSON access logs and `nftables` EDL drop
counters from `vm-highpass-prod` over read-only SSH, and atomically writes
`runtime/highpass_prod_status.json` for live SOC Dashboard visualization.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.highpass_telemetry import parse_nftables_edl_stats, summarize_caddy_access_logs

MAX_REMOTE_BYTES = 512 * 1024
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\Z")
_REMOTE_PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,200}\Z")


def _run_ssh_readonly(
    ssh_target: str,
    remote_cmd: str,
    *,
    ssh_port: int = 22222,
    ssh_key: Path | None = None,
) -> str:
    if _SSH_TARGET_RE.fullmatch(ssh_target) is None:
        raise ValueError("INVALID_SSH_TARGET")
    if not 1 <= int(ssh_port) <= 65535:
        raise ValueError("INVALID_SSH_PORT")

    cmd = ["ssh", "-p", str(int(ssh_port))]
    if ssh_key is not None:
        key_path = Path(ssh_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise ValueError("INVALID_SSH_KEY")
        cmd.extend(["-i", str(key_path)])
    cmd.extend(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", ssh_target, remote_cmd])

    res = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=12,
        shell=False,
        check=False,
    )
    if res.returncode != 0 or len(res.stdout) > MAX_REMOTE_BYTES:
        return ""
    return res.stdout.decode("utf-8", errors="ignore")


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(tmp, path)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-target", required=True, help="e.g. hpadmin@20.222.125.133")
    parser.add_argument("--ssh-port", type=int, default=22222)
    parser.add_argument("--ssh-key", type=Path, default=None)
    parser.add_argument("--fqdn", default="aegis-highpass-soc.japaneast.cloudapp.azure.com")
    parser.add_argument("--remote-log", default="/opt/highpass/logs/edge_access.json")
    parser.add_argument("--tail-lines", type=int, default=300)
    parser.add_argument("--status-file", type=Path, default=ROOT / "runtime" / "highpass_prod_status.json")
    parser.add_argument("--poll-seconds", type=float, default=30.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    if _REMOTE_PATH_RE.fullmatch(args.remote_log) is None or ".." in args.remote_log:
        raise ValueError("INVALID_REMOTE_PATH")
    if not 1 <= int(args.tail_lines) <= 2000:
        raise ValueError("INVALID_TAIL_LINES")

    host_ip = args.ssh_target.split("@", 1)[-1]

    while True:
        log_text = _run_ssh_readonly(
            args.ssh_target,
            f"tail -n {int(args.tail_lines)} {args.remote_log}",
            ssh_port=args.ssh_port,
            ssh_key=args.ssh_key,
        )
        nft_text = _run_ssh_readonly(
            args.ssh_target,
            "sudo -n /usr/sbin/nft list table inet aegis_edl",
            ssh_port=args.ssh_port,
            ssh_key=args.ssh_key,
        )
        edl_stats = parse_nftables_edl_stats(nft_text)
        summary = summarize_caddy_access_logs(
            log_text.splitlines(),
            edl_stats=edl_stats,
            fqdn=args.fqdn,
            host_ip=host_ip,
            poll_seconds=args.poll_seconds,
        )
        _atomic_write_json(args.status_file, summary)
        print(
            json.dumps(
                {
                    "lines_analyzed": summary["lines_analyzed"],
                    "unique_ips": summary["unique_ips"],
                    "suspicious_total": summary["suspicious_total"],
                    "risk_level": summary["risk_level"],
                    "edl_blocked": edl_stats["blocked_ip_count"],
                    "edl_drop_packets": edl_stats["drop_packets"],
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        if args.once:
            break
        time.sleep(max(5.0, args.poll_seconds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
