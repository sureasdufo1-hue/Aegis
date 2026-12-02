#!/usr/bin/env python3
"""One-way read-only pull collector for Highpass Production SOC Command Center.

Pulls bounded Caddy structured JSON access logs, `nftables` EDL drop counters,
host CPU/RAM/Disk metrics, Docker container health, SSH audit events, and live
HTTPS `/api/health` + TLS certificate expiry into `runtime/highpass_prod_status.json`.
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

from analyzer.highpass_telemetry import (
    parse_auth_events,
    parse_docker_ps,
    parse_host_metrics,
    parse_nftables_edl_stats,
    probe_https_health,
    summarize_caddy_access_logs,
)
from analyzer.live_alerter import LiveAlertDispatcher, evaluate_highpass_alerts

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
        timeout=15,
        shell=False,
        check=False,
    )
    if res.returncode != 0 or len(res.stdout) > MAX_REMOTE_BYTES:
        return ""
    return res.stdout.decode("utf-8", errors="ignore")


def _split_sections(raw: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current = "ROOT"
    sections[current] = []
    for line in raw.splitlines():
        if line.startswith("===AEGIS_SEC:") and line.endswith("==="):
            current = line[13:-3]
            sections.setdefault(current, [])
        else:
            sections.setdefault(current, []).append(line)
    return {k: "\n".join(v) for k, v in sections.items()}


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
    parser.add_argument("--operator-ip", action="append", default=[], help="Operator IP to separate from external attack scoring")
    parser.add_argument("--status-file", type=Path, default=ROOT / "runtime" / "highpass_prod_status.json")
    parser.add_argument("--poll-seconds", type=float, default=30.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    if _REMOTE_PATH_RE.fullmatch(args.remote_log) is None or ".." in args.remote_log:
        raise ValueError("INVALID_REMOTE_PATH")
    if not 1 <= int(args.tail_lines) <= 2000:
        raise ValueError("INVALID_TAIL_LINES")

    host_ip = args.ssh_target.split("@", 1)[-1]
    operator_ips = tuple(args.operator_ip) if args.operator_ip else ("112.76.111.121",)
    alerter = LiveAlertDispatcher(
        config_path=ROOT / "runtime" / "alert_webhooks.json",
        state_path=ROOT / "runtime" / "alert_state.json",
        history_path=ROOT / "runtime" / "live_alert_history.jsonl",
    )

    bundle_cmd = (
        "echo '===AEGIS_SEC:HOST==='; "
        "echo LOAD=$(cat /proc/loadavg); "
        "free -m | awk '/^Mem:/ {print \"MEM=\"$2\" \"$3}'; "
        "df -BG / | awk 'NR==2 {print \"DISK=\"$5\" \"$4}'; "
        "echo UPTIME=$(uptime -p); "
        "echo '===AEGIS_SEC:DOCKER==='; "
        "docker ps --format '{{.Names}}\\t{{.Status}}' 2>/dev/null || true; "
        "echo '===AEGIS_SEC:NFT==='; "
        "sudo -n /usr/sbin/nft list table inet aegis_edl 2>/dev/null || true; "
        "echo '===AEGIS_SEC:AUDIT==='; "
        "journalctl -u ssh -n 8 --no-pager -o short-iso 2>/dev/null | grep -v '^--' || true; "
        "echo '===AEGIS_SEC:LOGS==='; "
        f"tail -n {int(args.tail_lines)} {args.remote_log} 2>/dev/null || true"
    )

    while True:
        raw_bundle = _run_ssh_readonly(
            args.ssh_target,
            bundle_cmd,
            ssh_port=args.ssh_port,
            ssh_key=args.ssh_key,
        )
        sec = _split_sections(raw_bundle)
        https_probe = probe_https_health(args.fqdn)
        host_metrics = parse_host_metrics(sec.get("HOST", ""))
        docker_status = parse_docker_ps(sec.get("DOCKER", ""))
        edl_stats = parse_nftables_edl_stats(sec.get("NFT", ""))
        host_audit = parse_auth_events(sec.get("AUDIT", ""))

        summary = summarize_caddy_access_logs(
            sec.get("LOGS", "").splitlines(),
            edl_stats=edl_stats,
            host_metrics=host_metrics,
            docker_status=docker_status,
            https_probe=https_probe,
            host_audit=host_audit,
            operator_ips=operator_ips,
            fqdn=args.fqdn,
            host_ip=host_ip,
            poll_seconds=args.poll_seconds,
        )
        _atomic_write_json(args.status_file, summary)
        alerter.dispatch(evaluate_highpass_alerts(summary))
        print(
            json.dumps(
                {
                    "service_up": https_probe["service_up"],
                    "latency_ms": https_probe["latency_ms"],
                    "tls_days": https_probe["tls_days_remaining"],
                    "containers": f"{docker_status['healthy_count']}/{docker_status['total_count']}",
                    "external_ips": summary["unique_ips"],
                    "suspicious_ext": summary["suspicious_total"],
                    "op_filtered": summary["operator_filtered_count"],
                    "risk_level": summary["risk_level"],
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
