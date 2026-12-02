#!/usr/bin/env python3
"""Continuous Wazuh Deception Watcher Daemon (Fast-Path Containment + Slow-Path AI).

Monitors Wazuh `alerts.json` (either a local JSONL file or the fixed
`soc-wazuh-manager` Docker container tail) for zero-FP deception alerts
(Wazuh rule 100141, 100142, 100143), deduplicates by `manager_alert_id`,
and drives `DualPathDeceptionPipeline` automatically.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections import deque
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.deception_containment import ALLOWED_AUTO_RULES, DEFAULT_TTL_SECONDS
from analyzer.deception_pipeline import DualPathDeceptionPipeline

MAX_SEEN_IDS = 500
MAX_TAIL_BYTES = 256 * 1024
_ALLOWED_MANAGER = "soc-wazuh-manager"
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\Z")


def extract_deception_event(record: dict) -> tuple[str, str, str] | None:
    """Return (src_ip, rule_id, manager_alert_id) if record is an eligible deception alert."""
    if not isinstance(record, dict):
        return None
    rule = record.get("rule")
    if not isinstance(rule, dict):
        return None
    rule_id = str(rule.get("id") or "").strip()
    if rule_id not in ALLOWED_AUTO_RULES:
        return None
    alert_id = str(record.get("id") or "").strip()
    if not alert_id:
        return None
    data = record.get("data")
    src_ip = ""
    if isinstance(data, dict):
        src_ip = str(data.get("src_ip") or data.get("srcip") or "").strip()
    if not src_ip:
        return None
    return src_ip, rule_id, alert_id


class DeceptionCursorStore:
    """Bounded persistent deduplication of processed Wazuh manager_alert_ids."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._seen: deque[str] = deque(maxlen=MAX_SEEN_IDS)
        self._seen_set: set[str] = set()
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            ids = data.get("seen_alert_ids", []) if isinstance(data, dict) else []
            for item in ids[-MAX_SEEN_IDS:]:
                val = str(item).strip()
                if val and val not in self._seen_set:
                    self._seen.append(val)
                    self._seen_set.add(val)
        except (ValueError, OSError):
            pass

    def contains(self, alert_id: str) -> bool:
        return alert_id in self._seen_set

    def add(self, alert_id: str) -> None:
        if alert_id in self._seen_set:
            return
        if len(self._seen) == self._seen.maxlen:
            evicted = self._seen.popleft()
            self._seen_set.discard(evicted)
        self._seen.append(alert_id)
        self._seen_set.add(alert_id)

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text(
            json.dumps({"schema_version": 1, "seen_alert_ids": list(self._seen)}, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp, self.path)


def read_jsonl_lines(path: Path, max_bytes: int = MAX_TAIL_BYTES) -> list[str]:
    if not path.exists() or path.is_symlink() or not path.is_file():
        return []
    size = path.stat().st_size
    with path.open("rb") as fh:
        if size > max_bytes:
            fh.seek(size - max_bytes)
            fh.readline()  # discard partial leading line
        raw = fh.read(max_bytes)
    return raw.decode("utf-8", errors="ignore").splitlines()


def read_docker_wazuh_alerts(docker_exe: Path, tail_lines: int = 80) -> list[str]:
    if not docker_exe.is_absolute() or docker_exe.is_symlink() or not docker_exe.is_file():
        raise ValueError("INVALID_DOCKER_EXECUTABLE")
    res = subprocess.run(
        [str(docker_exe), "exec", _ALLOWED_MANAGER, "tail", "-n", str(tail_lines), "/var/ossec/logs/alerts/alerts.json"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=5,
        shell=False,
        check=False,
    )
    if res.returncode != 0 or len(res.stdout) > MAX_TAIL_BYTES:
        return []
    return res.stdout.decode("utf-8", errors="ignore").splitlines()


def build_ssh_nft_executor(ssh_target: str) -> Callable[[str], tuple[int, str]]:
    if _SSH_TARGET_RE.fullmatch(ssh_target) is None:
        raise ValueError("INVALID_SSH_TARGET")

    def _exec(nft_cmd: str) -> tuple[int, str]:
        if not nft_cmd.startswith("nft add element inet aegis_deception blocked_ips { "):
            raise ValueError("UNEXPECTED_NFT_COMMAND")
        res = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", ssh_target, f"sudo {nft_cmd}"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=6,
            shell=False,
            check=False,
        )
        return res.returncode, res.stdout.decode("utf-8", errors="ignore").strip()

    return _exec


def poll_once(
    *,
    lines: list[str],
    pipeline: DualPathDeceptionPipeline,
    cursor: DeceptionCursorStore,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
) -> dict[str, int]:
    processed = 0
    skipped_dup = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        extracted = extract_deception_event(rec)
        if extracted is None:
            continue
        src_ip, rule_id, alert_id = extracted
        if cursor.contains(alert_id):
            skipped_dup += 1
            continue
        entry, _ = pipeline.handle_alert_fast_path(
            src_ip=src_ip,
            rule_id=rule_id,
            manager_alert_id=alert_id,
            ttl_seconds=ttl_seconds,
        )
        if entry is not None:
            cursor.add(alert_id)
            processed += 1
    if processed > 0:
        cursor.save()
    return {"processed": processed, "skipped_duplicates": skipped_dup}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src_group = parser.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--source-file", type=Path, help="Local Wazuh alerts.json path")
    src_group.add_argument("--docker", type=Path, help="Absolute docker.exe path to poll soc-wazuh-manager")
    parser.add_argument("--watchlist", type=Path, default=ROOT / "runtime" / "deception_watchlist.json")
    parser.add_argument("--briefings", type=Path, default=ROOT / "runtime" / "deception_briefings.json")
    parser.add_argument("--cursor", type=Path, default=ROOT / "runtime" / "deception_daemon_cursor.json")
    parser.add_argument("--ttl-seconds", type=int, default=DEFAULT_TTL_SECONDS)
    parser.add_argument("--poll-seconds", type=float, default=3.0)
    parser.add_argument("--once", action="store_true", help="Run a single poll cycle and exit")
    parser.add_argument("--stop-file", type=Path, help="Stop gracefully when this file appears")
    parser.add_argument("--ssh-gateway", type=str, default=None, help="Opt-in live nftables SSH target (user@host); omit for DRY_RUN")
    args = parser.parse_args(argv)

    executor = build_ssh_nft_executor(args.ssh_gateway) if args.ssh_gateway else None
    cursor = DeceptionCursorStore(args.cursor)
    pipeline = DualPathDeceptionPipeline(args.watchlist, args.briefings, executor=executor)
    try:
        while True:
            lines = (
                read_jsonl_lines(args.source_file)
                if args.source_file is not None
                else read_docker_wazuh_alerts(args.docker)
            )
            stats = poll_once(lines=lines, pipeline=pipeline, cursor=cursor, ttl_seconds=args.ttl_seconds)
            if stats["processed"] > 0 or args.once:
                print(json.dumps({"mode": "LIVE_SSH" if executor else "DRY_RUN", **stats}), flush=True)
            if args.once:
                pipeline.wait_slow_path(timeout=5.0)
                break
            if args.stop_file is not None and args.stop_file.exists():
                break
            time.sleep(max(0.5, args.poll_seconds))
    except KeyboardInterrupt:
        pass
    finally:
        pipeline.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
