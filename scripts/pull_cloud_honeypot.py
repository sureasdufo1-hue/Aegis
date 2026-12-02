#!/usr/bin/env python3
"""One-way read-only pull collector from an isolated Cloud Cowrie Honeypot VPS.

Reads bounded tail of `cowrie.json` (either from a local file or over read-only
SSH), scores and filters attacker IPs via `analyzer.cowrie_ingestor`, records
high-confidence attackers into `runtime/deception_watchlist.json` (and EDL feed),
and saves Slow-Path TI summaries into `runtime/deception_briefings.json`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from analyzer.cowrie_ingestor import DEFAULT_BLOCK_SCORE_THRESHOLD, aggregate_cowrie_events
from analyzer.deception_containment import DEFAULT_TTL_SECONDS, MaliciousIpFeed, WatchlistEntry
from analyzer.deception_pipeline import DualPathDeceptionPipeline, SlowPathBriefing
from scripts.run_deception_daemon import DeceptionCursorStore, read_jsonl_lines

MAX_REMOTE_BYTES = 512 * 1024
_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\Z")
_REMOTE_PATH_RE = re.compile(r"^/[A-Za-z0-9_./-]{1,200}\Z")


def pull_remote_cowrie_lines(
    ssh_target: str,
    remote_path: str,
    *,
    ssh_port: int = 22222,
    ssh_key: Path | None = None,
    tail_lines: int = 200,
) -> list[str]:
    if _SSH_TARGET_RE.fullmatch(ssh_target) is None:
        raise ValueError("INVALID_SSH_TARGET")
    if _REMOTE_PATH_RE.fullmatch(remote_path) is None or ".." in remote_path:
        raise ValueError("INVALID_REMOTE_PATH")
    if not 1 <= int(ssh_port) <= 65535 or not 1 <= int(tail_lines) <= 2000:
        raise ValueError("INVALID_SSH_OR_TAIL_BOUNDS")

    cmd = ["ssh", "-p", str(int(ssh_port))]
    if ssh_key is not None:
        key_path = Path(ssh_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise ValueError("INVALID_SSH_KEY")
        cmd.extend(["-i", str(key_path)])
    cmd.extend([
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        ssh_target,
        f"tail -n {int(tail_lines)} {remote_path}",
    ])
    res = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=10,
        shell=False,
        check=False,
    )
    if res.returncode != 0 or len(res.stdout) > MAX_REMOTE_BYTES:
        return []
    return res.stdout.decode("utf-8", errors="ignore").splitlines()


def ingest_cowrie_batch(
    lines: list[str],
    *,
    watchlist_path: Path,
    briefings_path: Path,
    cursor_path: Path,
    min_score: int = DEFAULT_BLOCK_SCORE_THRESHOLD,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    require_public_ip: bool = True,
    scanner_exclude_cidrs: tuple[str, ...] = (),
    promote_to_blocked_edl: bool = True,
    clock=None,
) -> dict[str, int]:
    now_fn = clock or (lambda: datetime.now(UTC))
    qualified, stats = aggregate_cowrie_events(
        lines,
        require_public_ip=require_public_ip,
        scanner_exclude_cidrs=scanner_exclude_cidrs,
        min_score=min_score,
    )
    cursor = DeceptionCursorStore(cursor_path)
    feed = MaliciousIpFeed(watchlist_path, clock=now_fn)
    pipeline = DualPathDeceptionPipeline(watchlist_path, briefings_path, clock=now_fn)
    recorded = 0
    skipped_dup = 0
    try:
        entries = feed.load()
        now = now_fn()
        for prof in qualified:
            dedup_key = "cowrie:" + hashlib.sha256(f"{prof.ip}|{prof.last_seen}|{prof.score}".encode()).hexdigest()[:16]
            if cursor.contains(dedup_key):
                skipped_dup += 1
                continue
            status = "BLOCKED" if promote_to_blocked_edl else "DRY_RUN"
            expires = now + timedelta(seconds=ttl_seconds)
            entry = WatchlistEntry(
                ip=prof.ip,
                trigger_rule_id="100143",
                manager_alert_id=dedup_key,
                first_seen_utc=now.isoformat(),
                expires_at_utc=expires.isoformat(),
                ttl_seconds=ttl_seconds,
                status=status,
                nft_command=f"nft add element inet aegis_deception blocked_ips {{ {prof.ip} timeout {ttl_seconds}s }}",
                rationale=prof.to_summary(),
            )
            entries.append(asdict(entry))
            briefing = SlowPathBriefing(
                job_id=f"sp-{dedup_key}",
                ip=prof.ip,
                trigger_rule_id="100143",
                manager_alert_id=dedup_key,
                containment_status=status,
                ttl_seconds=ttl_seconds,
                mitre_technique=" / ".join(prof.mitre_techniques[:3]) or "T1046",
                timeline_summary=prof.to_summary(),
                recommendation="CLOUD_HONEYPOT_EDL_FEED: 클라우드 격리 허니팟에서 실측된 야생 공격자 IP — 방화벽 EDL 선제 차단 피드 반영",
                ai_mode="CLOUD_COWRIE_TI",
                fast_path_ms=0.0,
                slow_path_ms=0.0,
                created_at_utc=now.isoformat(),
            )
            pipeline._save_briefing(briefing)
            cursor.add(dedup_key)
            recorded += 1
        if recorded > 0:
            feed.save(entries)
            cursor.save()
    finally:
        pipeline.close()
    return {
        **stats,
        "qualified_attackers": len(qualified),
        "recorded": recorded,
        "skipped_duplicates": skipped_dup,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--source-file", type=Path, help="Local cowrie.json path")
    src.add_argument("--ssh-vps", type=str, help="Read-only SSH target (readonly@vps_ip)")
    parser.add_argument("--ssh-port", type=int, default=22222)
    parser.add_argument("--ssh-key", type=Path, default=None, help="Optional SSH private key path")
    parser.add_argument("--remote-path", type=str, default="/opt/aegis-honeypot/logs/cowrie/cowrie.json")
    parser.add_argument("--watchlist", type=Path, default=ROOT / "runtime" / "deception_watchlist.json")
    parser.add_argument("--briefings", type=Path, default=ROOT / "runtime" / "deception_briefings.json")
    parser.add_argument("--cursor", type=Path, default=ROOT / "runtime" / "cloud_cowrie_cursor.json")
    parser.add_argument("--min-score", type=int, default=DEFAULT_BLOCK_SCORE_THRESHOLD)
    parser.add_argument("--ttl-seconds", type=int, default=3600)
    parser.add_argument("--exclude-scanner-cidr", action="append", default=[])
    parser.add_argument("--poll-seconds", type=float, default=60.0)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    while True:
        lines = (
            read_jsonl_lines(args.source_file, max_bytes=MAX_REMOTE_BYTES)
            if args.source_file is not None
            else pull_remote_cowrie_lines(args.ssh_vps, args.remote_path, ssh_port=args.ssh_port, ssh_key=args.ssh_key)
        )
        result = ingest_cowrie_batch(
            lines,
            watchlist_path=args.watchlist,
            briefings_path=args.briefings,
            cursor_path=args.cursor,
            min_score=args.min_score,
            ttl_seconds=args.ttl_seconds,
            scanner_exclude_cidrs=tuple(args.exclude_scanner_cidr),
        )
        print(json.dumps(result, ensure_ascii=False), flush=True)
        if args.once:
            break
        time.sleep(max(5.0, args.poll_seconds))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
