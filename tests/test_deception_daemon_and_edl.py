"""Tests for continuous deception watcher daemon and firewall EDL feed export."""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from analyzer.deception_containment import MaliciousIpFeed
from analyzer.deception_pipeline import DualPathDeceptionPipeline
from dashboard.app import app
from scripts.run_deception_daemon import (
    DeceptionCursorStore,
    extract_deception_event,
    poll_once,
)


def test_extract_deception_event_filters_only_zero_fp_rules():
    assert extract_deception_event({"id": "1.1", "rule": {"id": "100102"}, "data": {"src_ip": "10.77.20.20"}}) is None
    assert extract_deception_event({"id": "1.2", "rule": {"id": "100143"}, "data": {"src_ip": "10.77.20.20"}}) == (
        "10.77.20.20",
        "100143",
        "1.2",
    )
    assert extract_deception_event({"id": "1.3", "rule": {"id": "100142"}, "data": {"srcip": "198.51.100.7"}}) == (
        "198.51.100.7",
        "100142",
        "1.3",
    )


def test_daemon_poll_once_deduplicates_and_updates_watchlist_and_edl(tmp_path: Path):
    now = datetime(2026, 12, 2, 0, 0, 0, tzinfo=UTC)
    watchlist = tmp_path / "watchlist.json"
    briefings = tmp_path / "briefings.json"
    cursor_path = tmp_path / "cursor.json"

    executed: list[str] = []

    def fake_exec(cmd: str) -> tuple[int, str]:
        executed.append(cmd)
        return 0, "ok"

    pipeline = DualPathDeceptionPipeline(
        watchlist,
        briefings,
        executor=fake_exec,
        ai_summarizer=lambda _p: None,
        clock=lambda: now,
    )
    cursor = DeceptionCursorStore(cursor_path)

    lines = [
        json.dumps({"id": "a-1", "rule": {"id": "100143"}, "data": {"src_ip": "198.51.100.44"}}),
        json.dumps({"id": "a-2", "rule": {"id": "100142"}, "data": {"src_ip": "10.77.30.20"}}),  # protected victim
        json.dumps({"id": "a-3", "rule": {"id": "100102"}, "data": {"src_ip": "198.51.100.99"}}),  # non-deception
    ]

    try:
        s1 = poll_once(lines=lines, pipeline=pipeline, cursor=cursor, ttl_seconds=120)
        assert s1 == {"processed": 2, "skipped_duplicates": 0}
        assert len(executed) == 1
        assert "198.51.100.44" in executed[0]

        # Re-polling the same lines must deduplicate both processed alerts
        s2 = poll_once(lines=lines, pipeline=pipeline, cursor=cursor, ttl_seconds=120)
        assert s2 == {"processed": 0, "skipped_duplicates": 2}
        pipeline.wait_slow_path(timeout=3.0)
    finally:
        pipeline.close()

    # EDL export must include active blocked attacker and exclude protected victim
    feed = MaliciousIpFeed(watchlist, clock=lambda: now + timedelta(seconds=30))
    edl = feed.export_edl_text()
    assert "198.51.100.44" in edl
    assert "10.77.30.20" not in edl
    assert "# Active-IPv4-Count: 1" in edl

    # After TTL expiry (120s), EDL must automatically drop the expired IP
    expired_feed = MaliciousIpFeed(watchlist, clock=lambda: now + timedelta(seconds=125))
    edl_expired = expired_feed.export_edl_text()
    assert "198.51.100.44" not in edl_expired
    assert "# Active-IPv4-Count: 0" in edl_expired


def test_console_deception_edl_endpoint():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    resp = client.get("/api/console/deception-feed.txt")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    assert "# Aegis SOC Deception Pre-Emptive Firewall Feed (EDL)" in resp.text
