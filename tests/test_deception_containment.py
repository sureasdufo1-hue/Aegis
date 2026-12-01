"""Unit tests for Bounded Autonomous Deception Containment & Malicious IP Feed."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from analyzer.deception_containment import (
    MaliciousIpFeed,
    build_nft_block_command,
    validate_containment_target,
)


def test_non_deception_rules_are_ignored_for_auto_block(tmp_path):
    feed = MaliciousIpFeed(tmp_path / "watchlist.json")
    assert feed.evaluate_and_record(src_ip="10.77.20.20", rule_id="100102", manager_alert_id="1.1") is None
    assert feed.evaluate_and_record(src_ip="10.77.20.20", rule_id="5710", manager_alert_id="1.2") is None
    assert feed.load() == []


@pytest.mark.parametrize("protected_ip", [
    "10.77.10.1",
    "10.77.10.10",
    "10.77.10.20",
    "10.77.20.1",
    "10.77.30.1",
    "10.77.30.20",
    "127.0.0.1",
])
def test_protected_assets_are_never_blocked(tmp_path, protected_ip):
    allowed, reason = validate_containment_target(protected_ip)
    assert allowed is False
    assert "PROTECTED_ASSET" in reason

    executed = []
    feed = MaliciousIpFeed(tmp_path / "watchlist.json")
    entry = feed.evaluate_and_record(
        src_ip=protected_ip,
        rule_id="100142",
        manager_alert_id="1796100000.1",
        ttl_seconds=60,
        executor=lambda cmd: (executed.append(cmd) or 0, "ok"),
    )
    assert entry is not None
    assert entry.status == "PROTECTED_SKIPPED"
    assert entry.nft_command is None
    assert executed == []


def test_rule_100142_triggers_bounded_ttl_block_and_auto_expires(tmp_path):
    clock = [datetime(2026, 12, 1, 8, 0, 0, tzinfo=UTC)]
    executed = []
    feed = MaliciousIpFeed(tmp_path / "watchlist.json", clock=lambda: clock[0])

    entry = feed.evaluate_and_record(
        src_ip="10.77.20.20",
        rule_id="100142",
        manager_alert_id="1796107771.162018",
        ttl_seconds=30,
        executor=lambda cmd: (executed.append(cmd) or 0, ""),
    )
    assert entry is not None
    assert entry.status == "BLOCKED"
    assert entry.ttl_seconds == 30
    assert executed == ["nft add element inet aegis_deception blocked_ips { 10.77.20.20 timeout 30s }"]

    # Still blocked at +10s
    clock[0] += timedelta(seconds=10)
    assert feed.load()[0]["status"] == "BLOCKED"

    # Auto-expired at +35s
    clock[0] += timedelta(seconds=25)
    assert feed.load()[0]["status"] == "EXPIRED"


def test_ttl_bounds_enforced():
    with pytest.raises(ValueError, match="TTL_OUT_OF_RANGE"):
        build_nft_block_command("10.77.20.20", ttl_seconds=5)
    with pytest.raises(ValueError, match="TTL_OUT_OF_RANGE"):
        build_nft_block_command("10.77.20.20", ttl_seconds=99999)


def test_dual_path_fast_containment_and_async_slow_briefing(tmp_path):
    from analyzer.deception_pipeline import DualPathDeceptionPipeline

    executed = []
    pipeline = DualPathDeceptionPipeline(
        tmp_path / "watchlist.json",
        tmp_path / "briefings.json",
        executor=lambda cmd: (executed.append(cmd) or 0, "ok"),
        ai_summarizer=lambda prompt: None,  # exercises deterministic offline fallback
    )
    try:
        entry, fast_ms = pipeline.handle_alert_fast_path(
            src_ip="10.77.20.20",
            rule_id="100143",
            manager_alert_id="1796115000.1",
            ttl_seconds=20,
        )
        assert entry is not None and entry.status == "BLOCKED"
        assert fast_ms < 500  # deterministic ms fast-path, never waits on LLM
        assert len(executed) == 1

        pipeline.wait_slow_path(timeout=3.0)
        briefings = pipeline.load_briefings()
        assert len(briefings) == 1
        assert briefings[0]["trigger_rule_id"] == "100143"
        assert briefings[0]["mitre_technique"] == "T1046 / T1021.004"
        assert briefings[0]["ai_mode"] == "DETERMINISTIC_FALLBACK"
    finally:
        pipeline.close()
