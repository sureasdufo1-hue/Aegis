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
