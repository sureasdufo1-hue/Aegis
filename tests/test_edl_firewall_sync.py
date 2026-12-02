from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from analyzer.deception_containment import MaliciousIpFeed, WatchlistEntry
from analyzer.edl_firewall_sync import (
    parse_edl_text,
    render_nftables_edl_ruleset,
    sync_edl_to_gateway,
)
from dashboard.app import app


def test_parse_edl_text_filters_protected_assets_and_invalid_entries():
    raw = """
    # Aegis SOC EDL
    85.155.14.61
    10.77.10.1
    192.168.111.140
    127.0.0.1
    8.8.8.8
    1.1.1.1
    ::1
    203.0.113.55 # inline comment
    85.155.14.61
    2001:db8::99
    not-an-ip
    """
    filtered = parse_edl_text(raw)
    assert filtered.v4_ips == ["203.0.113.55", "85.155.14.61"]
    assert filtered.v6_ips == ["2001:db8::99"]
    skipped_ips = {item["ip"] for item in filtered.skipped_protected}
    assert {"10.77.10.1", "192.168.111.140", "127.0.0.1", "8.8.8.8", "1.1.1.1", "::1"} <= skipped_ips
    assert filtered.skipped_invalid == ["not-an-ip"]


def test_render_nftables_edl_ruleset_handles_populated_and_empty_sets():
    populated = render_nftables_edl_ruleset(
        ["85.155.14.61", "203.0.113.55"],
        ["2001:db8::99"],
        generated_at="2026-12-02T02:00:00+00:00",
    )
    assert "table inet aegis_edl" in populated
    assert "flush table inet aegis_edl" in populated
    assert "elements = { 85.155.14.61, 203.0.113.55 }" in populated
    assert "set blocked_v6" in populated
    assert 'AEGIS-EDL-IN-DROP:' in populated
    assert 'AEGIS-EDL-FWD-IN-DROP:' in populated

    empty = render_nftables_edl_ruleset([], [])
    assert "set blocked_v4" in empty
    assert "elements =" not in empty
    assert "set blocked_v6" not in empty


def _entry_dict(ip: str, now: datetime, rule_id: str = "100142") -> dict:
    return {
        "ip": ip,
        "trigger_rule_id": rule_id,
        "first_seen_utc": now.isoformat(),
        "expires_at_utc": (now + timedelta(hours=1)).isoformat(),
        "ttl_seconds": 3600,
        "status": "BLOCKED",
        "command": f"nft add element inet aegis_deception blocked_ips {{ {ip} }}",
        "reason": "test",
    }


def test_sync_edl_to_gateway_dry_run_and_diff_tracking(tmp_path: Path):
    watchlist = tmp_path / "watchlist.json"
    nft_out = tmp_path / "edl.nft"
    status_out = tmp_path / "edl_status.json"

    now = datetime(2026, 12, 2, 2, 0, 0, tzinfo=UTC)
    feed = MaliciousIpFeed(watchlist, clock=lambda: now)
    feed.save([_entry_dict("85.155.14.61", now)])

    st1 = sync_edl_to_gateway(
        watchlist_path=watchlist,
        nft_output_path=nft_out,
        status_path=status_out,
        apply=False,
        clock=lambda: now,
    )
    assert st1.mode == "dry_run_ready"
    assert st1.active_ips == ["85.155.14.61"]
    assert st1.added_ips == ["85.155.14.61"]
    assert st1.removed_ips == []
    assert nft_out.exists()
    assert "85.155.14.61" in nft_out.read_text(encoding="utf-8")

    # Add second IP and verify diff
    feed.save([_entry_dict("85.155.14.61", now), _entry_dict("88.214.26.48", now, rule_id="100141")])
    st2 = sync_edl_to_gateway(
        watchlist_path=watchlist,
        nft_output_path=nft_out,
        status_path=status_out,
        apply=False,
        clock=lambda: now,
    )
    assert st2.active_ips == ["85.155.14.61", "88.214.26.48"]
    assert st2.added_ips == ["88.214.26.48"]
    assert st2.removed_ips == []
    assert st2.ruleset_sha256 != st1.ruleset_sha256


def test_sync_edl_to_gateway_handles_offline_gateway_gracefully(tmp_path: Path):
    watchlist = tmp_path / "watchlist.json"
    nft_out = tmp_path / "edl.nft"
    status_out = tmp_path / "edl_status.json"
    now = datetime.now(UTC)
    MaliciousIpFeed(watchlist).save([_entry_dict("85.155.14.61", now)])

    with patch("analyzer.edl_firewall_sync._push_nftables_over_ssh", return_value=(False, "SSH exit 255", True)):
        st = sync_edl_to_gateway(
            watchlist_path=watchlist,
            nft_output_path=nft_out,
            status_path=status_out,
            ssh_target="socadmin@10.77.10.1",
            apply=True,
        )
    assert st.mode == "gateway_offline"
    assert st.total_active_ips == 1
    assert nft_out.exists()
    saved = json.loads(status_out.read_text(encoding="utf-8"))
    assert saved["mode"] == "gateway_offline"


def test_api_edl_sync_status_returns_ruleset_preview():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    resp = client.get("/api/console/edl-sync-status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["table_name"] == "aegis_edl"
    assert "table inet aegis_edl" in body["nftables_preview"]
    assert len(body["ruleset_sha256"]) == 64
