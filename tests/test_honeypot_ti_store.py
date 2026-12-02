"""Tests for persistent SQLite Honeypot Threat Intelligence store and console API."""
from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from analyzer.honeypot_ti_store import HoneypotTiStore
from dashboard.app import app


def test_honeypot_ti_store_deduplicates_enriches_and_summarizes(tmp_path: Path):
    db_path = tmp_path / "honeypot_ti.sqlite3"
    store = HoneypotTiStore(db_path)

    cowrie = [
        json.dumps({"timestamp": "2026-12-02T01:10:00Z", "eventid": "cowrie.login.failed", "src_ip": "198.51.100.77", "username": "root"}),
        json.dumps({"timestamp": "2026-12-02T01:10:05Z", "eventid": "cowrie.command.input", "src_ip": "198.51.100.77", "input": "uname -a"}),
    ]
    web = [
        json.dumps({"timestamp": "2026-12-02T01:20:00Z", "src_ip": "203.0.113.42", "method": "GET", "uri": "/mcp", "status": 200, "user_agent": "scanner"}),
        json.dumps({"timestamp": "2026-12-02T01:20:01Z", "src_ip": "203.0.113.42", "method": "GET", "uri": "/.env", "status": 403, "user_agent": "scanner"}),
    ]

    def fake_geoip(ip: str) -> dict[str, str]:
        if ip == "198.51.100.77":
            return {"country_code": "DE", "country_name": "Germany", "asn": "AS12345", "org": "TestNet DE"}
        return {"country_code": "US", "country_name": "United States", "asn": "AS67890", "org": "TestNet US"}

    s1 = store.ingest_lines(cowrie, web, geoip_lookup=fake_geoip)
    assert s1 == {"inserted_events": 4, "enriched_ips": 2}

    # Re-ingesting identical lines must insert 0 duplicates and call geoip 0 times
    s2 = store.ingest_lines(cowrie, web, geoip_lookup=lambda _ip: (_ for _ in ()).throw(AssertionError("Should be cached")))
    assert s2 == {"inserted_events": 0, "enriched_ips": 0}

    summary = store.summary()
    assert summary["available"] is True
    assert summary["totals"] == {"total_events": 4, "unique_ips": 2, "cowrie_events": 2, "web_decoy_events": 2}
    assert summary["categories"]["ssh"] == 2
    assert summary["categories"]["mcp_ai"] == 1
    assert summary["categories"]["credential"] == 1
    assert len(summary["top_countries"]) == 2
    assert len(summary["top_attackers"]) == 2
    assert len(summary["top_payloads"]) == 4


def test_console_honeypot_ti_endpoint():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    resp = client.get("/api/console/honeypot-ti")
    assert resp.status_code == 200
    payload = resp.json()
    assert payload["scope"] == "AEGIS_HONEYPOT_SQLITE_TI_ANALYTICS"
    assert "totals" in payload
