from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient

from analyzer.public_alerts import build_public_assets_alerts_and_cases
from dashboard.app import app


def test_build_public_assets_alerts_and_cases_correlates_cross_asset(tmp_path: Path):
    (tmp_path / "highpass_prod_status.json").write_text(
        json.dumps({
            "connected": True,
            "fqdn": "aegis-highpass-soc.japaneast.cloudapp.azure.com",
            "host_ip": "20.222.125.133",
            "edl_firewall": {"blocked_ips": ["85.155.14.61"]},
            "recent_suspicious": [
                {"timestamp": "2026-12-02T04:00:00+00:00", "ip": "213.188.70.52", "method": "GET", "uri": "/.env", "status": 404, "category": "sensitive_probe"},
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "cloud_honeypot_status.json").write_text(
        json.dumps({
            "connected": True,
            "sensor_host": "20.78.202.196",
            "recent_events": [
                {"timestamp": "2026-12-02T04:01:00+00:00", "sensor": "web-decoy", "src_ip": "85.155.14.61", "event": "GET /wp-config.php", "detail": "HTTP 404"},
            ],
        }),
        encoding="utf-8",
    )
    (tmp_path / "deception_watchlist.json").write_text(
        json.dumps({
            "entries": [
                {"ip": "85.155.14.61", "status": "BLOCKED", "trigger_rule_id": "100142", "first_seen_utc": "2026-12-02T03:00:00+00:00"},
            ],
        }),
        encoding="utf-8",
    )

    result = build_public_assets_alerts_and_cases(tmp_path)
    assert result["alert_count"] == 2
    assert result["case_count"] == 2
    assert result["contained_case_count"] == 1
    blocked_case = next(c for c in result["cases"] if c["attacker_ip"] == "85.155.14.61")
    assert blocked_case["edl_blocked_on_highpass"] is True
    assert "Highpass EDL Firewall (20.222.125.133)" in blocked_case["assets"]


def test_api_public_alerts_endpoint():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    resp = client.get("/api/console/public-alerts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["scope"] == "AEGIS_PUBLIC_ASSETS_ALERTS_AND_CASES"
    assert isinstance(body["alerts"], list)
    assert isinstance(body["cases"], list)
