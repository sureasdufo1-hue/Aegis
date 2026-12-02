from __future__ import annotations

import json

from fastapi.testclient import TestClient

from analyzer.highpass_telemetry import (
    classify_highpass_request,
    parse_nftables_edl_stats,
    summarize_caddy_access_logs,
)
from dashboard.app import app


def test_classify_highpass_request_categories():
    assert classify_highpass_request("GET", "/?q=UNION%20SELECT%201", 400) == "injection_attack"
    assert classify_highpass_request("GET", "/../../etc/passwd", 404) == "injection_attack"
    assert classify_highpass_request("GET", "/.env", 404) == "sensitive_probe"
    assert classify_highpass_request("GET", "/wp-login.php", 404) == "sensitive_probe"
    assert classify_highpass_request("GET", "/nonexistent", 404) == "scanner_4xx"
    assert classify_highpass_request("GET", "/api/health", 200) == "api_health"
    assert classify_highpass_request("GET", "/", 200) == "normal_web"


def test_parse_nftables_edl_stats():
    sample = """
    table inet aegis_edl {
        set blocked_v4 {
            type ipv4_addr
            elements = { 85.155.14.61, 88.214.26.48 }
        }
        chain input {
            ip saddr @blocked_v4 log prefix "AEGIS-EDL-IN-DROP: " counter packets 14 bytes 840 drop
        }
        chain forward {
            ip saddr @blocked_v4 log prefix "AEGIS-EDL-FWD-IN-DROP: " counter packets 2 bytes 120 drop
        }
    }
    """
    stats = parse_nftables_edl_stats(sample)
    assert stats["table_active"] is True
    assert stats["blocked_ip_count"] == 2
    assert stats["blocked_ips"] == ["85.155.14.61", "88.214.26.48"]
    assert stats["drop_packets"] == 16
    assert stats["drop_bytes"] == 960


def test_summarize_caddy_access_logs():
    lines = [
        json.dumps({"ts": 1796179010.0, "status": 200, "request": {"client_ip": "112.76.111.121", "method": "GET", "uri": "/api/health", "headers": {"User-Agent": ["curl/8.0"]}}}),
        json.dumps({"ts": 1796179011.0, "status": 404, "request": {"client_ip": "74.82.47.3", "method": "GET", "uri": "/.env", "headers": {"User-Agent": ["zgrab/0.x"]}}}),
        json.dumps({"ts": 1796179012.0, "status": 400, "request": {"client_ip": "74.82.47.3", "method": "GET", "uri": "/../../etc/passwd", "headers": {"User-Agent": ["sqlmap"]}}}),
    ]
    summary = summarize_caddy_access_logs(lines)
    assert summary["lines_analyzed"] == 3
    assert summary["unique_ips"] == 2
    assert summary["status_buckets"]["2xx"] == 1
    assert summary["status_buckets"]["4xx"] == 2
    assert summary["categories"]["injection_attack"] == 1
    assert summary["categories"]["sensitive_probe"] == 1
    assert summary["categories"]["api_health"] == 1
    assert summary["risk_level"] in ("ELEVATED", "HIGH", "CRITICAL")
    assert summary["top_ips"][0]["ip"] == "74.82.47.3"


def test_api_highpass_prod_endpoint():
    client = TestClient(app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    resp = client.get("/api/console/highpass-prod")
    assert resp.status_code == 200
    body = resp.json()
    assert body["scope"] == "AEGIS_HIGHPASS_PROD_TELEMETRY"
    assert "edl_firewall" in body
