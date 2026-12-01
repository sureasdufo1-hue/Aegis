import json

import pytest
from fastapi.testclient import TestClient

from dashboard.app import app


@pytest.fixture(autouse=True)
def isolated_console_inputs(tmp_path, monkeypatch):
    eve = tmp_path / "eve.json"
    eve.write_text(json.dumps({
        "timestamp": "2026-11-23T00:00:00+00:00", "event_type": "alert",
        "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20",
        "alert": {"signature_id": 9000001, "signature": "SOC-SCAN: NULL Scan", "severity": 3},
    }), encoding="utf-8")
    snort = tmp_path / "missing-snort.json"
    monkeypatch.setattr("dashboard.telemetry.SURICATA_LOG", eve)
    monkeypatch.setattr("dashboard.telemetry.SNORT_LOG", snort)
    monkeypatch.setattr("dashboard.app.SURICATA_LOG", eve)
    monkeypatch.setattr("dashboard.app.SNORT_LOG", snort)
    monkeypatch.setattr("dashboard.audit.AUDIT_LOG_FILE", tmp_path / "audit.jsonl")

client = TestClient(app)


def test_dashboard_summary_api():
    res = client.get("/api/dashboard/summary")
    assert res.status_code == 200
    data = res.json()
    assert "kpis" in data
    assert "system_telemetry" in data
    assert "policy_status" in data
    assert "threat_response_status" in data
    assert "timeline" in data
    assert data["kpis"]["critical_alerts"] >= 0
    assert data["kpis"]["active_sensors"] == "NOT VERIFIED"
    assert data["kpis"]["blocked_connections"] is None
    assert data["runtime_verified"] is False


def test_network_traffic_api():
    res = client.get("/api/network/traffic?time_range=1H")
    assert res.status_code == 200
    data = res.json()
    assert "top_sources" in data
    assert "top_destinations" in data
    assert "top_services" in data
    assert "top_protocols" in data
    assert "top_policies" in data
    assert "top_dest_countries" in data
    assert data["top_sources"] == []
    assert data["total_mbps"] is None
    assert data["runtime_verified"] is False


def test_network_interfaces_api():
    res = client.get("/api/network/interfaces")
    assert res.status_code == 200
    ifaces = res.json()
    assert isinstance(ifaces, list)
    assert len(ifaces) >= 5
    iface_names = [i["interface"] for i in ifaces]
    assert "nic-mgmt" in iface_names
    assert "nic-monitor" in iface_names
    assert all(iface["status"] == "NOT VERIFIED" for iface in ifaces)


def test_threats_countries_api():
    res = client.get("/api/threats/countries")
    assert res.status_code == 200
    countries = res.json()
    assert isinstance(countries, list)
    assert len(countries) == 1
    assert countries[0]["country"] == "ZONE-ATTACK"
    assert countries[0]["attack_count"] == 1
    assert countries[0]["lat"] is None


def test_assets_api():
    res = client.get("/api/assets")
    assert res.status_code == 200
    assets = res.json()
    assert isinstance(assets, list)
    asset_names = [a["name"] for a in assets]
    assert any("soc-victim" in a for a in asset_names)
    assert any("soc-gateway" in a for a in asset_names)
    assert any("soc-sensor" in a for a in asset_names)


def test_sensors_api():
    res = client.get("/api/sensors")
    assert res.status_code == 200
    sensors = res.json()
    assert isinstance(sensors, list)
    sensor_names = [s["name"] for s in sensors]
    assert any("Suricata" in s for s in sensor_names)
    assert any("Snort" in s for s in sensor_names)
    assert any("Wazuh" in s for s in sensor_names)


def test_policies_api():
    res = client.get("/api/policies")
    assert res.status_code == 200
    policies = res.json()
    assert isinstance(policies, list)
    # A reference policy must not claim observed hit counts or active deployment.
    assert policies
    assert all(p["hits"] is None and p["status"] == "NOT VERIFIED" for p in policies)


def test_events_and_ai_analysis_api():
    res = client.get("/api/events?limit=10")
    assert res.status_code == 200
    events = res.json()
    assert len(events) > 0

    first_event = events[0]
    ev_id = first_event["id"]

    # Single event lookup
    res_single = client.get(f"/api/events/{ev_id}")
    assert res_single.status_code == 200
    assert res_single.json()["id"] == ev_id

    # AI Analysis for this event
    res_ai = client.get(f"/api/ai/analysis/{ev_id}")
    assert res_ai.status_code == 200
    ai_data = res_ai.json()
    assert "ai_risk_score" in ai_data
    assert ai_data["ai_risk_score"] is None
    assert ai_data["confidence"] is None
    assert ai_data["false_positive_probability"] is None
    assert ai_data["recommended_action"] is None
    assert ai_data["ai_analysis_status"] == "NOT VERIFIED"
    assert ai_data["model_executed"] is False
    assert "interpretation" in ai_data


def test_audit_logs_api():
    # 1. Fetch existing audit logs
    res = client.get("/api/audit/logs?limit=5")
    assert res.status_code == 200
    logs = res.json()
    assert isinstance(logs, list)

    # Retired HTTP append is denied; the read-only audit endpoint remains available.
    payload = {
        "type": "POLICY",
        "action": "Firewall Rule Verified",
        "actor": "test-suite",
        "result": "SUCCESS",
        "detail": "Automated verification test execution"
    }
    res_post = client.post("/api/audit/logs", json=payload)
    assert res_post.status_code == 403
    assert res_post.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert client.get("/api/audit/logs?limit=5").json() == logs


def test_websocket_stream():
    with client.websocket_connect("/ws/stream") as websocket:
        websocket.send_text("ping")
        data = websocket.receive_json()
        assert data["type"] == "PONG"


def test_enterprise_console_html_structure():
    res = client.get("/")
    assert res.status_code == 200
    html = res.text

    # The evidence-based shell replaced the old synthetic enterprise template
    # before this integration; keep this request-level check on its live entry.
    assert "보존된 실측" in html and "관측값을 대신하는 예시 자료는 제공하지 않습니다" in html
    assert 'data-view="assets"' in html and 'id="view-assets"' in html
    assert 'id="view-investigation"' in html and 'id="view-intelligence"' in html
    assert '/static/console.js' in html and '/static/console.css' in html
    assert "script-src 'self'" in res.headers["content-security-policy"]


def test_soc_reports_api():
    res_exec = client.get("/api/reports/executive")
    assert res_exec.status_code == 200
    data = res_exec.json()
    assert data["scope"] == "HISTORICAL_MEASURED_EVIDENCE_ONLY"
    assert data["summary"]["selected_case_count"] == len(data["cases"])
    assert data["operational_metrics"] is None
    assert data["runtime_verified"] is False
    assert "defense_rate" not in data["summary"]
    case_id = data["cases"][0]["id"]
    assert client.get("/api/reports/incident").status_code == 400
    case = client.get("/api/reports/incident", params={"case_id": case_id})
    assert case.status_code == 200
    assert case.json()["case"]["id"] == case_id
    assert case.json()["report_markdown"]
    assert "stages" not in case.json()
    for kind in ("daily", "audit"):
        response = client.get("/api/reports/" + kind)
        assert response.status_code == 503
        assert response.headers["cache-control"] == "no-store"
    assert client.get("/api/reports/unknown_type").status_code == 404
