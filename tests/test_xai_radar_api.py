"""SYNTHETIC requests: labels must not manufacture measured XAI features."""
import pytest
from fastapi.testclient import TestClient

from dashboard.app import app

client = TestClient(app)


@pytest.mark.parametrize("route", ["/api/ai/xai/explain", "/api/xai/explain"])
@pytest.mark.parametrize("scenario", ["SQLI", "BRUTEFORCE", "SCAN", "LOG4J", "C2", "ICMP", "unknown", ""])
def test_xai_explain_is_unavailable_for_all_profiles(route, scenario):
    response = client.post(route, json={"scenario": scenario, "dest_port": 22, "sid": 9010001})
    assert response.status_code == 503
    assert response.json() == {"detail": {
        "status": "BLOCKED", "reason": "VERIFIED_EVIDENCE_PROVIDER_NOT_READY",
        "capability": "XAI_EXPLANATION", "ready": False, "runtime_status": "NOT VERIFIED",
    }}


@pytest.mark.parametrize("scenario", ["SQLI", "SSH", "NMAP", "LOG4J", "REVERSE", "ICMP", "unknown"])
def test_default_scenario_is_not_an_evidence_source(scenario):
    response = client.get(f"/api/ai/xai/default/{scenario}")
    assert response.status_code == 503
    assert response.json()["detail"]["capability"] == "XAI_EXPLANATION"
    assert "overall_score" not in response.text
    assert "verdict" not in response.text


def test_current_console_does_not_embed_the_legacy_radar():
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="xaiRadarSvg"' not in response.text
    assert "renderXaiRadarChart" not in response.text
