"""SYNTHETIC requests: scenario and address strings are not forensic evidence."""
import pytest
from fastapi.testclient import TestClient

from dashboard.app import app

client = TestClient(app)


@pytest.mark.parametrize("incident,scenario", [
    ("IR-06", "MULTI"), ("IR-02", "BRUTEFORCE"), ("IR-01", "SCAN"),
    ("IR-05", "DOS"), ("IR-BRUTE", "SSH"), ("IR-SCAN", "RECON"),
    ("IR-UNKNOWN", "UNKNOWN"),
])
def test_incident_label_cannot_prove_hypotheses(incident, scenario):
    response = client.get(f"/api/ai/hypotheses/{incident}", params={"scenario": scenario})
    assert response.status_code == 503
    assert response.json() == {"detail": {
        "status": "BLOCKED", "reason": "VERIFIED_EVIDENCE_PROVIDER_NOT_READY",
        "capability": "HYPOTHESIS_EVALUATION", "ready": False, "runtime_status": "NOT VERIFIED",
    }}


@pytest.mark.parametrize("scenario", ["MULTI", "BRUTEFORCE", "SCAN", "DOS", None])
def test_custom_context_cannot_supply_a_conclusion(scenario):
    response = client.post("/api/ai/hypotheses/evaluate", json={
        "incident_id": "SYNTHETIC-REQUEST", "attacker_ip": "10.77.20.20",
        "target_ip": "10.77.30.20", "scenario": scenario,
    })
    assert response.status_code == 503
    assert response.json()["detail"]["capability"] == "HYPOTHESIS_EVALUATION"
    assert "PROVEN" not in response.text
    assert "confidence" not in response.text
    assert "hypotheses" not in response.json()["detail"]


def test_current_console_does_not_embed_legacy_hypothesis_cards():
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="ai-hypothesis-section"' not in response.text
    assert "loadSecurityHypotheses" not in response.text
