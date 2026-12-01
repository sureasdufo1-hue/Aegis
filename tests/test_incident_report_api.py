"""Synthetic scenario templates cannot manufacture an incident report."""
import pytest
from fastapi.testclient import TestClient

from dashboard.app import app

client = TestClient(app)


@pytest.mark.parametrize("suffix", ["", "/markdown", "/html", "/print"])
@pytest.mark.parametrize("scenario", ["MULTI", "BRUTEFORCE"])
def test_template_exports_are_blocked_without_verified_hypotheses(suffix, scenario):
    response = client.get(f"/api/incidents/SYNTHETIC-IR/report{suffix}",
                          params={"source": "template", "scenario": scenario})
    assert response.status_code == 503
    assert response.json() == {"detail": {
        "status": "BLOCKED", "reason": "VERIFIED_EVIDENCE_PROVIDER_NOT_READY",
        "capability": "HYPOTHESIS_EVALUATION", "ready": False, "runtime_status": "NOT VERIFIED",
    }}
    for unsupported in ("TRUE_POSITIVE", "PROVEN", "confidence_score", "SYNTHETIC-IR"):
        assert unsupported not in response.text


def test_current_console_omits_the_legacy_report_modal():
    response = client.get("/")
    assert response.status_code == 200
    assert 'id="incidentReportModal"' not in response.text
    assert "openIncidentReportModal" not in response.text
