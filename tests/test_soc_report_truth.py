"""Report delivery uses retained evidence; fixtures are not runtime acceptance."""
import json

import pytest
from fastapi.testclient import TestClient

import dashboard.app as api
from dashboard.console_data import ConsoleEvidenceError


@pytest.fixture(autouse=True)
def isolated_configuration(tmp_path, monkeypatch):
    api.configure_console_cases(None)
    api.configure_console_live(None)
    monkeypatch.setattr("dashboard.audit.AUDIT_LOG_FILE", tmp_path / "audit.jsonl")
    yield
    api.configure_console_cases(None)
    api.configure_console_live(None)


def test_reports_never_consume_legacy_telemetry_or_invent_an_incident(monkeypatch):
    def forbid(*args, **kwargs):
        raise AssertionError("Legacy demonstration path must not supply reports")

    monkeypatch.setattr(api, "get_dashboard_summary_telemetry", forbid)
    monkeypatch.setattr(api, "get_current_incidents", forbid)
    monkeypatch.setattr(api.incident_report_engine, "generate_report", forbid)
    with TestClient(api.app) as client:
        report = client.get("/api/reports/executive")
        assert report.status_code == 200
        overview = client.get("/api/console/overview").json()
        value = report.json()
        assert value["cases"] == overview["cases"]
        assert value["summary"]["selected_alert_count"] == len(overview["alerts"])
        assert value["operational_metrics"] is None
        assert value["runtime_verified"] is False
        assert "architecture" not in value
        case_id = value["cases"][0]["id"]
        detail = client.get("/api/console/cases/" + case_id).json()
        selected = client.get("/api/reports/incident", params={"case_id": case_id})
        assert selected.status_code == 200
        assert selected.json()["case"] == detail["case"]
        assert selected.json()["report_markdown"] == detail["report_markdown"]
        assert selected.json()["evidence"] == detail["evidence"]
        assert selected.headers["cache-control"] == "no-store"


def test_unmeasured_report_types_do_not_manufacture_a_daily_window_or_audit():
    with TestClient(api.app) as client:
        assert client.get("/api/reports/incident").json()["detail"] == "MEASURED_CASE_ID_REQUIRED"
        assert client.get("/api/reports/incident", params={"case_id": "missing"}).status_code == 404
        assert client.get("/api/reports/executive", params={"case_id": "missing"}).status_code == 400
        for kind, code in [("daily", "DAILY_OBSERVATION_WINDOW_NOT_VERIFIED"),
                           ("audit", "VERIFIED_AUDIT_REPORT_SOURCE_UNAVAILABLE")]:
            response = client.get("/api/reports/" + kind)
            assert response.status_code == 503 and response.json()["detail"] == code


def test_report_source_failure_has_no_fallback_or_private_error(monkeypatch):
    def unavailable():
        raise ConsoleEvidenceError("PRIVATE_SOURCE_PATH")

    monkeypatch.setattr(api, "get_console_snapshot", unavailable)
    with TestClient(api.app) as client:
        response = client.get("/api/reports/executive")
    assert response.status_code == 503
    assert response.json()["detail"] == "CONSOLE_EVIDENCE_UNAVAILABLE"
    assert "PRIVATE_SOURCE_PATH" not in response.text


def test_audit_read_error_is_unknown_instead_of_zero(tmp_path, monkeypatch):
    # A directory at the expected file path produces an actual OS read error.
    path = tmp_path / "unreadable-log"
    path.mkdir()
    monkeypatch.setattr("dashboard.audit.AUDIT_LOG_FILE", path)
    with TestClient(api.app) as client:
        response = client.get("/api/audit/logs")
    assert response.status_code == 503
    assert response.json()["detail"] == "AUDIT_LOG_UNAVAILABLE"
    assert str(path) not in response.text


def test_invalid_utf8_audit_source_is_unavailable(tmp_path, monkeypatch):
    path = tmp_path / "invalid-utf8.jsonl"
    path.write_bytes(b"\xffPRIVATE_AUDIT_BYTES\n")
    monkeypatch.setattr("dashboard.audit.AUDIT_LOG_FILE", path)
    with TestClient(api.app) as client:
        response = client.get("/api/audit/logs")
    assert response.status_code == 503
    assert response.json()["detail"] == "AUDIT_LOG_UNAVAILABLE"
    assert "PRIVATE_AUDIT_BYTES" not in response.text


def test_api_audit_result_is_not_filled_with_success():
    with TestClient(api.app) as client:
        assert client.get("/api/audit/logs").json() == []
        response = client.post("/api/audit/logs", json={"type": "TEST", "action": "Caller input"})
        assert response.status_code == 200
        assert response.json()["result"] == "NOT VERIFIED"
        rows = client.get("/api/audit/logs").json()
        assert len(rows) == 1
        assert rows[0]["action"] == "Caller input"
        assert not any("HITL" in json.dumps(row) for row in rows)
