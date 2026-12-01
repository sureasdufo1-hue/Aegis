"""Unit tests for defensive audit logging serialization."""

import json

import pytest
from fastapi.testclient import TestClient

from dashboard import audit
from dashboard.audit import AuditLogRecord, get_audit_logs, record_audit_log


@pytest.fixture(autouse=True)
def isolated_audit_file(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "AUDIT_LOG_FILE", tmp_path / "audit.jsonl")


def test_audit_log_string_detail():
    rec = record_audit_log(
        event_type="TEST",
        action="Simple String Action",
        actor="soc-tester",
        result="SUCCESS",
        detail="Normal string detail message",
    )
    assert isinstance(rec, AuditLogRecord)
    assert rec.detail == "Normal string detail message"
    assert rec.result == "SUCCESS"
    assert rec.actor == "soc-tester"


def test_audit_log_dict_detail_defensive_serialization():
    payload = {
        "ip": "10.77.20.20",
        "action": "BLOCK",
        "ports": [80, 443, 8080],
        "nested": {"status": "ok", "retries": 0},
    }
    rec = record_audit_log(
        event_type="POLICY",
        action="Dict Payload Serialization Test",
        actor="soc-analyst",
        result="SUCCESS",
        detail=payload,
    )
    assert isinstance(rec, AuditLogRecord)
    # Detail should be serialized as valid JSON
    parsed = json.loads(rec.detail)
    assert parsed["ip"] == "10.77.20.20"
    assert parsed["ports"] == [80, 443, 8080]
    assert parsed["nested"]["status"] == "ok"


def test_audit_log_list_detail_defensive_serialization():
    items = ["indicator-1", "indicator-2", "indicator-3"]
    rec = record_audit_log(
        event_type="INCIDENT",
        action="List Payload Serialization Test",
        actor="soc-system",
        result="REVIEWED",
        detail=items,
    )
    assert isinstance(rec, AuditLogRecord)
    parsed = json.loads(rec.detail)
    assert parsed == items


def test_audit_log_primitive_detail():
    rec = record_audit_log(
        event_type="AUTH",
        action="Int Detail Test",
        actor="system",
        result="SUCCESS",
        detail=404,
    )
    assert isinstance(rec, AuditLogRecord)
    assert rec.detail == "404"


def test_get_audit_logs_retrieval():
    record_audit_log("TEST", "Explicit test record", result="REVIEWED")
    logs = get_audit_logs(limit=10)
    assert isinstance(logs, list)
    assert len(logs) > 0
    assert all(isinstance(log, AuditLogRecord) for log in logs)


def test_empty_audit_read_does_not_create_or_seed_records():
    assert get_audit_logs() == []
    assert not audit.AUDIT_LOG_FILE.exists()


def test_known_historical_seeds_are_excluded_without_rewriting_file():
    actual = {"id": "application-1", "timestamp": "2026-11-26T00:00:00Z", "type": "TEST",
              "actor": "caller", "action": "Observed application request", "detail": ""}
    original = "".join(json.dumps(v) + "\n" for v in [*audit.INITIAL_AUDIT_SEEDS, actual])
    audit.AUDIT_LOG_FILE.write_text(original, encoding="utf-8")
    rows = get_audit_logs()
    assert len(rows) == 1
    assert rows[0].id == "application-1" and rows[0].result == "NOT VERIFIED"
    assert audit.AUDIT_LOG_FILE.read_text(encoding="utf-8") == original


def test_missing_application_result_is_not_success():
    row = record_audit_log("TEST", "Caller action")
    assert row.result == "NOT VERIFIED"
    assert len(get_audit_logs()) == 1


def test_http_caller_cannot_append_self_reported_audit_record():
    from dashboard.app import app

    response = TestClient(app).post("/api/audit/logs", json={
        "type": "AUTH", "action": "Caller assertion", "actor": "pretend-admin",
        "result": "SUCCESS", "detail": "SYNTHETIC boundary request"})
    assert response.status_code == 403
    assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert not audit.AUDIT_LOG_FILE.exists()
