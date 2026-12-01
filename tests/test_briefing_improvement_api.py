"""Synthetic routing/report contracts after trusted candidate service admission."""
import hashlib
from copy import deepcopy
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

import dashboard.app as api
from dashboard.case_briefing import CaseBriefingService
from dashboard.case_feedback import FeedbackUnavailable

CASE_ID = "web-sql-20261126-01"
BASE = f"/api/console/cases/{CASE_ID}/improvements"
ORIGIN = "http://127.0.0.1:8878"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}
REPORT = "# Synthetic original with existing AI\n\n원 판정과 AI 검토는 별도입니다.\n\n"


@pytest.fixture
def system(monkeypatch):
    native = {"case": {"id": CASE_ID, "verdict": "BENIGN"},
              "intelligence": {"case_id": CASE_ID}, "report_markdown": REPORT}
    envelope = {"case_id": CASE_ID, "candidates": [], "source_status": "AVAILABLE", "writable": False,
                "basis": None, "limitations": ["Synthetic already admitted service"]}
    calls = []

    def detail(case_id):
        if case_id != CASE_ID:
            raise HTTPException(404, "SYNTHETIC_UNKNOWN_CASE")
        return deepcopy(native)

    def listing(case_id, source):
        assert case_id == CASE_ID and source(case_id) == (native["intelligence"], {})
        calls.append("GET_CANDIDATES")
        return deepcopy(envelope)

    def create(case_id, source, **body):
        assert case_id == CASE_ID and source(case_id) == (native["intelligence"], {})
        if body["kind"] != "PLAYBOOK_UPDATE":
            raise FeedbackUnavailable("SYNTHETIC_FORBIDDEN_KIND")
        calls.append("EXPLICIT_CANDIDATE_WRITE")
        return deepcopy(envelope)

    monkeypatch.setattr(api, "_console_case_detail", detail)
    native_service = CaseBriefingService(source_loader=lambda _id: None, allowed_case_ids=(CASE_ID,))
    monkeypatch.setattr(native_service, "get", lambda _id: {"briefing_draft": None})
    monkeypatch.setattr(api, "_CASE_BRIEFINGS", native_service)
    monkeypatch.setattr(api, "case_improvements", None)
    monkeypatch.setattr(api, "briefing_case_improvements", SimpleNamespace(service=native_service, list=listing, create=create))
    with TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        yield client, calls, native


def body(**changes):
    return {"draft_sha256": "a" * 64, "review_id": "99574e6a-38f8-4aed-ab97-08bd803db883",
            "kind": "PLAYBOOK_UPDATE", **changes}


def test_new_case_reads_without_write_and_keeps_original_ai_report_as_exact_prefix(system):
    client, calls, native = system
    original = deepcopy(native)
    assert client.get(BASE).status_code == 200
    detail = client.get(f"/api/console/cases/{CASE_ID}").json()
    assert detail["report_markdown"].startswith(REPORT)
    assert detail["improvements_base_report_sha256"] == hashlib.sha256(REPORT.encode()).hexdigest()
    assert calls == ["GET_CANDIDATES", "GET_CANDIDATES"] and native == original


def test_post_returns_same_full_report_as_get_and_preserves_native_case(system):
    client, calls, native = system
    original = deepcopy(native)
    response = client.post(BASE, json=body())
    assert response.status_code == 200
    same = client.get(f"/api/console/cases/{CASE_ID}").json()
    assert response.json()["report_markdown"] == same["report_markdown"]
    assert response.json()["report_markdown"].startswith(REPORT)
    assert calls.count("EXPLICIT_CANDIDATE_WRITE") == 1 and native == original


@pytest.mark.parametrize("change,status", [({"kind": "DETECTION_TUNING"}, 409),
                                          ({"applied": True}, 422)])
def test_forbidden_kind_or_operational_fields_cannot_register(system, change, status):
    client, calls, _ = system
    assert client.post(BASE, json=body(**change)).status_code == status
    assert "EXPLICIT_CANDIDATE_WRITE" not in calls


def test_foreign_origin_and_unconfigured_service_do_not_write(system, monkeypatch):
    client, calls, _ = system
    assert client.post(BASE, json=body(), headers={"Origin": "https://example.invalid"}).status_code == 403
    monkeypatch.setattr(api, "briefing_case_improvements", None)
    value = client.get(BASE).json()
    assert value["source_status"] == "UNAVAILABLE" and value["writable"] is False
    assert client.post(BASE, json=body()).status_code == 503
    assert calls == []


def test_native_service_reconfiguration_clears_candidate_binding(system):
    _, _, _ = system
    service = CaseBriefingService(source_loader=lambda _id: None, allowed_case_ids=(CASE_ID,))
    api.configure_case_briefings(service)
    assert api.briefing_case_improvements is None
    with pytest.raises(ValueError, match="EXPLICIT_CURRENT_BRIEFING_FEEDBACK_REQUIRED"):
        api.configure_briefing_improvements(None, object())
