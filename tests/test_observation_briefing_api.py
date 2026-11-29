"""Synthetic API integration; not native model/source acceptance."""
from contextlib import nullcontext

import pytest
from fastapi.testclient import TestClient
from test_observation_briefing import synthetic_result
from test_observation_intelligence import build, work

import analyzer.ai.observation_briefing as model
import dashboard.app as api
from dashboard.investigation_work import WorkStore
from dashboard.observation_briefing import ObservationBriefingService

BASE = "/api/console/investigation-work"
HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


@pytest.fixture
def selected(tmp_path, monkeypatch):
    old_store, old_controller = api._WORK_CONSOLE.store, api._OBSERVATION_BRIEFINGS
    store = WorkStore(tmp_path / "work.json"); original = work()
    stored = store.create(original["context"], actor="Synthetic analyst", reason="Synthetic work intake")
    api.configure_investigation_work(store)
    native_work = {**original, **stored}
    intel = build(native_work)
    monkeypatch.setattr(api, "_observation_intelligence", lambda _wid: intel)
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", lambda _s, _p, p: synthetic_result(p))
    review_dir = tmp_path / "ai-reviews"; review_dir.mkdir()
    provider = lambda: nullcontext(object())
    provider.remaining_generate_requests = lambda: 1
    api.reset_observation_briefings(); api.configure_observation_briefings(provider_session=provider, review_directory=review_dir)
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    yield client, stored["work_id"]
    api.configure_investigation_work(old_store); api._OBSERVATION_BRIEFINGS = old_controller


def test_expired_source_work_can_generate_review_export_and_bind_accepted_questions(selected):
    client, wid = selected
    assert client.get(BASE + "/" + wid).json()["work"]["source_binding_status"] == "UNAVAILABLE"
    reply = client.post(BASE + "/" + wid + "/ai-briefing", json={}, headers=HEADERS)
    assert reply.status_code == 200
    draft = reply.json()["briefing_draft"]
    assert draft["source_origin"] == "NOT_VERIFIED" and draft["kind"] == "AI_OBSERVATION_INVESTIGATION_BRIEFING"
    assert client.get(BASE + "/" + wid + "/questions").json()["checklist"]["status"] == "NOT_SUPPORTED"
    body = {"draft_sha256": draft["draft_sha256"], "decision": "ACCEPT", "reviewer": "Synthetic local analyst",
            "reason": "Synthetic review of a draft only", "corrected_summary": None, "previous_review_id": None}
    review = client.post(BASE + "/" + wid + "/ai-briefing/review", json=body, headers=HEADERS)
    assert review.status_code == 200 and review.json()["briefing_draft"]["review_status"] == "ACCEPTED"
    questions = client.get(BASE + "/" + wid + "/questions").json()
    assert questions["source_binding_status"] == "UNAVAILABLE"
    assert questions["basis_scope"] == "RETAINED_OBSERVATION_AI_REVIEW_ONLY" and questions["checklist"]["writable"] is True
    assert len(questions["checklist"]["items"]) == 2
    report = client.get(BASE + "/" + wid + "/report").json()
    assert "AI 조사 브리핑" in report["report_markdown"] and "Synthetic local analyst" in report["report_markdown"]
    assert "NOT_VERIFIED" in report["report_markdown"] and report["base_report_sha256"] is None


def test_requests_cannot_choose_model_source_facts_or_cross_origin(selected):
    client, wid = selected
    path = BASE + "/" + wid + "/ai-briefing"
    assert client.post(path, json={"model": "unapproved"}, headers=HEADERS).status_code == 422
    assert client.post(path, json={}, headers={**HEADERS, "Origin": "https://outside.invalid"}).status_code == 403
    assert client.get(path, headers={"Origin": "https://outside.invalid"}).status_code == 403
    assert client.get(path + "?path=private").status_code == 400


def test_stale_verified_draft_preserves_history_and_exposes_only_explicit_regeneration(selected):
    client, wid = selected
    path = BASE + "/" + wid + "/ai-briefing"
    first = client.post(path, json={}, headers=HEADERS)
    assert first.status_code == 200
    old_digest = first.json()["briefing_draft"]["draft_sha256"]
    api._observation_intelligence(wid)["observation"]["signature"] = "Different retained source fixture"
    stale = client.get(path)
    assert stale.status_code == 200 and stale.json()["briefing_draft"] is None
    assert stale.json()["error"] == "OBSERVATION_CACHED_INPUT_CHANGED"
    assert stale.json()["generation_available"] is True
    assert client.get(BASE + "/" + wid + "/questions").json()["checklist"]["status"] == "NOT_SUPPORTED"
    report = client.get(BASE + "/" + wid + "/report").json()["report_markdown"]
    assert "이전 입력의 초안·검토는 보존" in report
    fresh = client.post(path, json={}, headers=HEADERS)
    assert fresh.status_code == 200 and fresh.json()["briefing_draft"]["draft_sha256"] != old_digest


def test_failed_generation_remains_visible_on_read_and_report_without_success_draft(selected, monkeypatch):
    from dashboard.case_briefing import CaseBriefingError

    client, wid = selected

    def fail(*_args):
        raise CaseBriefingError("SYNTHETIC_REJECTED_OUTPUT")

    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", fail)
    path = BASE + "/" + wid + "/ai-briefing"
    assert client.post(path, json={}, headers=HEADERS).status_code == 503
    failed = client.get(path)
    assert failed.status_code == 200 and failed.json()["briefing_draft"] is None
    assert failed.json()["error"] == "OBSERVATION_PREVIOUS_GENERATION_FAILED"
    assert "이전 생성은 실패 상태로 보존" in client.get(BASE + "/" + wid + "/report").json()["report_markdown"]
    assert client.get(BASE + "/" + wid + "/questions").json()["checklist"]["status"] == "NOT_SUPPORTED"
