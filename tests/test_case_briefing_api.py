"""SYNTHETIC generation + admitted temporary sources; no native model or VM I/O."""
import json
from contextlib import contextmanager

import pytest
from fastapi.testclient import TestClient
from test_case_briefing_service import synthetic_prepare, synthetic_result
from test_current_case_linkage import NEW_CASE
from test_current_case_linkage import registry as current_registry
from test_retained_cases import bundle as bundle  # noqa: PLC0414

import dashboard.app as api
import dashboard.case_briefing as module
from dashboard.case_ai_review import CaseAIReviewStore

ORIGIN = "http://127.0.0.1:8876"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}


def endpoint(case_id=NEW_CASE):
    return f"/api/console/cases/{case_id}/ai-briefing"


def review_payload(draft, **changes):
    value = {"draft_sha256": draft["draft_sha256"], "decision": "ACCEPT", "reviewer": "합성 검토자",
             "reason": "합성 시험의 사건과 근거를 대조했습니다.", "corrected_summary": None,
             "previous_review_id": None}
    value.update(changes)
    return value


@pytest.fixture
def configured(bundle, monkeypatch, tmp_path):
    api.configure_console_cases(current_registry(bundle))
    api.configure_console_live(None)
    api.configure_case_briefings(None)
    state = {"knowledge": "reviewed-v1", "model_calls": 0, "session_entries": 0, "session_exits": 0}
    monkeypatch.setattr(module, "prepare_briefing", lambda detail, related: synthetic_prepare(detail, related, state["knowledge"]))

    @contextmanager
    def session():
        state["session_entries"] += 1
        try:
            yield object()
        finally:
            state["session_exits"] += 1

    def generate(provider, prepared):
        state["model_calls"] += 1
        return synthetic_result(provider, prepared)

    monkeypatch.setattr(module, "generate_briefing", generate)
    # Minimal synthetic prepare/generate stubs exercise HTTP/cache boundaries only.
    # Actual typed payload admission is covered in test_briefing_security_preservation.
    monkeypatch.setattr(module.CaseBriefingService, "_inspect_generation_input", lambda _self, _prepared: {})
    snapshot = api._console_with_retained_cases(api.get_console_snapshot())
    ids = frozenset(item["id"] for item in snapshot["cases"])
    store = CaseAIReviewStore(tmp_path / "briefing-api-review.json", allowed_case_ids=ids)
    service = module.CaseBriefingService(source_loader=api._briefing_source, allowed_case_ids=ids,
                                         review_store=store, provider_session=session)
    api.configure_case_briefings(service)
    client = TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS)
    try:
        yield client, state, service, store
    finally:
        client.close()
        api.configure_case_briefings(None)
        api.configure_console_cases(None)
        api.configure_console_live(None)


def test_get_is_no_store_read_only_and_unconfigured_service_keeps_case_available(configured):
    client, state, _, store = configured
    response = client.get(endpoint())
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    assert response.json()["status"] == "ready" and response.json()["briefing_draft"] is None
    assert state["model_calls"] == state["session_entries"] == 0 and not store.path.exists()
    api.configure_case_briefings(None)
    assert client.get(endpoint()).json()["status"] == "unavailable"
    assert client.get("/api/console/cases/" + NEW_CASE).status_code == 200
    assert state["model_calls"] == 0


def test_generate_review_and_report_share_same_draft_and_preserve_source_verdict(configured):
    client, state, _, store = configured
    before = client.get("/api/console/cases/" + NEW_CASE).json()
    generated = client.post(endpoint(), json={})
    assert generated.status_code == 200
    draft = generated.json()["briefing_draft"]
    assert draft["case_id"] == NEW_CASE and draft["review_status"] == "NOT_REVIEWED"
    assert len(draft["briefing"]["questions"]) == 2 and draft["references"][0]["id"] == "E1"
    assert state["model_calls"] == state["session_entries"] == state["session_exits"] == 1
    assert "PRIVATE_NATIVE_RESPONSE" not in generated.text
    reviewed = client.post(endpoint() + "/review", json=review_payload(draft))
    assert reviewed.status_code == 200
    current = reviewed.json()["briefing_draft"]
    assert current["review_status"] == "ACCEPTED" and current["briefing"] == draft["briefing"]
    assert current["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert current["review"]["case_verdict_changed"] is False and current["review"]["actions_created"] == 0
    assert client.get(endpoint()).json()["briefing_draft"] == current
    detail = client.get("/api/console/cases/" + NEW_CASE).json()
    report = client.get("/api/reports/incident", params={"case_id": NEW_CASE}).json()
    assert detail["case"] == before["case"] and detail["case"]["verdict"] == "UNRESOLVED"
    assert detail["alerts"] == before["alerts"] and detail["intelligence"] == before["intelligence"]
    assert reviewed.json()["report_markdown"] == detail["report_markdown"] == report["report_markdown"]
    assert module._md(draft["briefing"]["summary"]) in report["report_markdown"]
    assert "AI 조사 브리핑 — 채택" in report["report_markdown"]
    assert CaseAIReviewStore(store.path, allowed_case_ids=store.allowed_case_ids).latest(NEW_CASE, draft["draft_sha256"]) == current["review"]
    assert state["model_calls"] == 1


def test_reply_rejects_a_fresh_report_bound_to_a_different_input(configured, monkeypatch):
    _, _, service, _ = configured
    envelope = service.generate(NEW_CASE)
    original = api.console_case

    def changed_report(case_id):
        detail = json.loads(original(case_id).body)
        detail["ai_briefing"]["briefing_draft"]["input_sha256"] = "f" * 64
        return api.JSONResponse(content=detail)

    monkeypatch.setattr(api, "console_case", changed_report)
    with pytest.raises(module.CaseBriefingChanged):
        api._briefing_reply(NEW_CASE, envelope)


@pytest.mark.parametrize("headers", [{}, {"Origin": "https://untrusted.invalid", "X-Aegis-Review": "local"}, {"Origin": ORIGIN}])
def test_missing_origin_or_intent_cannot_generate_or_write_review(configured, headers):
    _, state, _, store = configured
    with TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56001)) as bare:
        assert bare.post(endpoint(), json={}, headers=headers).status_code == 403
        assert bare.post(endpoint() + "/review", json=review_payload({"draft_sha256": "a" * 64}), headers=headers).status_code == 403
    assert state["model_calls"] == 0 and not store.path.exists()


def test_unknown_body_fields_are_rejected_without_reflecting_private_values(configured):
    client, state, _, store = configured
    sentinel = "PRIVATE_REQUEST_PAYLOAD_MUST_NOT_LEAK"
    response = client.post(endpoint(), json={"model": sentinel, "prompt": sentinel})
    assert response.status_code == 422 and sentinel not in response.text
    assert state["model_calls"] == 0 and not store.path.exists()


def test_shared_model_lock_blocks_both_new_briefing_and_old_analysis_without_dispatch(configured):
    client, state, _, _ = configured
    assert api._CASE_MODEL_LOCK.acquire(blocking=False)
    try:
        assert client.post(endpoint(), json={}).status_code == 409
        assert client.post("/api/console/cases/diagnostic-20261124/ai-analysis", json={}).status_code == 409
    finally:
        api._CASE_MODEL_LOCK.release()
    assert state["model_calls"] == state["session_entries"] == 0


def test_changed_knowledge_or_corrupted_cached_draft_cannot_be_reviewed(configured):
    client, state, service, store = configured
    draft = client.post(endpoint(), json={}).json()["briefing_draft"]
    state["knowledge"] = "different reviewed knowledge input"
    assert client.get(endpoint()).json()["briefing_draft"] is None
    assert client.post(endpoint() + "/review", json=review_payload(draft)).status_code == 409
    assert not store.path.exists() and state["model_calls"] == 1
    fresh = client.post(endpoint(), json={}).json()["briefing_draft"]
    service._drafts[NEW_CASE]["briefing"]["summary"] = "바뀐 캐시 내용입니다."
    assert client.post(endpoint() + "/review", json=review_payload(fresh)).status_code == 409
    assert not store.path.exists()


def test_generation_failure_has_safe_error_no_substituted_output_and_core_case_remains_available(configured, monkeypatch):
    client, state, _, store = configured
    def fail(_provider, _prepared):
        state["model_calls"] += 1
        raise OSError("PRIVATE_MODEL_ENDPOINT_OR_LOG_PATH")
    monkeypatch.setattr(module, "generate_briefing", fail)
    response = client.post(endpoint(), json={})
    assert response.status_code == 503
    assert response.json()["briefing_draft"] is None and "PRIVATE_MODEL_ENDPOINT" not in response.text
    assert client.get("/api/console/cases/" + NEW_CASE).status_code == 200
    assert state["model_calls"] == state["session_exits"] == 1 and not store.path.exists()


def test_unknown_case_does_not_expose_an_unregistered_source_or_dispatch_model(configured):
    client, state, _, _ = configured
    response = client.get(endpoint("unregistered-case"))
    assert response.status_code == 404 and state["model_calls"] == 0
    assert "references" not in json.dumps(response.json())
