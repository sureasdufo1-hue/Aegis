"""SYNTHETIC generation fixtures and a real temporary review journal; no model I/O."""
import hashlib
import json
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest

import dashboard.case_briefing as module
from dashboard.case_ai_review import CaseAIReviewStore, ReviewConflict, canonical_draft_sha256
from dashboard.case_briefing import CaseBriefingBusy, CaseBriefingChanged, CaseBriefingError

CASE = "web-sql-20261126-01"
OTHER = "diagnostic-20261124"
SCOPE = frozenset({CASE, OTHER})


def synthetic_prepare(detail, related, revision="reviewed-v1"):
    context = {"selected": detail["case"], "related_cases": related["cases"],
               "reviewed_knowledge": [{"revision": revision}]}
    raw = json.dumps(context, sort_keys=True, ensure_ascii=False).encode()
    references = [{"id": "E1", "kind": "SELECTED_CASE", "case_id": detail["case"]["id"],
                   "label": "합성 시험의 선택 사건", "sha256": hashlib.sha256(raw).hexdigest(),
                   "evidence_refs": [detail["case"]["evidence_id"]]}]
    for index, case in enumerate(related["cases"][:3], 1):
        references.append({"id": f"R{index}", "kind": "RELATED_CASE", "case_id": case["id"],
                           "label": case.get("title", "합성 관련 기록"),
                           "sha256": hashlib.sha256(json.dumps(case, sort_keys=True).encode()).hexdigest(),
                           "evidence_refs": case.get("evidence_refs", ["EV-ANALYSIS-999"])})
    references.append({"id": "K1", "kind": "REVIEWED_KNOWLEDGE", "case_id": None,
                       "label": "합성 검토 지식", "sha256": hashlib.sha256(revision.encode()).hexdigest(),
                       "evidence_refs": ["synthetic-reviewed-fragment"]})
    return {"case_id": detail["case"]["id"], "context": context, "references": references,
            "input_sha256": hashlib.sha256(raw).hexdigest(), "knowledge_status": "SYNTHETIC_TEST_REFERENCE"}


def synthetic_result(_provider, prepared):
    return {"briefing": {"summary": "합성 시험의 보존 사건과 관련 기록을 구분해 조사하는 한국어 초안입니다.",
                         "summary_refs": [item["id"] for item in prepared["references"]], "questions": [
                             {"question": "선택 사건의 요청 조건은 무엇인가요?", "reason": "기록된 조건을 구분하기 위해서입니다.", "evidence_refs": ["E1"]},
                             {"question": "관련 기록과 다른 관측 내용은 무엇인가요?", "reason": "사건의 차이를 비교하기 위해서입니다.", "evidence_refs": ["E1"]},
                         ], "unknowns": ["현재 운영 상태는 이 합성 시험의 대상이 아닙니다."]},
            "model_info": {"model_executed": True, "is_mock": False,
                           "model_name": "qwen2.5:7b-instruct-q4_K_M",
                           "runtime_identity": {"proof_sha256": "b" * 64},
                           "input_sha256": prepared["input_sha256"]},
            "raw_output": "PRIVATE_NATIVE_RESPONSE_NOT_FOR_DRAFT_EXPORT"}


@pytest.fixture
def setup(tmp_path, monkeypatch):
    state = {"case": {"id": CASE, "evidence_id": "EV-E2E-999", "verdict": "UNRESOLVED"},
             "related": [{"id": OTHER, "observed": "unchanged"}], "knowledge": "reviewed-v1"}
    calls = {"sessions": 0, "closed": 0, "generate": 0}

    def source_loader(case_id):
        case = {**deepcopy(state["case"]), "id": case_id}
        return {"case": case}, {"cases": deepcopy(state["related"])}

    def prepare(detail, related):
        return synthetic_prepare(detail, related, state["knowledge"])

    def generate(provider, prepared):
        calls["generate"] += 1
        return synthetic_result(provider, prepared)

    @contextmanager
    def session():
        calls["sessions"] += 1
        try:
            yield object()
        finally:
            calls["closed"] += 1

    monkeypatch.setattr(module, "prepare_briefing", prepare)
    monkeypatch.setattr(module, "generate_briefing", generate)
    # Minimal synthetic prepare/generate stubs test cache/reviews, not dispatch inspection.
    # Actual typed payload admission is covered in test_briefing_security_preservation.
    monkeypatch.setattr(module.CaseBriefingService, "_inspect_generation_input", lambda _self, _prepared: {})
    store = CaseAIReviewStore(tmp_path / "briefing-review.json", allowed_case_ids=SCOPE)
    service = module.CaseBriefingService(source_loader=source_loader, allowed_case_ids=SCOPE,
                                         review_store=store, provider_session=session)
    return SimpleNamespace(state=state, calls=calls, service=service, store=store, session=session, loader=source_loader)


def review_body(draft, **changes):
    fields = {"draft_sha256": draft["draft_sha256"], "decision": "ACCEPT", "reviewer": "합성 검토자",
              "reason": "합성 시험의 근거를 대조한 로컬 검토입니다.",
              "corrected_summary": "검토자 수정 의견이며 원 모델 출력과 구분합니다.", "previous_review_id": None}
    fields.update(changes)
    return SimpleNamespace(**fields)


def test_get_does_not_open_provider_generate_or_create_a_journal(setup):
    assert setup.service.get(CASE)["status"] == "ready"
    assert setup.calls == {"sessions": 0, "closed": 0, "generate": 0}
    assert not setup.store.path.exists()
    readonly = module.CaseBriefingService(source_loader=setup.loader, allowed_case_ids=SCOPE)
    assert readonly.get(CASE)["status"] == "unavailable"
    assert readonly.get(CASE)["briefing_draft"] is None


def test_new_case_generation_review_and_report_preserve_original_case_and_model(setup):
    before = deepcopy(setup.state)
    draft = setup.service.generate(CASE)["briefing_draft"]
    assert draft["case_id"] == CASE and draft["model_executed"] is True
    assert len(draft["briefing"]["questions"]) == 2
    assert draft["draft_sha256"] == canonical_draft_sha256(draft, allowed_case_ids=SCOPE)
    assert "PRIVATE_NATIVE_RESPONSE" not in json.dumps(draft)
    original = deepcopy(draft["briefing"])
    reviewed = setup.service.review(CASE, review_body(draft))
    current = reviewed["briefing_draft"]
    assert current["review_status"] == "ACCEPTED" and current["briefing"] == original
    assert current["review"]["case_verdict_changed"] is False
    assert current["review"]["actions_created"] == 0
    assert current["review"]["knowledge_promoted"] is False
    reread = CaseAIReviewStore(setup.store.path, allowed_case_ids=SCOPE)
    assert reread.latest(CASE, draft["draft_sha256"]) == current["review"]
    report = module.append_briefing_markdown("# Original case\n", reviewed)
    assert "AI 조사 브리핑 — 채택" in report and module._md(original["summary"]) in report
    assert "검토자 수정 의견" in report and module._md(current["review"]["reason"]) in report
    assert setup.state == before and setup.calls == {"sessions": 1, "closed": 1, "generate": 1}
    assert setup.service.get(CASE)["briefing_draft"] == current
    assert setup.calls["generate"] == 1


def test_failed_provider_session_exit_does_not_publish_a_successful_draft(setup):
    @contextmanager
    def failing_exit():
        yield object()
        raise RuntimeError("SYNTHETIC_SESSION_EXIT_FAILED")

    setup.service._provider_session = failing_exit
    with pytest.raises(RuntimeError, match="SYNTHETIC_SESSION_EXIT_FAILED"):
        setup.service.generate(CASE)
    assert setup.service.get(CASE)["briefing_draft"] is None
    assert setup.service.get(CASE)["status"] == "ready"


def test_stale_review_revision_is_not_retried_and_rejection_preserves_original(setup):
    draft = setup.service.generate(CASE)["briefing_draft"]
    accepted = setup.service.review(CASE, review_body(draft))["briefing_draft"]
    with pytest.raises(ReviewConflict):
        setup.service.review(CASE, review_body(draft, decision="REJECT"))
    rejected = setup.service.review(CASE, review_body(draft, decision="REJECT",
        previous_review_id=accepted["review"]["review_id"]))["briefing_draft"]
    assert rejected["review_status"] == "REJECTED"
    assert rejected["briefing"] == draft["briefing"]
    assert setup.calls["generate"] == 1


@pytest.mark.parametrize("change", ["selected", "related", "knowledge"])
def test_changed_context_invalidates_cached_draft_and_cannot_accept_old_hash(setup, change):
    draft = setup.service.generate(CASE)["briefing_draft"]
    if change == "selected":
        setup.state["case"]["verdict"] = "BENIGN"
    elif change == "related":
        setup.state["related"][0]["observed"] = "different source"
    else:
        setup.state["knowledge"] = "different reviewed document"
    assert setup.service.get(CASE)["briefing_draft"] is None
    with pytest.raises(CaseBriefingChanged):
        setup.service.review(CASE, review_body(draft))
    assert not setup.store.path.exists() and setup.calls["generate"] == 1


def test_context_change_during_generation_discards_output_and_closes_owned_session(setup, monkeypatch):
    def changing(provider, prepared):
        setup.state["related"].append({"id": "different-case"})
        return synthetic_result(provider, prepared)
    monkeypatch.setattr(module, "generate_briefing", changing)
    with pytest.raises(CaseBriefingChanged):
        setup.service.generate(CASE)
    assert setup.service.get(CASE)["briefing_draft"] is None
    assert setup.calls["sessions"] == setup.calls["closed"] == 1


def test_busy_generation_is_global_and_get_only_observes_state(setup, monkeypatch):
    started, release = threading.Event(), threading.Event()
    def blocked(provider, prepared):
        started.set()
        assert release.wait(3)
        return synthetic_result(provider, prepared)
    monkeypatch.setattr(module, "generate_briefing", blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(setup.service.generate, CASE)
        try:
            assert started.wait(2)
            assert setup.service.get(CASE)["status"] == "generating"
            with pytest.raises(CaseBriefingBusy):
                setup.service.generate(OTHER)
        finally:
            release.set()
        assert future.result(timeout=3)["status"] == "draft"
    assert setup.calls["sessions"] == setup.calls["closed"] == 1


def test_corrupted_cache_and_invalid_model_proof_never_return_a_draft(setup, monkeypatch):
    draft = setup.service.generate(CASE)["briefing_draft"]
    setup.service._drafts[CASE]["briefing"]["summary"] = "바뀐 캐시 내용입니다."
    assert setup.service.get(CASE)["briefing_draft"] is None
    def invalid(provider, prepared):
        value = synthetic_result(provider, prepared)
        value["model_info"]["is_mock"] = True
        return value
    monkeypatch.setattr(module, "generate_briefing", invalid)
    with pytest.raises(CaseBriefingError):
        setup.service.generate(CASE)
    assert setup.service.get(CASE)["briefing_draft"] is None
    assert setup.calls["closed"] == 2 and draft["briefing"]["summary"] != "바뀐 캐시 내용입니다."


def test_constructor_requires_explicit_matching_review_scope_and_unknown_case_never_calls_model(setup):
    with pytest.raises(CaseBriefingError):
        module.CaseBriefingService(source_loader=setup.loader, allowed_case_ids=[CASE], review_store=setup.store)
    with pytest.raises(CaseBriefingError):
        setup.service.get("unregistered-case")
    assert setup.calls["sessions"] == 0
