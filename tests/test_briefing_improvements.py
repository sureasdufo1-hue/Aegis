"""Synthetic admitted briefing boundary; no native model, traffic or Lab gate."""
from copy import deepcopy

import pytest

import dashboard.briefing_improvements as module
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
)
from dashboard.briefing_improvements import CASE_ID, BriefingImprovementService
from dashboard.case_ai_review import CaseAIReviewStore, _digest, canonical_draft_sha256
from dashboard.case_briefing import CaseBriefingService
from dashboard.case_feedback import CaseFeedbackStore, FeedbackUnavailable, build_feedback_candidate
from dashboard.reviewed_ai_archive import canonical_sha256


@pytest.fixture
def system(tmp_path, monkeypatch):
    state = {"input_sha256": "2" * 64, "playbook_sha256": "5" * 64, "drift_during_read": False, "reads": 0}
    card = {"case_id": CASE_ID, "origin": "HISTORICAL_MEASURED", "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
            "generator": "REVIEWED_CASE_PROJECTION", "model_executed": False,
            "feedback": {"evidence_refs": ["EV-SYNTHETIC-ONLY"]}, "review": {"verdict": "BENIGN"}}
    state["card"] = card

    def prepare(self, case_id):
        assert case_id == CASE_ID
        return {"case_id": case_id, "input_sha256": state["input_sha256"]}

    def forbidden(*_args, **_kwargs):
        raise AssertionError("No model or source discovery is permitted in this synthetic boundary fixture")

    monkeypatch.setattr(CaseBriefingService, "_prepare", prepare)
    monkeypatch.setattr(module, "read_playbook", lambda _path: (b"# Synthetic playbook\n", state["playbook_sha256"]))
    reviews = CaseAIReviewStore(tmp_path / "reviews.json", allowed_case_ids={CASE_ID})
    briefing = CaseBriefingService(source_loader=forbidden, allowed_case_ids={CASE_ID},
                                   review_store=reviews, provider_session=None)
    proof = {"proof_sha256": "3" * 64, "server_version": VERSION, "model_name": MODEL,
             "model_manifest_sha256": MANIFEST_SHA256, "executable_sha256": EXE_SHA256,
             "approved_lock_sha256": APPROVED_LOCK_SHA256, "adr_id": "ADR-019", "model_identity_verified": True}
    draft = {"kind": "AI_INVESTIGATION_BRIEFING", "case_id": CASE_ID, "source_origin": "HISTORICAL_MEASURED",
             "model_executed": True, "input_sha256": "2" * 64, "runtime_identity": proof,
             "model_info": {"model_executed": True, "is_mock": False, "model_identity_verified": True,
                            "input_sha256": "2" * 64, "runtime_identity": deepcopy(proof)},
             "briefing": {"summary": "합성 fixture의 원 초안입니다."}, "actions_created": 0,
             "approval_requests": [], "global_gates": "BLOCKED"}
    draft["draft_sha256"] = canonical_draft_sha256(draft, allowed_case_ids={CASE_ID})
    briefing._drafts[CASE_ID] = draft
    directory = tmp_path / "candidates"
    directory.mkdir()
    store = CaseFeedbackStore(directory, allowed_case_ids={CASE_ID})
    service = BriefingImprovementService(briefing, store)

    def source(case_id):
        assert case_id == CASE_ID
        state["reads"] += 1
        result = deepcopy(state["card"])
        if state["drift_during_read"] and state["reads"] % 2 == 0:
            result["changed"] = True
        return result, {}

    def review(decision="ACCEPT"):
        previous = reviews.latest(CASE_ID, draft["draft_sha256"])
        return reviews.append(case_id=CASE_ID, draft_sha256=draft["draft_sha256"], input_sha256=draft["input_sha256"],
                              runtime_proof_sha256=proof["proof_sha256"], decision=decision,
                              reviewer="SYNTHETIC local reviewer", reason="합성 근거와 초안의 비교 의견입니다.",
                              previous_review_id=previous["review_id"] if previous else None)

    def create(accepted, **changes):
        args = {"draft_sha256": draft["draft_sha256"], "review_id": accepted["review_id"], "kind": "PLAYBOOK_UPDATE"}
        args.update(changes)
        return service.create(CASE_ID, source, **args)

    return state, service, briefing, reviews, store, source, review, create


def test_current_native_review_binds_idempotent_same_format_without_changing_source_or_journal(system):
    state, service, briefing, reviews, store, source, review, create = system
    accepted = review()
    raw_reviews, original_draft, original_card = reviews.path.read_bytes(), deepcopy(briefing._drafts), deepcopy(state["card"])
    first = create(accepted)["candidates"][0]
    raw = (store.directory / (first["candidate_id"] + ".json")).read_bytes()
    again = create(accepted)["candidates"][0]
    assert again == first and len(store.list()) == 1
    assert first["source_sha256"] == canonical_sha256(original_card)
    assert first["review_entry_sha256"] == accepted["entry_sha256"] and first["binding_status"] == "CURRENT"
    assert first["runtime_proof_sha256"] == "3" * 64 and first["playbook"]["sha256"] == "5" * 64
    assert first["schema_version"] == 1 and first["status"] == "PROPOSAL_ONLY" and first["applied"] is False
    assert first["actions_created"] == 0 and first["case_verdict_changed"] is False and first["knowledge_promoted"] is False
    assert "Wazuh의 진단" not in first["proposed_change"] and "BENIGN" in first["proposed_change"]
    assert reviews.path.read_bytes() == raw_reviews and briefing._drafts == original_draft and state["card"] == original_card
    restarted = CaseFeedbackStore(store.directory, allowed_case_ids={CASE_ID})
    assert restarted.get(first["candidate_id"])["candidate_id"] == first["candidate_id"]
    assert (store.directory / (first["candidate_id"] + ".json")).read_bytes() == raw
    assert service.list(CASE_ID, source)["writable"] is True


def test_accepted_questions_preserve_native_text_scoped_references_and_review(system):
    _, service, briefing, reviews, store, source, review, _ = system
    draft = briefing._drafts[CASE_ID]
    questions = [
        {"question": "관련 사건과 어떤 관측 차이가 있나요?", "reason": "같은 규칙만으로 같은 사건을 단정하지 않습니다.",
         "evidence_refs": ["E1", "R1"]},
        {"question": "기존 지식의 한계를 어떻게 확인할까요?", "reason": "참고 지식은 현재 사례의 증명이 아닙니다.",
         "evidence_refs": ["E1", "K1"]},
    ]
    draft["briefing"]["questions"] = deepcopy(questions)
    draft["references"] = [{"id": value} for value in ("E1", "R1", "K1")]
    draft["draft_sha256"] = canonical_draft_sha256(draft, allowed_case_ids={CASE_ID})
    accepted = review()
    before = reviews.path.read_bytes(), deepcopy(briefing._drafts)
    result = service.accepted_questions(CASE_ID, source)
    assert result["questions"] == questions
    assert result["binding"]["review_id"] == accepted["review_id"]
    assert result["binding"]["review_entry_sha256"] == accepted["entry_sha256"]
    result["questions"][0]["question"] = "읽은 값을 수정해도 원 모델 초안은 그대로입니다."
    assert (reviews.path.read_bytes(), briefing._drafts) == before
    assert store.list() == []
    review("REJECT")
    with pytest.raises(FeedbackUnavailable):
        service.accepted_questions(CASE_ID, source)


def test_unreviewed_questions_are_never_exposed_as_accepted(system):
    _, service, _, _, store, source, _, _ = system
    with pytest.raises(FeedbackUnavailable):
        service.accepted_questions(CASE_ID, source)
    assert store.list() == []


def test_latest_reject_keeps_old_candidate_stale_and_blocks_old_accept(system):
    _, service, _, _, store, source, review, create = system
    accepted = review()
    first = create(accepted)["candidates"][0]
    rejected = review("REJECT")
    value = service.list(CASE_ID, source)
    assert value["basis"]["review_id"] == rejected["review_id"] and value["writable"] is False
    assert value["candidates"][0]["binding_status"] == "STALE"
    with pytest.raises(FeedbackUnavailable):
        create(accepted)
    assert store.get(first["candidate_id"])["review_id"] == accepted["review_id"] and len(store.list()) == 1


@pytest.mark.parametrize("drift", ["input", "source", "playbook"])
def test_source_input_or_playbook_drift_never_reuses_old_candidate_as_current(system, drift):
    state, service, _, _, store, source, review, create = system
    accepted = review()
    first = create(accepted)["candidates"][0]
    if drift == "input":
        state["input_sha256"] = "a" * 64
    elif drift == "source":
        state["card"]["new_observation"] = "Synthetic changed source"
    else:
        state["playbook_sha256"] = "a" * 64
    value = service.list(CASE_ID, source)
    assert value["candidates"][0]["binding_status"] == "STALE"
    assert store.get(first["candidate_id"])["candidate_id"] == first["candidate_id"]
    if drift == "input":
        with pytest.raises(FeedbackUnavailable):
            create(accepted)


def test_source_change_during_basis_read_is_readonly_unavailable(system):
    state, service, _, _, store, source, review, create = system
    accepted = review()
    state["drift_during_read"] = True
    result = service.list(CASE_ID, source)
    assert result["source_status"] == "UNAVAILABLE" and result["writable"] is False
    with pytest.raises(FeedbackUnavailable):
        create(accepted)
    assert store.list() == []


def test_unreviewed_basis_is_available_but_readonly_and_does_not_create_files(system):
    _, service, _, _, store, source, _, _ = system
    result = service.list(CASE_ID, source)
    assert result["source_status"] == "AVAILABLE" and result["basis"] is None and result["writable"] is False
    assert list(store.directory.iterdir()) == []


@pytest.mark.parametrize("fault", ["proof", "draft", "inflight"])
def test_invalid_runtime_draft_or_generation_inflight_cannot_create_candidate(system, fault):
    _, service, briefing, _, store, source, review, create = system
    accepted = review()
    if fault == "proof":
        draft = briefing._drafts[CASE_ID]
        draft["runtime_identity"]["server_version"] = "OTHER"
        draft["model_info"]["runtime_identity"] = deepcopy(draft["runtime_identity"])
        draft["draft_sha256"] = canonical_draft_sha256(draft, allowed_case_ids={CASE_ID})
    elif fault == "draft":
        briefing._drafts[CASE_ID]["briefing"]["summary"] = "합성 변조 문장"
    else:
        briefing._inflight.add(CASE_ID)
    assert service.list(CASE_ID, source)["writable"] is False
    with pytest.raises(FeedbackUnavailable):
        create(accepted)
    assert store.list() == []


def test_forbidden_kind_case_and_scope_are_rejected(system):
    _, service, briefing, _, store, source, review, create = system
    accepted = review()
    with pytest.raises(FeedbackUnavailable):
        create(accepted, kind="DETECTION_TUNING")
    with pytest.raises(FeedbackUnavailable):
        service.create("web-sql-20261125", source, draft_sha256="1" * 64, review_id=accepted["review_id"], kind="PLAYBOOK_UPDATE")
    with pytest.raises(FeedbackUnavailable):
        CaseFeedbackStore(store.directory, allowed_case_ids={"arbitrary-case"})
    with pytest.raises(ValueError):
        BriefingImprovementService(briefing, CaseFeedbackStore(store.directory))
    assert store.list() == []


def test_default_old_scope_keeps_legacy_format_and_does_not_admit_new_case(system, tmp_path):
    _, _, _, _, new_store, _, review, create = system
    accepted = review()
    row = create(accepted)["candidates"][0]
    bound = {key: value for key, value in row.items() if key not in {"candidate_id", "created_at_utc", "binding_status", "binding_reason"}}
    directory = tmp_path / "legacy"
    directory.mkdir()
    legacy = CaseFeedbackStore(directory)
    assert legacy.allowed_case_ids == frozenset({"web-sql-20261125", "diagnostic-20261124"})
    with pytest.raises(FeedbackUnavailable):
        legacy.create(bound)
    old_review = deepcopy(accepted)
    old_review["case_id"] = "web-sql-20261125"
    old_review["entry_sha256"] = _digest({key: value for key, value in old_review.items() if key != "entry_sha256"})
    args = {key: value for key, value in bound.items() if key in {
        "case_id", "evidence_refs", "source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256",
        "kind", "lesson", "proposed_change", "expected_result", "playbook"}}
    args.update(case_id="web-sql-20261125", review=old_review)
    payload = build_feedback_candidate(**args)
    assert payload == build_feedback_candidate(**args, allowed_case_ids=legacy.allowed_case_ids)
    old = legacy.create(payload)
    assert old["schema_version"] == 1 and CaseFeedbackStore(directory).get(old["candidate_id"]) == old
    assert new_store.allowed_case_ids == frozenset({CASE_ID})
