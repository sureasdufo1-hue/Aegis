"""Synthetic proposal/currentness contracts; no native model or source evidence."""
from contextlib import nullcontext
from copy import deepcopy
from types import SimpleNamespace

import pytest
from test_observation_briefing import synthetic_result
from test_observation_intelligence import build, work

import analyzer.ai.observation_briefing as model
import dashboard.observation_improvements as module
from dashboard.case_feedback import FeedbackConflict, FeedbackUnavailable
from dashboard.investigation_checklist import admit_basis, apply_responses, checklist_view
from dashboard.investigation_work_api import WorkConsole
from dashboard.observation_briefing import ObservationBriefingController, ObservationBriefingService
from dashboard.observation_improvements import (
    ObservationFeedbackStore,
    ObservationImprovementService,
)


@pytest.fixture
def system(tmp_path, monkeypatch):
    selected = work()
    selected.update(revision=2, status="WAITING", source_binding_status="UNAVAILABLE")
    directory = tmp_path / "reviews"; directory.mkdir()
    candidate_directory = tmp_path / "proposals"; candidate_directory.mkdir()
    monkeypatch.setattr(model, "_reviewed_knowledge", lambda _row: ([], "NO_APPLICABLE_REVIEWED_KNOWLEDGE"))
    monkeypatch.setattr(ObservationBriefingService, "_generate_prepared", lambda _self, _p, prepared: synthetic_result(prepared))
    controller = ObservationBriefingController(work_loader=lambda _wid: selected,
        intelligence_loader=lambda _wid: build(selected), review_directory=directory,
        provider_session=lambda: nullcontext(object()))
    draft = controller.generate(selected["work_id"])["briefing_draft"]
    controller.review(selected["work_id"], SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT",
        reviewer="SYNTHETIC local reviewer", reason="합성 초안의 별도 로컬 검토입니다.",
        corrected_summary=None, previous_review_id=None))
    basis = admit_basis(controller.accepted_questions(selected["work_id"]),
        selected["context"]["source_context_sha256"], selected["context"]["subject_id"])
    selected["investigation_checklist"] = apply_responses(basis, [
        {"question_id": row["question_id"], "status": "UNKNOWN",
         "answer": "현재 보존 자료로 신원·영향을 확인할 수 없습니다.", "answer_evidence_refs": []}
        for row in basis["items"]])
    store = ObservationFeedbackStore(candidate_directory, allowed_observation_ids={selected["context"]["subject_id"]})

    def questions(_wid):
        current = controller.accepted_questions(selected["work_id"])
        current = admit_basis(current, selected["context"]["source_context_sha256"], selected["context"]["subject_id"]) if current else None
        return WorkConsole._questions_payload(selected, checklist_view(
            selected, current, retained_observation_current=current is not None))

    service = ObservationImprovementService(lambda _wid: selected, lambda _wid: build(selected),
        controller.get, questions, store=store)
    return SimpleNamespace(work=selected, controller=controller, store=store, service=service, questions=questions)


def create(system):
    current = system.service.get(system.work["work_id"])
    return system.service.create(system.work["work_id"], expected_revision=system.work["revision"],
                                 basis_sha256=current["basis_sha256"], kind="PLAYBOOK_UPDATE")


def test_current_saved_unknown_answers_create_only_dedup_and_restart_without_admission(system):
    before = deepcopy(system.work)
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "AVAILABLE" and current["candidate_writable"] is True
    assert current["source_origin"] == "NOT_VERIFIED" and len(current["questions"]) == 2
    assert all(row["status"] == "UNKNOWN" for row in current["questions"])
    envelope = create(system); candidate = envelope["candidates"][0]
    assert candidate["binding_status"] == "CURRENT"
    row = candidate["record"]
    assert row["scope"] == "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE"
    assert row["questions"] == system.work["investigation_checklist"]["items"]
    assert row["status"] == "PROPOSAL_ONLY" and row["applied"] is False
    assert row["actions_created"] == 0 and row["approval_requests"] == []
    assert row["case_verdict_changed"] is False and row["knowledge_promoted"] is False
    assert row["counts_as_accepted_alert"] is False and row["incident_verdict"] == "UNRESOLVED"
    path = system.store.directory / (row["candidate_id"] + ".json")
    raw = path.read_bytes()
    assert create(system)["candidates"] == envelope["candidates"]
    restored = ObservationFeedbackStore(system.store.directory, allowed_observation_ids=system.store.allowed_observation_ids)
    assert restored.list() == [row] and restored.get(row["candidate_id"]) == row
    assert path.read_bytes() == raw and system.work == before


def test_new_model_record_inquiry_flows_through_accepted_questions_saved_answers_candidate_and_report(tmp_path, monkeypatch):
    from test_observation_briefing import elk_controller

    from analyzer.investigation import _md
    from dashboard.investigation_followup import append_candidate_review_snapshots

    journal, wid, make, current_work = elk_controller(tmp_path, monkeypatch)
    controller = make()
    draft = controller.generate(wid)["briefing_draft"]
    assert controller.accepted_questions(wid) is None
    controller.review(wid, SimpleNamespace(draft_sha256=draft["draft_sha256"], decision="ACCEPT",
        reviewer="Synthetic local reviewer", reason="Synthetic review of the model-authored record plan only.",
        corrected_summary=None, previous_review_id=None))
    current = current_work(wid)
    basis = admit_basis(controller.accepted_questions(wid), current["context"]["source_context_sha256"], current["context"]["subject_id"])
    answered = apply_responses(basis, [{"question_id": row["question_id"], "status": "UNKNOWN",
        "answer": "현재 보존 자료에 해당 기록이 없어 미확인입니다.", "answer_evidence_refs": []} for row in basis["items"]])
    journal.save_checklist(wid, expected_revision=current["revision"], actor="Synthetic analyst",
                          reason="Record unknown answers without changing source or verdict", checklist=answered)

    def questions(_wid):
        work = current_work(wid)
        current = admit_basis(controller.accepted_questions(wid), work["context"]["source_context_sha256"], work["context"]["subject_id"])
        return WorkConsole._questions_payload(work, checklist_view(work, current, retained_observation_current=True))

    directory = tmp_path / "record-plan-proposals"
    directory.mkdir()
    store = ObservationFeedbackStore(directory, allowed_observation_ids={current["context"]["subject_id"]})
    service = ObservationImprovementService(current_work, controller.intelligence_loader, controller.get, questions, store=store)
    view = service.get(wid)
    assert view["basis_status"] == "AVAILABLE" and view["candidate_writable"]
    result = service.create(wid, expected_revision=current_work(wid)["revision"], basis_sha256=view["basis_sha256"], kind="PLAYBOOK_UPDATE")
    candidate = result["candidates"][0]["record"]
    assert candidate["questions"] == answered["items"] and candidate["applied"] is False
    assert candidate["actions_created"] == 0 and candidate["case_verdict_changed"] is False
    assert store.list() == [candidate]
    report = append_candidate_review_snapshots("Existing report", result)
    for question in candidate["questions"]:
        assert question["investigation"]["record_type"] in report and question["investigation"]["correlate_by"] in report
        assert report.count(_md(question["investigation"]["purpose"])) == 1
    assert "앱 작성 미실행" in report and journal.get(wid)["latest"]["context"]["source_origin"] == "NOT_VERIFIED"


@pytest.mark.parametrize("change", [
    lambda value: value.update(revision=value["revision"] + 1),
    lambda value: value["investigation_checklist"]["items"][0].update(answer="추가 대조 근거도 현재 없습니다."),
])
def test_work_revision_or_saved_answer_change_keeps_old_bytes_and_marks_stale(system, change):
    old = create(system)["candidates"][0]["record"]
    path = system.store.directory / (old["candidate_id"] + ".json"); raw = path.read_bytes()
    change(system.work)
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "AVAILABLE"
    assert current["basis_sha256"] != old["basis_sha256"]
    assert current["candidates"][0]["binding_status"] == "STALE" and path.read_bytes() == raw
    with pytest.raises(FeedbackConflict):
        system.service.create(system.work["work_id"], expected_revision=old["work_revision"],
                              basis_sha256=old["basis_sha256"], kind="PLAYBOOK_UPDATE")


def test_later_review_rejection_revokes_writes_preserves_candidate_and_saved_questions(system):
    old = create(system)["candidates"][0]["record"]
    draft = system.controller.get(system.work["work_id"])["briefing_draft"]
    system.controller.review(system.work["work_id"], SimpleNamespace(draft_sha256=draft["draft_sha256"],
        decision="REJECT", reviewer="SYNTHETIC local reviewer", reason="현재 합성 초안을 기각합니다.",
        corrected_summary=None, previous_review_id=draft["review"]["review_id"]))
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "NOT_ACCEPTED" and current["candidate_writable"] is False
    assert current["basis_sha256"] is None and current["questions"] == old["questions"]
    assert current["candidates"][0]["binding_status"] == "STALE"


def test_closed_work_is_readable_but_cannot_create(system):
    create(system)
    system.work["status"] = "CLOSED"; system.work["revision"] += 1
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "AVAILABLE" and current["candidate_writable"] is False
    assert current["allowed_kinds"] == [] and current["candidates"][0]["binding_status"] == "STALE"
    with pytest.raises(FeedbackUnavailable):
        create(system)


def test_no_store_keeps_valid_basis_and_questions_without_registration(system):
    system.service.store = None
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "NOT_CONFIGURED" and current["basis_sha256"]
    assert current["candidate_writable"] is False and current["candidates"] == []
    assert len(current["questions"]) == 2
    with pytest.raises(FeedbackUnavailable):
        create(system)


@pytest.mark.parametrize("remove", [False, True])
def test_unfinished_or_unsaved_answers_never_create_candidate(system, remove):
    if remove:
        del system.work["investigation_checklist"]
    else:
        system.work["investigation_checklist"]["items"][0].update(status="IN_PROGRESS", answer=None, answer_evidence_refs=[])
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "STALE" and current["candidate_writable"] is False
    assert system.store.list() == []


def test_existing_alias_evidence_recorded_is_not_verdict_or_operational_approval(system):
    item = system.work["investigation_checklist"]["items"][0]
    item.update(status="EVIDENCE_RECORDED", answer="기존 관측 별칭만 인용하며 현재 자산 신원은 미확인입니다.",
                answer_evidence_refs=[item["evidence_refs"][0]])
    row = create(system)["candidates"][0]["record"]
    assert row["questions"][0]["status"] == "EVIDENCE_RECORDED"
    assert row["counts_as_accepted_alert"] is False and row["incident_verdict"] == "UNRESOLVED"
    item["answer_evidence_refs"] = ["invented-new-pcap"]
    assert system.service.get(system.work["work_id"])["candidate_writable"] is False


def test_missing_playbook_or_current_source_is_unavailable_without_fallback(system, monkeypatch):
    old = create(system)["candidates"][0]["record"]
    def unavailable(_path):
        raise FeedbackUnavailable("SYNTHETIC unavailable")
    monkeypatch.setattr(module, "read_playbook", unavailable)
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "UNAVAILABLE" and current["playbook"]["sha256"] is None
    assert current["candidate_writable"] is False and current["candidates"][0]["record"] == old
    assert current["candidates"][0]["binding_status"] == "UNAVAILABLE"


def test_fixed_playbook_revision_makes_previous_candidate_stale(system, monkeypatch):
    old = create(system)["candidates"][0]["record"]
    monkeypatch.setattr(module, "read_playbook", lambda _path: (b"SYNTHETIC revised supplement", "f" * 64))
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "AVAILABLE" and current["basis_sha256"] != old["basis_sha256"]
    assert current["candidates"][0]["binding_status"] == "STALE"
    assert current["candidates"][0]["record"]["playbook"] == old["playbook"]


def test_store_failure_is_not_zero_proposals_or_success(system, monkeypatch):
    def unavailable(_oid):
        raise FeedbackUnavailable("SYNTHETIC private storage failure")
    monkeypatch.setattr(system.store, "list", unavailable)
    current = system.service.get(system.work["work_id"])
    assert current["basis_status"] == "UNAVAILABLE" and current["candidate_writable"] is False
    assert current["candidates"] == [] and current["allowed_kinds"] == []


def test_current_question_mismatch_and_wrong_pins_fail_closed(system):
    original = system.service.questions_loader
    def mismatch(wid):
        current = original(wid)
        current["checklist"]["items"][0]["answer"] = "저장되지 않은 답변입니다."
        return current
    system.service.questions_loader = mismatch
    assert system.service.get(system.work["work_id"])["basis_status"] == "STALE"
    system.service.questions_loader = original
    original_briefing = system.service.briefing_loader
    def proof_changed(wid):
        current = original_briefing(wid)
        current["briefing_draft"]["runtime_identity"]["server_version"] = "unapproved"
        current["briefing_draft"]["draft_sha256"] = module.canonical_draft_sha256(
            current["briefing_draft"], allowed_case_ids={system.work["context"]["subject_id"]})
        return current
    system.service.briefing_loader = proof_changed
    assert system.service.get(system.work["work_id"])["candidate_writable"] is False
    assert system.store.list() == []


def test_concurrent_change_after_publication_is_conflict_with_immutable_history(system, monkeypatch):
    write = system.store.create
    def mutate(payload):
        record = write(payload)
        system.work["revision"] += 1
        return record
    monkeypatch.setattr(system.store, "create", mutate)
    with pytest.raises(FeedbackConflict):
        create(system)
    assert len(system.store.list()) == 1
    assert system.service.get(system.work["work_id"])["candidates"][0]["binding_status"] == "STALE"


def test_explicit_observation_scope_and_exact_record_authority_are_required(system, tmp_path):
    with pytest.raises(FeedbackUnavailable):
        ObservationFeedbackStore(tmp_path, allowed_observation_ids={"web-sql-20261126-01"})
    row = create(system)["candidates"][0]["record"]
    payload = {key: value for key, value in row.items() if key not in {"candidate_id", "created_at_utc"}}
    for changes in ({"actions_created": 1}, {"kind": "DETECTION_TUNING"}, {"applied": True},
                    {"counts_as_accepted_alert": True}, {"incident_verdict": "BENIGN"},
                    {"observation_id": "obs-" + "f" * 64}):
        changed = {**payload, **changes}
        with pytest.raises(FeedbackUnavailable):
            system.store.create(changed)
    assert len(system.store.list()) == 1
