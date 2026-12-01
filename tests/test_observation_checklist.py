"""Pure synthetic acceptance fixtures; no model, reviewer identity or runtime gate."""
from copy import deepcopy

import pytest

from dashboard.investigation_checklist import (
    ChecklistInvalid,
    admit_basis,
    apply_responses,
    checklist_view,
    validate_stored,
)

SUBJECT = "obs-" + "a" * 64


def work():
    return {"status": "IN_PROGRESS", "source_binding_status": "UNAVAILABLE",
            "context": {"subject_type": "observation", "subject_id": SUBJECT,
                        "origin": "unverified", "source_origin": "NOT_VERIFIED",
                        "source_context_sha256": "b" * 64, "evidence_refs": [SUBJECT], "signals": [],
                        "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                                         "incident_verdict": "UNRESOLVED"}}}


def basis(selected=None):
    context = (selected or work())["context"]
    return admit_basis({"binding": {"case_id": context["subject_id"], "source_sha256": "c" * 64,
        "draft_sha256": "d" * 64, "input_sha256": "e" * 64, "runtime_proof_sha256": "f" * 64,
        "review_id": "11111111-1111-4111-8111-111111111111", "review_entry_sha256": "1" * 64},
        "questions": [{"question": "SYNTHETIC 관측과 등록 자산의 시각을 어떻게 구분하나요?",
                       "reason": "현재 신원과 보존된 주소 후보를 구분합니다.", "evidence_refs": ["O1", "A1"]}]},
        context["source_context_sha256"], context["subject_id"])


def answered(selected):
    admitted = basis(selected)
    return apply_responses(admitted, [{"question_id": admitted["items"][0]["question_id"],
        "status": "UNKNOWN", "answer": "SYNTHETIC 현재 자산 신원 근거가 부족해 미확인으로 남깁니다.",
        "answer_evidence_refs": []}])


def test_explicit_current_retained_review_allows_questions_without_fabricating_live_currentness():
    selected = work()
    admitted = basis(selected)
    before = deepcopy((selected, admitted))
    projected = checklist_view(selected, admitted, retained_observation_current=True)
    assert projected["status"] == "AVAILABLE" and projected["writable"] is True
    assert projected["items"] == admitted["items"]
    assert selected["source_binding_status"] == "UNAVAILABLE"
    assert selected["context"]["source_origin"] == "NOT_VERIFIED"
    assert (selected, admitted) == before


@pytest.mark.parametrize("opt_in", [False, None, 1, "true"])
def test_missing_callback_or_nonboolean_opt_in_does_not_activate_observation_questions(opt_in):
    selected = work()
    projected = checklist_view(selected, basis(selected), retained_observation_current=opt_in)
    assert projected == {"status": "NOT_SUPPORTED", "basis_sha256": None, "binding": None,
                         "items": [], "writable": False}


@pytest.mark.parametrize("change", ["review_changed", "revoked", "callback_missing", "unavailable", "wrong_subject", "wrong_source"])
def test_expired_rejected_or_changed_review_keeps_original_answers_read_only(change):
    selected = work()
    selected["investigation_checklist"] = answered(selected)
    stored = deepcopy(selected["investigation_checklist"])
    current, options = basis(selected), {"retained_observation_current": True}
    if change == "review_changed":
        changed_binding = {**current["binding"], "review_entry_sha256": "2" * 64}
        current = admit_basis({"binding": changed_binding, "questions": [
            {key: item[key] for key in ("question", "reason", "evidence_refs")} for item in current["items"]]},
            selected["context"]["source_context_sha256"], SUBJECT)
    elif change == "revoked":
        current = None
    elif change == "callback_missing":
        options["retained_observation_current"] = False
    elif change == "unavailable":
        options["unavailable"] = True
    elif change == "wrong_subject":
        current["binding"]["case_id"] = "obs-" + "c" * 64
    else:
        current["source_context_sha256"] = "3" * 64
    projected = checklist_view(selected, current, **options)
    assert projected["status"] == ("UNAVAILABLE" if change == "unavailable" else "STALE")
    assert projected["writable"] is False and projected["items"] == stored["items"]
    assert projected["binding"] == stored["binding"] and selected["investigation_checklist"] == stored


@pytest.mark.parametrize("change", ["subject", "source", "basis_hash"])
def test_unstored_foreign_or_corrupt_basis_is_not_rendered(change):
    selected, current = work(), basis()
    if change == "subject":
        current["binding"]["case_id"] = "another-subject"
    elif change == "source":
        current["source_context_sha256"] = "4" * 64
    else:
        current["basis_sha256"] = "5" * 64
    projected = checklist_view(selected, current, retained_observation_current=True)
    assert projected["status"] == "UNAVAILABLE" and projected["items"] == []
    assert projected["binding"] is None and projected["writable"] is False


def test_stored_observation_answers_validate_with_original_schema_and_exact_hashes():
    selected = work()
    stored = answered(selected)
    before = deepcopy(stored)
    assert validate_stored(stored, selected["context"]) == before
    assert set(stored) == {"schema_version", "source_context_sha256", "basis_sha256", "binding", "items"}
    assert stored == before and "basis_scope" not in stored
    selected.update(investigation_checklist=stored, status="CLOSED")
    projected = checklist_view(selected, basis(selected), retained_observation_current=True)
    assert projected["status"] == "AVAILABLE" and projected["writable"] is False


@pytest.mark.parametrize("change", ["origin", "source_origin", "accepted", "confirmed"])
def test_observation_authority_cannot_be_promoted_through_stored_checklist(change):
    selected, stored = work(), answered(work())
    if change == "origin":
        selected["context"]["origin"] = "measured"
    elif change == "source_origin":
        selected["context"]["source_origin"] = "HISTORICAL_MEASURED"
    elif change == "accepted":
        selected["context"]["native_facts"]["counts_as_accepted_alert"] = True
    else:
        selected["context"]["signals"] = [{"kind": "CONFIRMED_INCIDENT", "refs": [SUBJECT]}]
    with pytest.raises(ChecklistInvalid, match="WORK_QUESTIONS_INVALID"):
        validate_stored(stored, selected["context"])
    assert checklist_view(selected, basis(), retained_observation_current=True)["status"] == "NOT_SUPPORTED"


def test_case_source_currentness_and_exact_old_schema_remain_independent_of_observation_opt_in():
    selected = work()
    selected["context"].update(subject_type="case", subject_id="synthetic-case", origin="measured",
                               source_origin="HISTORICAL_MEASURED")
    current = basis(selected)
    assert validate_stored(current, selected["context"]) == current
    for binding_status, expected in (("CURRENT", "AVAILABLE"), ("STALE", "STALE"), ("UNAVAILABLE", "UNAVAILABLE")):
        selected["source_binding_status"] = binding_status
        normal = checklist_view(selected, current)
        opted = checklist_view(selected, current, retained_observation_current=True)
        assert normal == opted and normal["status"] == expected
