"""Synthetic manual-record contracts; no live source, model or verdict attestation."""
from copy import deepcopy

import pytest

from dashboard import record_investigation as module
from dashboard.investigation_work import WorkConflict, WorkStore, WorkUnavailable
from dashboard.record_investigation import (
    RecordInvestigationInvalid,
    apply_responses,
    build_basis,
    catalog_options,
    fresh_checklist,
    record_checks_markdown,
    record_checks_view,
    validate_stored,
)


@pytest.fixture
def context():
    return {"subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
            "source_origin": "HISTORICAL_MEASURED", "title": "Synthetic retained context",
            "source_context_sha256": "a" * 64, "evidence_refs": ["EV-TEST-999"],
            "native_facts": {"incident_verdict": "BENIGN"}, "signals": []}


def responses(value):
    return [{key: row[key] for key in ("question_id", "status", "answer", "answer_evidence_refs")}
            for row in value["items"]]


def saved(store, work, checks):
    return store.save_record_checks(work["work_id"], expected_revision=work["revision"],
        actor="Synthetic local analyst", reason="Record a reference-based investigation", record_checks=checks)


@pytest.mark.parametrize("topic", [row["topic"] for row in catalog_options()])
def test_all_catalog_references_form_source_bound_frozen_questions(context, topic):
    basis = build_basis(context, topic)
    value = fresh_checklist(basis)
    assert validate_stored(value, context) == value
    assert basis["scope"] == "APP_AUTHORED_RECORD_REFERENCE_NOT_AI_ADOPTION"
    assert basis["record_review"]["availability"] == "NOT_VERIFIED"
    assert 3 <= len(basis["questions"]) <= 6
    assert all(row["evidence_refs"] == context["evidence_refs"] for row in basis["questions"])
    assert all(row["status"] == "NOT_STARTED" for row in value["items"])


def test_unknown_needs_a_note_and_evidence_recording_needs_existing_refs(context):
    value = fresh_checklist(build_basis(context, "sqli"))
    rows = responses(value)
    rows[0].update(status="UNKNOWN", answer="The retained context does not include the server log.")
    rows[1].update(status="EVIDENCE_RECORDED", answer="Only the retained event reference was reviewed.",
                   answer_evidence_refs=context["evidence_refs"])
    answered = apply_responses(value, rows)
    assert validate_stored(answered, context) == answered
    assert value["items"][0]["status"] == "NOT_STARTED"
    for replacement in (
        {"status": "UNKNOWN", "answer": None},
        {"status": "EVIDENCE_RECORDED", "answer_evidence_refs": []},
        {"status": "EVIDENCE_RECORDED", "answer_evidence_refs": ["EV-OTHER-SOURCE"]},
        {"status": "NOT_STARTED", "answer": "Contradictory saved answer"},
    ):
        broken = deepcopy(rows)
        broken[1].update(replacement)
        with pytest.raises(RecordInvestigationInvalid, match="^WORK_RECORD_CHECKS_INVALID$"):
            apply_responses(value, broken)


@pytest.mark.parametrize("mutation", [
    lambda row: row["basis"]["questions"][0].update(evidence_refs=[{}]),
    lambda row: row["basis"]["record_review"].update(record_types=[{}]),
    lambda row: row["basis"]["record_review"].update(correlate_by=[[]]),
    lambda row: row["basis"]["questions"].__setitem__(0, []),
    lambda row: row["items"][0].update(answer_evidence_refs=[{}]),
    lambda row: row["basis"].update(source_context_sha256="b" * 64),
    lambda row: row["basis"]["questions"][0].update(question="Changed without a matching frozen ID"),
])
def test_malformed_or_cross_source_snapshots_fail_content_free(context, mutation):
    value = fresh_checklist(build_basis(context, "sqli"))
    mutation(value)
    with pytest.raises(RecordInvestigationInvalid, match="^WORK_RECORD_CHECKS_INVALID$"):
        validate_stored(value, context)


def test_empty_reference_context_can_record_unknown_without_inventing_evidence(context):
    context["evidence_refs"] = []
    value = fresh_checklist(build_basis(context, "sqli"))
    rows = responses(value)
    rows[0].update(status="UNKNOWN", answer="This context contains no existing evidence reference.")
    assert validate_stored(apply_responses(value, rows), context)["items"][0]["status"] == "UNKNOWN"
    rows[0].update(status="EVIDENCE_RECORDED")
    with pytest.raises(RecordInvestigationInvalid):
        apply_responses(value, rows)


def test_old_work_read_does_not_register_reference_and_later_edits_preserve_snapshot(tmp_path, context):
    store = WorkStore(tmp_path / "work.json")
    work = store.create(context, actor="Synthetic analyst", reason="Register retained context")
    before = store.path.read_bytes()
    not_selected = record_checks_view(work)
    assert not_selected["status"] == "NOT_SELECTED" and not_selected["basis"] is None
    assert len(not_selected["available_topics"]) == 19 and not not_selected["writable"]
    assert record_checks_view(work, "sqli")["status"] == "AVAILABLE"
    assert store.path.read_bytes() == before and "record_investigation" not in work
    value = fresh_checklist(build_basis(context, "sqli"))
    new = saved(store, work, value)
    later = store.update(work["work_id"], expected_revision=new["revision"], actor="Synthetic analyst",
                         reason="Later ordinary work update", status="WAITING")
    assert later["record_investigation"] == new["record_investigation"] == value
    assert "investigation_checklist" not in later
    assert later["context"] == context and later["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert later["actions_created"] == 0 and not later["verdict_changed"]
    assert "record_investigation" not in store.get(work["work_id"])["history"][0]


def test_history_survives_catalog_change_but_view_is_stale_and_read_only(tmp_path, context, monkeypatch):
    store = WorkStore(tmp_path / "work.json")
    work = store.create(context, actor="Synthetic analyst", reason="Register retained context")
    value = fresh_checklist(build_basis(context, "sqli"))
    row = saved(store, work, value)
    original = module.template_catalog()
    changed = deepcopy(original)
    changed[0]["version"] += "-future"
    monkeypatch.setattr(module, "template_catalog", lambda: changed)
    read = WorkStore(store.path).get(row["work_id"])["latest"]
    assert read["record_investigation"] == value
    checks = record_checks_view(read)
    assert checks["status"] == "STALE" and checks["writable"] is False
    assert checks["basis"] == value["basis"] and checks["basis_sha256"] == value["basis_sha256"]
    markdown = record_checks_markdown(checks)
    assert value["basis_sha256"] in markdown and "AI 채택" in markdown and "원천 검토" in markdown


def test_store_forbids_revision_closed_cross_source_and_replacing_frozen_basis(tmp_path, context):
    store = WorkStore(tmp_path / "work.json")
    work = store.create(context, actor="Synthetic analyst", reason="Register retained context")
    value = fresh_checklist(build_basis(context, "sqli"))
    row = saved(store, work, value)
    before = store.path.read_bytes()
    with pytest.raises(WorkConflict):
        saved(store, work, value)
    with pytest.raises(WorkConflict):
        saved(store, row, fresh_checklist(build_basis(context, "xss")))
    other_context = deepcopy(context)
    other_context["source_context_sha256"] = "c" * 64
    with pytest.raises(WorkUnavailable):
        saved(store, row, fresh_checklist(build_basis(other_context, "sqli")))
    assert store.path.read_bytes() == before
    closed = store.update(row["work_id"], expected_revision=row["revision"], actor="Synthetic analyst",
                          reason="Close local work only", status="CLOSED", closure_summary="Source verdict is unchanged.")
    with pytest.raises(WorkConflict):
        saved(store, closed, value)
