"""Synthetic work records in temporary files; no producer, model or runtime gate."""

import json
import os
import uuid
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard import investigation_work as module
from dashboard.investigation_work import (
    WorkConflict,
    WorkNotFound,
    WorkStore,
    WorkUnavailable,
    priority_for,
)


@pytest.fixture
def context():
    return {"subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
            "source_origin": "HISTORICAL_MEASURED", "title": "SYNTHETIC 보존 사례 fixture",
            "source_context_sha256": "a" * 64, "evidence_refs": ["EV-ANALYSIS-999", "sha256:" + "b" * 64],
            "native_facts": {"incident_verdict": "BENIGN", "classification_verdict": "FALSE_POSITIVE",
                             "signature": "SYNTHETIC ATTACK marker", "alert_count": 1},
            "signals": [], "observed_at": "2026-11-26T00:00:00Z"}


@pytest.fixture
def store(tmp_path):
    return WorkStore(tmp_path / "investigation-work.private.json")


def create(store, context, **changes):
    return store.create(context, actor="SYNTHETIC local analyst", reason="시험 자료의 후속 조사를 등록합니다.", **changes)


def update(store, row, **changes):
    return store.update(row["work_id"], expected_revision=row["revision"], actor="SYNTHETIC local analyst",
                        reason="시험 근거를 대조한 조사 상태 변경입니다.", **changes)


def asset_origin(context, origin):
    context.update(subject_type="asset", subject_id="fixture-asset", origin=origin,
                   source_origin=module.ORIGINS[origin])
    return context


def signal(context, kind):
    context["signals"] = [{"kind": kind, "refs": [context["evidence_refs"][0]]}]
    return context


def test_empty_reads_never_create_automatic_work_or_journal(store):
    assert store.list() == []
    with pytest.raises(WorkNotFound, match="WORK_NOT_FOUND"):
        store.get(str(uuid.uuid4()))
    assert not store.path.exists()
    assert list(store.path.parent.iterdir()) == []


def test_restart_retains_exact_source_context_and_local_authority_without_effects(store, context):
    original = deepcopy(context)
    row = create(store, context, assignee="SYNTHETIC assignee", next_action="보존 근거를 확인합니다.")
    assert uuid.UUID(row["work_id"]).version == 4
    assert row["revision"] == row["sequence"] == 1 and row["status"] == "NEW"
    assert row["created_at_utc"] == row["recorded_at_utc"] and row["recorded_at_utc"].endswith("Z")
    assert row["context"] == original == context
    assert row["priority"]["level"] == "CONTEXT_REVIEW"
    assert row["principal_trust"] == "LOCAL_SELF_REPORTED" and row["scope"] == "INVESTIGATION_WORK_ONLY"
    assert row["actions_created"] == 0 and row["approval_requests"] == []
    assert row["verdict_changed"] is row["case_verdict_changed"] is row["knowledge_promoted"] is False
    assert WorkStore(store.path).get(row["work_id"]) == {"latest": row, "history": [row]}
    assert WorkStore(store.path).list() == [row]
    context["native_facts"]["incident_verdict"] = "CHANGED CALLER COPY"
    assert store.get(row["work_id"])["latest"]["context"] == original
    assert sorted(path.name for path in store.path.parent.iterdir()) == [store.path.name]


def test_duplicate_subject_origin_context_is_idempotent_even_after_update(store, context):
    first = create(store, context)
    latest = update(store, first, status="WAITING", next_action="별도 증거 확보를 기다립니다.")
    before = store.path.read_bytes()
    duplicate = create(WorkStore(store.path), context, status="IN_PROGRESS", assignee="OTHER LOCAL ACTOR")
    assert duplicate == latest
    assert store.path.read_bytes() == before
    assert len(store.get(first["work_id"])["history"]) == 2


def test_distinct_subject_origin_or_source_context_creates_separate_work(store, context):
    first = create(store, asset_origin(context, "measured"))
    changed = deepcopy(context)
    changed["source_context_sha256"] = "c" * 64
    second = create(store, changed)
    third = create(store, asset_origin(deepcopy(context), "unverified"))
    assert len({first["work_id"], second["work_id"], third["work_id"]}) == 3
    assert len(store.list()) == 3


def test_revisions_keep_global_and_per_work_chain_with_other_items_interleaved(store, context):
    first = create(store, context)
    other_context = deepcopy(context)
    other_context["subject_id"] = "fixture-other-case"
    other = create(store, other_context)
    second = update(store, first, status="IN_PROGRESS")
    assert second["revision"] == 2 and second["sequence"] == 3
    assert second["previous_revision_sha256"] == first["entry_sha256"]
    assert second["previous_entry_sha256"] == other["entry_sha256"]
    assert second["created_at_utc"] == first["created_at_utc"]
    assert store.get(first["work_id"]) == {"latest": second, "history": [first, second]}
    assert json.loads(store.path.read_bytes())["records"] == [first, other, second]


def test_stale_revision_conflicts_without_automatic_retry_or_changes(store, context):
    other_instance = WorkStore(store.path)
    first = create(store, context)
    update(other_instance, first, status="WAITING")
    before = store.path.read_bytes()
    with pytest.raises(WorkConflict, match="WORK_STALE_REVISION"):
        update(store, first, status="CLOSED", closure_summary="실제 이전 revision과 다른 시험 요청입니다.")
    assert store.path.read_bytes() == before


def test_closure_requires_summary_and_reopen_preserves_old_closure_in_history(store, context):
    first = create(store, context)
    before = store.path.read_bytes()
    with pytest.raises(WorkUnavailable, match="WORK_CLOSURE_REQUIRED"):
        update(store, first, status="CLOSED", closure_summary=" ")
    assert store.path.read_bytes() == before
    closed = update(store, first, status="CLOSED", closure_summary="보존 자료의 조사 내용을 정리했습니다. 원 판정은 유지합니다.")
    with pytest.raises(WorkUnavailable, match="TEXT_REJECTED"):
        store.update(closed["work_id"], expected_revision=2, actor="SYNTHETIC analyst", reason=" ", status="IN_PROGRESS")
    reopened = update(store, closed, status="IN_PROGRESS")
    assert reopened["closure_summary"] is None and reopened["revision"] == 3
    assert store.get(first["work_id"])["history"][1]["closure_summary"] == closed["closure_summary"]
    assert reopened["context"] == first["context"]


def test_work_can_wait_without_requerying_or_mutating_bound_source(store, context, tmp_path):
    source = tmp_path / "source-fixture.json"
    source.write_text(json.dumps(context), encoding="utf-8")
    before = source.read_bytes()
    first = create(store, context)
    waiting = update(store, first, status="WAITING", next_action="현재 원천 연결을 별도로 재확인합니다.")
    assert waiting["status"] == "WAITING" and waiting["context"] == first["context"]
    assert waiting["priority"] == first["priority"]
    assert source.read_bytes() == before
    with pytest.raises(TypeError):
        store.update(first["work_id"], expected_revision=2, actor="SYNTHETIC", reason="시도", context={})


def test_manual_context_revision_recalculates_priority_without_rewriting_prior_record(store, context):
    first = create(store, signal(context, "UNRESOLVED_INCIDENT"))
    changed = update(store, first, manual_criticality="CRITICAL", exposure="INTERNAL",
                     context_reason="SYNTHETIC 분석가가 보고한 업무 중요도와 내부 노출 맥락입니다.")
    assert first["priority"]["level"] == "CONTEXT_REVIEW"
    assert changed["priority"]["level"] == "HIGH"
    assert changed["context"] == first["context"]
    assert store.get(first["work_id"])["history"][0] == first


@pytest.mark.parametrize(("kind", "criticality", "exposure", "level"), [
    ("CONFIRMED_INCIDENT", "CRITICAL", "EXTERNAL", "URGENT"),
    ("CONFIRMED_VULNERABILITY", "CRITICAL", "INTERNAL", "HIGH"),
    ("CONFIRMED_INCIDENT", "IMPORTANT", "EXTERNAL", "HIGH"),
    ("CONFIRMED_VULNERABILITY", "STANDARD", "INTERNAL", "ROUTINE"),
    ("UNRESOLVED_INCIDENT", "CRITICAL", "INTERNAL", "HIGH"),
    ("VULNERABILITY_REVIEW", "IMPORTANT", "EXTERNAL", "NORMAL"),
    ("CLASSIFICATION_REVIEW", "STANDARD", "INTERNAL", "NORMAL"),
])
def test_priority_v1_is_explained_by_server_signal_and_local_context(context, kind, criticality, exposure, level):
    result = priority_for(signal(context, kind), criticality, exposure, "SYNTHETIC 업무 맥락입니다.")
    assert result["level"] == level and result["version"] == "WORK_PRIORITY_V1"
    assert result["context_authority"] == "LOCAL_SELF_REPORTED"
    assert result["missing_criteria"] == []
    assert all(set(reason["evidence_refs"]) <= set(context["evidence_refs"]) for reason in result["reasons"])
    assert all(reason["code"] and reason["text"] for reason in result["reasons"])
    assert "score" not in result


@pytest.mark.parametrize("origin", ["unverified", "synthetic"])
def test_nonmeasured_source_is_reviewed_before_any_urgent_signal(context, origin):
    asset_origin(context, origin)
    result = priority_for(signal(context, "CONFIRMED_VULNERABILITY"), "CRITICAL", "EXTERNAL", "SYNTHETIC 맥락")
    assert result["level"] == "SOURCE_REVIEW"
    assert "MEASURED_SOURCE_PROVENANCE" in result["missing_criteria"]


@pytest.mark.parametrize(("criticality", "exposure", "missing"), [
    ("UNKNOWN", "UNKNOWN", ["MANUAL_CRITICALITY", "EXPOSURE"]),
    ("CRITICAL", "UNKNOWN", ["EXPOSURE"]),
    ("UNKNOWN", "EXTERNAL", ["MANUAL_CRITICALITY"]),
])
def test_unknown_business_context_is_never_called_low_risk(context, criticality, exposure, missing):
    result = priority_for(signal(context, "CONFIRMED_INCIDENT"), criticality, exposure, "SYNTHETIC 일부 맥락")
    assert result["level"] == "CONTEXT_REVIEW" and result["missing_criteria"] == missing


def test_benign_native_signature_wording_does_not_raise_priority_or_change_verdict(context):
    before = deepcopy(context)
    result = priority_for(context, "CRITICAL", "EXTERNAL", "SYNTHETIC 업무 맥락입니다.")
    assert result["level"] == "ROUTINE"
    assert context == before and context["native_facts"]["incident_verdict"] == "BENIGN"


@pytest.mark.parametrize("changes", [{"actor": " "}, {"reason": "password=TEST_ONLY_CANARY"},
    {"status": "APPROVE_PATCH"}, {"manual_criticality": "CRITICAL"},
    {"next_action": "x" * 2001}, {"assignee": "analyst\x00hidden"},
    {"status": "IN_PROGRESS", "closure_summary": "잘못된 종료 요약"}])
def test_invalid_work_fields_never_publish_a_revision(store, context, changes):
    first = create(store, context)
    before = store.path.read_bytes()
    request = {"expected_revision": 1, "actor": "SYNTHETIC analyst", "reason": "SYNTHETIC 이유", **changes}
    with pytest.raises(WorkUnavailable):
        store.update(first["work_id"], **request)
    assert store.path.read_bytes() == before


@pytest.mark.parametrize("invalid", ["subject", "origin", "source_origin", "reference", "signal", "facts", "extra"])
def test_invalid_server_context_is_not_guessed_or_written(store, context, invalid):
    if invalid == "subject":
        context["subject_id"] = "../private"
    elif invalid == "origin":
        context.update(origin="unverified", source_origin="NOT_VERIFIED")
    elif invalid == "source_origin":
        context["source_origin"] = "SYNTHETIC"
    elif invalid == "reference":
        context["signals"] = [{"kind": "CONFIRMED_INCIDENT", "refs": ["UNKNOWN-REFERENCE"]}]
    elif invalid == "signal":
        context["signals"] = [{"kind": "ATTACK_SIGNATURE", "refs": context["evidence_refs"]}]
    elif invalid == "facts":
        context["native_facts"]["private_path"] = "C:\\Users\\SYNTHETIC\\secret.json"
    else:
        context["actions_created"] = 1
    with pytest.raises(WorkUnavailable):
        create(store, context)
    assert not store.path.exists()


@pytest.mark.parametrize("damage", ["text", "revision", "authority", "priority", "frozen_context"])
def test_corruption_is_not_repaired_skipped_or_overwritten(store, context, damage):
    first = create(store, context)
    update(store, first, status="WAITING")
    document = json.loads(store.path.read_bytes())
    row = document["records"][-1]
    if damage == "text":
        row["reason"] = "변경된 시험 내용"
    elif damage == "revision":
        row["revision"] = 4
    elif damage == "authority":
        row["actions_created"] = 1
    elif damage == "priority":
        row["priority"]["level"] = "URGENT"
    else:
        row["context"]["source_context_sha256"] = "c" * 64
    row["entry_sha256"] = module._digest({key: value for key, value in row.items() if key != "entry_sha256"})
    if damage == "text":
        row["entry_sha256"] = "f" * 64
    store.path.write_text(json.dumps(document), encoding="utf-8")
    before = store.path.read_bytes()
    with pytest.raises(WorkUnavailable, match="JOURNAL_INVALID"):
        store.list()
    with pytest.raises(WorkUnavailable, match="JOURNAL_INVALID"):
        create(store, context)
    assert store.path.read_bytes() == before


def test_duplicate_json_keys_are_rejected_before_any_write(store, context):
    store.path.write_bytes(b'{"schema_version":1,"schema_version":1,"records":[]}')
    before = store.path.read_bytes()
    with pytest.raises(WorkUnavailable, match="JOURNAL_INVALID"):
        create(store, context)
    assert store.path.read_bytes() == before


def test_record_item_and_byte_limits_preserve_existing_journal(store, context, monkeypatch):
    first = create(store, context)
    before = store.path.read_bytes()
    monkeypatch.setattr(module, "MAX_RECORDS", 1)
    with pytest.raises(WorkUnavailable, match="RECORD_LIMIT"):
        update(store, first)
    monkeypatch.setattr(module, "MAX_RECORDS", 512)
    monkeypatch.setattr(module, "MAX_ITEMS", 1)
    other = {**context, "subject_id": "fixture-other-case"}
    with pytest.raises(WorkUnavailable, match="ITEM_LIMIT"):
        create(store, other)
    monkeypatch.setattr(module, "MAX_ITEMS", 256)
    monkeypatch.setattr(module, "MAX_BYTES", len(before) + 1)
    with pytest.raises(WorkUnavailable, match="BYTE_LIMIT"):
        update(store, first)
    assert store.path.read_bytes() == before


def test_replace_failure_preserves_prior_data_and_cleans_only_owned_files(store, context, monkeypatch):
    first = create(store, context)
    before = store.path.read_bytes()

    def fail_replace(_source, _target):
        raise OSError("PRIVATE_TEST_ONLY_PATH_MUST_NOT_ESCAPE")

    monkeypatch.setattr(module.os, "replace", fail_replace)
    with pytest.raises(WorkUnavailable, match="^WORK_STORAGE_UNAVAILABLE$"):
        update(store, first)
    assert store.path.read_bytes() == before
    assert sorted(path.name for path in store.path.parent.iterdir()) == [store.path.name]


def test_existing_lock_is_never_adopted_deleted_or_retried(store, context):
    lock = store.path.with_name(store.path.name + ".lock")
    lock.write_bytes(b"SYNTHETIC other owner")
    with pytest.raises(WorkConflict, match="WORK_BUSY"):
        create(store, context)
    assert lock.read_bytes() == b"SYNTHETIC other owner" and not store.path.exists()


def test_hardlinked_journal_is_rejected_without_mutating_either_name(store, context, tmp_path):
    create(store, context)
    linked = tmp_path / "other-source.json"
    try:
        os.link(store.path, linked)
    except OSError:
        pytest.skip("Temporary volume does not permit hardlinks")
    before = linked.read_bytes()
    with pytest.raises(WorkUnavailable, match="REGULAR_FILE"):
        store.list()
    assert linked.read_bytes() == before


def test_journal_symlink_is_rejected_without_mutating_target(store, context, tmp_path):
    target = tmp_path / "untouched-source.json"
    target.write_bytes(b"SYNTHETIC source must remain unchanged")
    try:
        store.path.symlink_to(target)
    except OSError:
        pytest.skip("Temporary Windows account cannot create symlinks")
    with pytest.raises(WorkUnavailable, match="REGULAR_FILE"):
        create(store, context)
    assert target.read_bytes() == b"SYNTHETIC source must remain unchanged"


def test_store_requires_existing_explicit_directory_and_safe_file_name(tmp_path):
    with pytest.raises(WorkUnavailable, match="ABSOLUTE_PATH"):
        WorkStore(Path("relative.json"))
    with pytest.raises(WorkUnavailable, match="FILE_NAME"):
        WorkStore(tmp_path / "bad name.json")
    with pytest.raises(WorkUnavailable, match="DIRECTORY_UNAVAILABLE"):
        WorkStore(tmp_path / "not-created" / "journal.json")
