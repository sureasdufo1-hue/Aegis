"""SYNTHETIC local persistence checks; not case/source/model/runtime evidence."""
import hashlib
import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard import case_feedback as module
from dashboard.case_ai_review import CaseAIReviewStore
from dashboard.case_feedback import (
    CaseFeedbackStore,
    FeedbackConflict,
    FeedbackUnavailable,
    build_feedback_candidate,
    candidate_matches_binding,
)

CASE = "web-sql-20261125"
DIAGNOSTIC = "diagnostic-20261124"


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def review(**changes):
    value = {"review_id": "11111111-1111-4111-8111-111111111111", "sequence": 1,
             "case_id": CASE, "draft_sha256": "1" * 64, "input_sha256": "2" * 64,
             "runtime_proof_sha256": "3" * 64, "decision": "ACCEPT",
             "reviewer": "SYNTHETIC local reviewer", "reason": "합성 fixture의 검토 의견입니다.",
             "corrected_summary": None, "principal_trust": "LOCAL_SELF_REPORTED",
             "scope": "INVESTIGATION_DRAFT_REVIEW_ONLY", "recorded_at_utc": "2026-11-26T00:00:00Z",
             "previous_review_id": None, "previous_entry_sha256": None,
             "case_verdict_changed": False, "actions_created": 0, "knowledge_promoted": False}
    value.update(changes)
    value["entry_sha256"] = digest(value)
    return value


def payload(**changes):
    value = {"case_id": CASE, "evidence_refs": ["EV-SYNTHETIC-ONLY"], "source_sha256": "4" * 64,
             "draft_sha256": "1" * 64, "input_sha256": "2" * 64, "runtime_proof_sha256": "3" * 64,
             "review": review(), "kind": "PLAYBOOK_UPDATE", "lesson": "합성 fixture의 관측과 분류를 구분한다.",
             "proposed_change": "관련 근거를 먼저 대조하는 조사 절차 후보를 추가한다.",
             "expected_result": "같은 분류 오류를 다음 조사에서 구분할 수 있어야 한다.",
             "playbook": {"path": "playbooks/03_web_attack_investigation.md", "sha256": "5" * 64}}
    value.update(changes)
    return build_feedback_candidate(**value)


@pytest.fixture
def store(tmp_path):
    directory = tmp_path / "feedback"
    directory.mkdir()
    return CaseFeedbackStore(directory)


def current_binding(**changes):
    value = {"source_sha256": "4" * 64, "draft_sha256": "1" * 64, "input_sha256": "2" * 64,
             "review": review(), "playbook_sha256": "5" * 64}
    value.update(changes)
    return value


def test_real_review_store_record_can_bind_a_candidate_without_changing_review_or_verdict(tmp_path, store):
    journal = CaseAIReviewStore(tmp_path / "reviews.private.json")
    accepted = journal.append(case_id=CASE, draft_sha256="1" * 64, input_sha256="2" * 64,
                              runtime_proof_sha256="3" * 64, decision="ACCEPT",
                              reviewer="SYNTHETIC local reviewer", reason="합성 fixture의 근거 대조 의견입니다.")
    before = journal.path.read_bytes()
    row = store.create(payload(review=accepted))
    assert row["review_id"] == accepted["review_id"]
    assert row["review_entry_sha256"] == accepted["entry_sha256"]
    assert row["reviewer_trust"] == "LOCAL_SELF_REPORTED"
    assert row["status"] == "PROPOSAL_ONLY" and row["applied"] is False
    assert row["actions_created"] == 0 and row["knowledge_promoted"] is False
    assert row["case_verdict_changed"] is False and row["created_at_utc"].endswith("Z")
    assert journal.path.read_bytes() == before
    assert journal.latest(CASE, "1" * 64) == accepted


def test_restart_roundtrip_and_case_filter_keep_both_bound_histories(store):
    first = store.create(payload())
    second = store.create(payload(case_id=DIAGNOSTIC, review=review(case_id=DIAGNOSTIC),
                                  kind="DETECTION_TUNING", playbook={
                                      "path": "playbooks/01_port_scan_investigation.md", "sha256": "6" * 64}))
    restarted = CaseFeedbackStore(store.directory)
    assert restarted.get(first["candidate_id"]) == first
    assert restarted.get(second["candidate_id"]) == second
    assert {row["candidate_id"] for row in restarted.list()} == {first["candidate_id"], second["candidate_id"]}
    assert restarted.list(CASE) == [first]
    assert restarted.list(DIAGNOSTIC) == [second]


def test_identical_retries_are_immutable_and_deterministic_across_instances(store):
    bound = payload()
    before = deepcopy(bound)
    first = store.create(bound)
    path = store.directory / (first["candidate_id"] + ".json")
    original_bytes, original_mtime = path.read_bytes(), path.stat().st_mtime_ns
    second = CaseFeedbackStore(store.directory).create(deepcopy(bound))
    assert first == second and first["candidate_id"] == digest(bound)
    assert bound == before and path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_mtime
    assert [entry.name for entry in store.directory.iterdir()] == [path.name]


def test_builder_owns_nested_template_and_evidence_values():
    playbook = {"path": "playbooks/03_web_attack_investigation.md", "sha256": "5" * 64}
    refs = ["EV-SYNTHETIC-ONLY"]
    bound = payload(playbook=playbook, evidence_refs=refs)
    playbook["sha256"], refs[0] = "6" * 64, "EV-SYNTHETIC-CHANGED"
    assert bound["playbook"]["sha256"] == "5" * 64 and bound["evidence_refs"] == ["EV-SYNTHETIC-ONLY"]


def test_new_source_or_review_produces_new_candidate_preserving_old_record(store):
    first = store.create(payload())
    newer_review = review(review_id="22222222-2222-4222-8222-222222222222", sequence=2,
                          previous_review_id=first["review_id"])
    second = store.create(payload(source_sha256="6" * 64, review=newer_review))
    assert first["candidate_id"] != second["candidate_id"]
    assert store.get(first["candidate_id"]) == first and len(store.list()) == 2


@pytest.mark.parametrize("changes", [
    {"decision": "REJECT"}, {"case_id": DIAGNOSTIC}, {"draft_sha256": "a" * 64},
    {"input_sha256": "b" * 64}, {"runtime_proof_sha256": "c" * 64},
    {"principal_trust": "AUTHENTICATED_HUMAN"}, {"actions_created": 1},
    {"case_verdict_changed": True}, {"knowledge_promoted": True},
])
def test_builder_rejects_nonaccepted_or_mismatched_review_binding(store, changes):
    with pytest.raises(FeedbackUnavailable):
        store.create(payload(review=review(**changes)))
    assert list(store.directory.iterdir()) == []


def test_builder_rejects_tampered_review_digest(store):
    accepted = review()
    accepted["reviewer"] = "SYNTHETIC changed identity"
    with pytest.raises(FeedbackUnavailable):
        store.create(payload(review=accepted))
    assert store.list() == []


@pytest.mark.parametrize("field", ["lesson", "proposed_change", "expected_result"])
def test_sensitive_text_never_reaches_disk(store, field):
    with pytest.raises(FeedbackUnavailable, match="TEXT_REJECTED"):
        store.create(payload(**{field: "password=CANARY_SYNTHETIC_NOT_A_SECRET"}))
    assert list(store.directory.iterdir()) == []


@pytest.mark.parametrize("changes", [
    {"source_sha256": "A" * 64}, {"evidence_refs": []},
    {"evidence_refs": ["EV-SYNTHETIC", "EV-SYNTHETIC"]},
    {"evidence_refs": ["../../outside"]}, {"lesson": "x" * 2001},
    {"lesson": "text\x00hidden"}, {"kind": "APPLY_RULE"},
    {"playbook": {"path": "playbooks/../outside.md", "sha256": "5" * 64}},
    {"playbook": {"path": "playbooks/unapproved.md", "sha256": "5" * 64}},
    {"playbook": {"path": "C:/private.md", "sha256": "5" * 64}},
])
def test_invalid_template_or_identity_is_rejected_without_storage(store, changes):
    with pytest.raises(FeedbackUnavailable):
        store.create(payload(**changes))
    assert store.list() == []


def test_store_rejects_additional_fields_and_operational_state_even_after_builder(store):
    for changes in ({"binding_status": "CURRENT"}, {"status": "PASS"}, {"applied": True},
                    {"knowledge_promoted": True}, {"actions_created": True}, {"case_verdict_changed": True}):
        bound = payload()
        bound.update(changes)
        with pytest.raises(FeedbackUnavailable):
            store.create(bound)
    assert store.list() == []


def test_tampered_record_is_neither_skipped_nor_replaced_by_idempotent_retry(store):
    bound = payload()
    first = store.create(bound)
    path = store.directory / (first["candidate_id"] + ".json")
    changed = deepcopy(first)
    changed["lesson"] = "합성 fixture의 변조된 교훈입니다."
    path.write_bytes(module._encode(changed) + b"\n")
    tampered = path.read_bytes()
    for operation in (lambda: store.get(first["candidate_id"]), store.list, lambda: store.create(bound)):
        with pytest.raises(FeedbackUnavailable):
            operation()
    assert path.read_bytes() == tampered


def test_noncanonical_duplicate_key_and_renamed_record_are_rejected(store):
    row = store.create(payload())
    path = store.directory / (row["candidate_id"] + ".json")
    canonical = path.read_bytes()
    path.write_bytes(b'{"case_id":"duplicate",' + canonical[1:])
    with pytest.raises(FeedbackUnavailable):
        store.get(row["candidate_id"])
    path.write_bytes(canonical)
    path.rename(store.directory / ("f" * 64 + ".json"))
    with pytest.raises(FeedbackUnavailable):
        store.list()


def test_currentness_depends_on_caller_rechecking_live_review_and_source_without_deleting_history(store):
    row = store.create(payload())
    assert candidate_matches_binding(row, **current_binding())
    # Persisted ACCEPT history alone cannot reveal a newer REJECT in the live
    # journal. The API must supply that current review to this pure comparison.
    newer_rejection = review(decision="REJECT", review_id="22222222-2222-4222-8222-222222222222")
    for changes in ({"source_sha256": "6" * 64}, {"draft_sha256": "6" * 64},
                    {"input_sha256": "6" * 64}, {"review": newer_rejection},
                    {"review": review(review_id="22222222-2222-4222-8222-222222222222")},
                    {"playbook_sha256": "6" * 64},
                    {"review": review(runtime_proof_sha256="6" * 64)}):
        assert candidate_matches_binding(row, **current_binding(**changes)) is False
    assert store.get(row["candidate_id"]) == row and row["status"] == "PROPOSAL_ONLY"


def test_configuration_requires_an_existing_explicit_directory(tmp_path):
    with pytest.raises(FeedbackUnavailable, match="ABSOLUTE_DIRECTORY"):
        CaseFeedbackStore(Path("relative"))
    with pytest.raises(FeedbackUnavailable, match="DIRECTORY_UNAVAILABLE"):
        CaseFeedbackStore(tmp_path / "missing")
    ordinary_file = tmp_path / "file"
    ordinary_file.write_text("SYNTHETIC", encoding="utf-8")
    with pytest.raises(FeedbackUnavailable, match="UNSAFE_DIRECTORY"):
        CaseFeedbackStore(ordinary_file)


def test_directory_identity_replacement_is_rejected(tmp_path, store):
    store.create(payload())
    store.directory.rename(tmp_path / "old-feedback")
    store.directory.mkdir()
    with pytest.raises(FeedbackUnavailable, match="DIRECTORY_CHANGED"):
        store.list()


def test_symlink_directory_and_hardlinked_records_are_rejected(tmp_path, store):
    row = store.create(payload())
    path = store.directory / (row["candidate_id"] + ".json")
    try:
        os.link(path, tmp_path / "outside-hardlink.json")
    except OSError:
        pytest.skip("Host filesystem does not permit this SYNTHETIC hardlink fixture")
    with pytest.raises(FeedbackUnavailable, match="BOUNDED_REGULAR_FILE"):
        store.get(row["candidate_id"])
    linked = tmp_path / "linked-directory"
    try:
        linked.symlink_to(store.directory, target_is_directory=True)
    except OSError:
        return  # The hardlink rejection still ran on Windows without symlink privilege.
    with pytest.raises(FeedbackUnavailable, match="UNSAFE_DIRECTORY"):
        CaseFeedbackStore(linked)


def test_unknown_directory_entries_are_not_followed_or_ignored(store):
    outside = store.directory / "unknown"
    outside.mkdir()
    with pytest.raises(FeedbackUnavailable, match="UNEXPECTED_ENTRY"):
        store.list()
    with pytest.raises(FeedbackUnavailable, match="UNEXPECTED_ENTRY"):
        store.create(payload())
    assert outside.is_dir()


def test_busy_lock_is_not_removed_or_overwritten(store):
    lock = store.directory / ".feedback.lock"
    lock.write_bytes(b"SYNTHETIC foreign lock")
    with pytest.raises(FeedbackConflict, match="BUSY"):
        store.create(payload())
    with pytest.raises(FeedbackConflict, match="BUSY"):
        store.list()
    assert lock.read_bytes() == b"SYNTHETIC foreign lock"


def test_record_limit_still_allows_identical_retry_and_keeps_existing_bytes(store, monkeypatch):
    monkeypatch.setattr(module, "MAX_RECORDS", 1)
    bound = payload()
    row = store.create(bound)
    original = (store.directory / (row["candidate_id"] + ".json")).read_bytes()
    assert store.create(bound) == row
    with pytest.raises(FeedbackUnavailable, match="RECORD_LIMIT"):
        store.create(payload(kind="DETECTION_TUNING"))
    assert (store.directory / (row["candidate_id"] + ".json")).read_bytes() == original


def test_stable_descriptor_mismatch_is_rejected(store, monkeypatch):
    row = store.create(payload())
    monkeypatch.setattr(module, "_same_named_fd", lambda named, descriptor: False)
    with pytest.raises(FeedbackUnavailable, match="READ_RACE"):
        store.get(row["candidate_id"])


def test_byte_bounds_fail_closed_on_read_and_before_publication(store, monkeypatch):
    row = store.create(payload())
    path = store.directory / (row["candidate_id"] + ".json")
    original = path.read_bytes()
    monkeypatch.setattr(module, "MAX_BYTES", len(original) - 1)
    with pytest.raises(FeedbackUnavailable, match="BOUNDED_REGULAR_FILE"):
        store.get(row["candidate_id"])
    monkeypatch.setattr(module, "MAX_BYTES", len(original) + 1)
    with pytest.raises(FeedbackUnavailable, match="BYTE_LIMIT"):
        store.create(payload(kind="DETECTION_TUNING", lesson="합성 fixture " * 100))
    assert path.read_bytes() == original
    assert [entry.name for entry in store.directory.iterdir()] == [path.name]


def test_failed_publication_leaves_existing_record_and_cleans_only_owned_files(store, monkeypatch):
    row = store.create(payload())
    original = (store.directory / (row["candidate_id"] + ".json")).read_bytes()
    def fail_rename(source, target):
        raise OSError("SYNTHETIC publication failure with private path must not escape")
    monkeypatch.setattr(module.os, "rename", fail_rename)
    with pytest.raises(FeedbackUnavailable, match="STORAGE_UNAVAILABLE") as error:
        store.create(payload(kind="DETECTION_TUNING"))
    assert "private path" not in str(error.value)
    assert [entry.name for entry in store.directory.iterdir()] == [row["candidate_id"] + ".json"]
    assert (store.directory / (row["candidate_id"] + ".json")).read_bytes() == original
