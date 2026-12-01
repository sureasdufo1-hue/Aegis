"""SYNTHETIC review records in real temporary files, never a model/runtime gate."""
import json
import os
from copy import deepcopy

import pytest

from dashboard import case_ai_review as module
from dashboard.case_ai_review import (
    CaseAIReviewStore,
    ReviewConflict,
    ReviewUnavailable,
    canonical_draft_sha256,
)

CASE = "web-sql-20261125"


def request(**changes):
    value = {"case_id": CASE, "draft_sha256": "1" * 64, "input_sha256": "2" * 64,
             "runtime_proof_sha256": "3" * 64, "decision": "ACCEPT",
             "reviewer": "SYNTHETIC local reviewer", "reason": "시험 근거를 대조한 로컬 fixture 의견입니다."}
    value.update(changes)
    return value


@pytest.fixture
def store(tmp_path):
    return CaseAIReviewStore(tmp_path / "reviews.private.json")


def test_hash_binds_original_draft_excluding_only_top_level_review_presentation():
    original = {"case_id": CASE, "status": "DRAFT_NOT_REVIEWED", "analysis": {
        "summary": "SYNTHETIC 초안", "model_info": {"review_status": "NOT_REVIEWED"}},
        "input_sha256": "1" * 64}
    initial = deepcopy(original)
    expected = canonical_draft_sha256(original)
    original.update(review={"decision": "ACCEPT"}, review_status="ACCEPTED", review_writable=True,
                    draft_sha256=expected)
    assert canonical_draft_sha256(original) == expected
    original["analysis"]["model_info"]["review_status"] = "CHANGED"
    assert canonical_draft_sha256(original) != expected
    assert initial["analysis"]["model_info"]["review_status"] == "NOT_REVIEWED"
    changed_status = deepcopy(initial)
    changed_status["status"] = "CHANGED"
    assert canonical_draft_sha256(changed_status) != expected


def test_hash_rejects_unknown_case_or_nonfinite_value_without_returning_input():
    with pytest.raises(ReviewUnavailable, match="AI_REVIEW_CASE_REQUIRED"):
        canonical_draft_sha256({"case_id": "not-admitted"})
    with pytest.raises(ReviewUnavailable, match="AI_REVIEW_DRAFT_INVALID"):
        canonical_draft_sha256({"case_id": CASE, "value": float("nan")})


def test_store_requires_explicit_absolute_path(tmp_path):
    with pytest.raises(ReviewUnavailable, match="ABSOLUTE_PATH"):
        CaseAIReviewStore(module.Path("relative.json"))
    with pytest.raises(ReviewUnavailable, match="FILE_NAME"):
        CaseAIReviewStore(tmp_path / "bad name.json")


def test_empty_lookup_never_creates_storage(store):
    assert store.latest(CASE, "1" * 64) is None
    assert not store.path.exists() and not store.path.with_name(store.path.name + ".lock").exists()


def test_actual_file_roundtrip_restart_keeps_review_separate_from_case_and_actions(store):
    row = store.append(**request(corrected_summary="SYNTHETIC 검토자가 작성한 별도 수정 의견입니다."))
    assert row["decision"] == "ACCEPT" and row["sequence"] == 1
    assert row["scope"] == "INVESTIGATION_DRAFT_REVIEW_ONLY"
    assert row["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert row["case_verdict_changed"] is False and row["actions_created"] == 0
    assert row["knowledge_promoted"] is False and row["recorded_at_utc"].endswith("Z")
    assert CaseAIReviewStore(store.path).latest(CASE, "1" * 64) == row
    assert not store.path.with_name(store.path.name + ".lock").exists()
    assert list(store.path.parent.glob("*.tmp")) == []


def test_revision_preserves_history_and_other_instance_rejects_stale_update(store):
    second_instance = CaseAIReviewStore(store.path)
    first = store.append(**request())
    before = store.path.read_bytes()
    with pytest.raises(ReviewConflict, match="STALE_REVISION"):
        second_instance.append(**request(decision="REJECT"))
    assert store.path.read_bytes() == before
    second = second_instance.append(**request(decision="REJECT", previous_review_id=first["review_id"]))
    rows = json.loads(store.path.read_text(encoding="utf-8"))["records"]
    assert rows == [first, second]
    assert second["previous_entry_sha256"] == first["entry_sha256"]
    assert second["previous_review_id"] == first["review_id"] and second["sequence"] == 2
    assert store.latest(CASE, "1" * 64) == second


def test_other_draft_or_case_never_inherits_a_review(store):
    row = store.append(**request())
    assert store.latest(CASE, "4" * 64) is None
    assert store.latest("diagnostic-20261124", "1" * 64) is None
    assert store.latest(CASE, "1" * 64) == row


@pytest.mark.parametrize("field", ["reviewer", "reason", "corrected_summary"])
def test_sensitive_text_is_rejected_before_any_file_write(store, field):
    with pytest.raises(ReviewUnavailable, match="TEXT_REJECTED"):
        store.append(**request(**{field: "password=CANARY_SYNTHETIC_NOT_A_SECRET"}))
    assert not store.path.exists()


@pytest.mark.parametrize("changes", [{"reviewer": " "}, {"reason": "x" * 2001},
    {"corrected_summary": "x" * 1001}, {"decision": "APPROVE_BLOCK"}, {"input_sha256": "A" * 64},
    {"reviewer": "name\x00hidden"}])
def test_invalid_input_never_changes_prior_review(store, changes):
    store.append(**request())
    before = store.path.read_bytes()
    with pytest.raises(ReviewUnavailable):
        store.append(**request(**changes))
    assert store.path.read_bytes() == before


def test_tampered_journal_is_not_skipped_recovered_or_overwritten(store):
    store.append(**request())
    data = json.loads(store.path.read_text(encoding="utf-8"))
    data["records"][0]["reason"] = "SYNTHETIC 변경된 의견"
    store.path.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    before = store.path.read_bytes()
    with pytest.raises(ReviewUnavailable, match="JOURNAL_INVALID"):
        store.latest(CASE, "1" * 64)
    with pytest.raises(ReviewUnavailable, match="JOURNAL_INVALID"):
        store.append(**request())
    assert store.path.read_bytes() == before


def test_duplicate_json_key_is_rejected(store):
    store.path.write_bytes(b'{"schema_version":1,"schema_version":1,"records":[]}')
    with pytest.raises(ReviewUnavailable):
        store.latest(CASE, "1" * 64)


def test_record_and_byte_bounds_preserve_existing_data(store, monkeypatch):
    row = store.append(**request())
    before = store.path.read_bytes()
    monkeypatch.setattr(module, "MAX_RECORDS", 1)
    with pytest.raises(ReviewUnavailable, match="RECORD_LIMIT"):
        store.append(**request(previous_review_id=row["review_id"]))
    assert store.path.read_bytes() == before
    monkeypatch.setattr(module, "MAX_RECORDS", 128)
    monkeypatch.setattr(module, "MAX_BYTES", len(before) + 10)
    with pytest.raises(ReviewUnavailable, match="BYTE_LIMIT"):
        store.append(**request(previous_review_id=row["review_id"]))
    assert store.path.read_bytes() == before


def test_replace_failure_preserves_original_file_and_cleans_owned_temporary(store, monkeypatch):
    first = store.append(**request())
    before = store.path.read_bytes()
    def fail_replace(_source, _target):
        raise OSError("SYNTHETIC replacement failure")
    monkeypatch.setattr(module.os, "replace", fail_replace)
    with pytest.raises(OSError):
        store.append(**request(previous_review_id=first["review_id"]))
    assert store.path.read_bytes() == before
    assert not store.path.with_name(store.path.name + ".lock").exists()
    assert list(store.path.parent.glob("*.tmp")) == []


def test_existing_lock_is_never_removed_or_adopted(store):
    lock = store.path.with_name(store.path.name + ".lock")
    lock.write_bytes(b"SYNTHETIC existing owner")
    with pytest.raises(ReviewConflict, match="BUSY"):
        store.append(**request())
    assert lock.read_bytes() == b"SYNTHETIC existing owner" and not store.path.exists()


def test_hardlinked_journal_is_rejected_without_writing_target(store, tmp_path):
    store.append(**request())
    other = tmp_path / "other.json"
    try:
        os.link(store.path, other)
    except OSError:
        pytest.skip("This temporary volume does not permit hardlinks")
    with pytest.raises(ReviewUnavailable, match="REGULAR_FILE"):
        store.latest(CASE, "1" * 64)


def test_symlink_parent_or_journal_is_rejected_without_changing_target(store, tmp_path):
    target = tmp_path / "target.json"
    target.write_bytes(b"SYNTHETIC target unchanged")
    try:
        store.path.symlink_to(target)
    except OSError:
        pytest.skip("This temporary Windows account cannot create symlinks")
    with pytest.raises(ReviewUnavailable, match="REGULAR_FILE"):
        store.latest(CASE, "1" * 64)
    assert target.read_bytes() == b"SYNTHETIC target unchanged"


def test_explicit_briefing_scope_is_copied_and_does_not_expand_legacy_default(tmp_path):
    new_case = "web-sql-20261126-01"
    scope = [new_case]
    configured = CaseAIReviewStore(tmp_path / "briefing-reviews.private.json", allowed_case_ids=scope)
    scope.append("not-registered-after-construction")
    assert configured.allowed_case_ids == frozenset({new_case})
    assert CaseAIReviewStore(tmp_path / "legacy.private.json").allowed_case_ids == frozenset(module.CASE_IDS)
    with pytest.raises(ReviewUnavailable, match="CASE_REQUIRED"):
        configured.latest(scope[1], "1" * 64)
    with pytest.raises(ReviewUnavailable, match="CASE_REQUIRED"):
        CaseAIReviewStore(tmp_path / "legacy.private.json").latest(new_case, "1" * 64)
    assert not configured.path.exists()


def test_new_briefing_review_roundtrip_requires_same_explicit_scope(tmp_path):
    new_case = "web-sql-20261126-01"
    path = tmp_path / "briefing-reviews.private.json"
    scoped = CaseAIReviewStore(path, allowed_case_ids=(new_case,))
    row = scoped.append(**request(case_id=new_case))
    before = path.read_bytes()
    assert CaseAIReviewStore(path, allowed_case_ids=frozenset({new_case})).latest(new_case, "1" * 64) == row
    assert row["case_verdict_changed"] is False and row["knowledge_promoted"] is False
    assert row["actions_created"] == 0 and row["scope"] == "INVESTIGATION_DRAFT_REVIEW_ONLY"
    # A legacy journal reader never skips or silently adopts an out-of-scope row.
    with pytest.raises(ReviewUnavailable, match="JOURNAL_INVALID"):
        CaseAIReviewStore(path).latest(CASE, "1" * 64)
    assert path.read_bytes() == before


def test_explicit_scope_does_not_implicitly_union_legacy_case_ids(tmp_path):
    scoped = CaseAIReviewStore(tmp_path / "new.private.json", allowed_case_ids=("new-measured-case",))
    with pytest.raises(ReviewUnavailable, match="DECISION_REQUIRED"):
        scoped.append(**request())
    assert not scoped.path.exists()
    with pytest.raises(ReviewUnavailable, match="CASE_REQUIRED"):
        canonical_draft_sha256({"case_id": CASE}, allowed_case_ids=scoped.allowed_case_ids)


def test_briefing_draft_hash_uses_explicit_scope_without_changing_hash_rules():
    new_case = "web-sql-20261126-01"
    draft = {"case_id": new_case, "status": "DRAFT_NOT_REVIEWED",
             "briefing": {"summary": "SYNTHETIC 한국어 조사 브리핑입니다."}}
    with pytest.raises(ReviewUnavailable, match="CASE_REQUIRED"):
        canonical_draft_sha256(draft)
    digest = canonical_draft_sha256(draft, allowed_case_ids=(new_case,))
    presented = {**draft, "review_status": "REJECTED", "review": {"decision": "REJECT"},
                 "review_writable": True, "draft_sha256": digest}
    assert canonical_draft_sha256(presented, allowed_case_ids=(new_case,)) == digest
    changed = deepcopy(draft)
    changed["briefing"]["summary"] += " 별도 수정."
    assert canonical_draft_sha256(changed, allowed_case_ids=(new_case,)) != digest


@pytest.mark.parametrize("scope", [[], (), "web-sql-20261126-01", {"case": "value"},
    ["same-case", "same-case"], ["UPPERCASE"], ["../private"], [None], [True],
    [f"case-{index}" for index in range(257)]])
def test_invalid_explicit_scope_is_rejected_before_storage_or_hashing(tmp_path, scope):
    path = tmp_path / "briefing.private.json"
    with pytest.raises(ReviewUnavailable, match="EXPLICIT_CASE_SCOPE_REQUIRED"):
        CaseAIReviewStore(path, allowed_case_ids=scope)
    with pytest.raises(ReviewUnavailable, match="EXPLICIT_CASE_SCOPE_REQUIRED"):
        canonical_draft_sha256({"case_id": CASE}, allowed_case_ids=scope)
    assert not path.exists()
