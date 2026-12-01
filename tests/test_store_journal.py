"""SYNTHETIC local journal contracts; no backend, ACL or runtime acceptance."""
from datetime import UTC, datetime
import json
import traceback

import pytest

from analyzer.store_journal import StoreJournal, StoreJournalError

NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)


def prepared(tmp_path, **changes):
    root = tmp_path / "private-journal"
    root.mkdir(mode=0o700)
    return StoreJournal.create(root, "synthetic-journal", permission_guard=lambda *_: True, **changes)


def begin(journal, attempt_id="synthetic-attempt"):
    return journal.begin(attempt_id, document_id="synthetic-document", raw_event_ref="sha256:" + "1" * 64,
        observation_id="synthetic-archive:000001", target_sha256="2" * 64, observed_at=NOW)


def test_unclosed_intent_requires_reconciliation_and_has_no_automatic_replay(tmp_path):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    record = journal.read_attempt(attempt.attempt_id)
    assert record["result"] is None and record["reconciliation_required"] is True
    assert record["intent"]["automatic_replay"] is False
    assert "original" not in json.dumps(record)


@pytest.mark.parametrize("outcome,attempted,may_exist", [
    ("REJECTED_BEFORE_STORE", False, False), ("STORE_OUTCOME_UNCERTAIN", True, True),
    ("EXACT_READBACK_MATCHED", True, True)])
def test_terminal_record_binds_exact_intent_and_conservative_outcome(tmp_path, outcome, attempted, may_exist):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    result = journal.finish(attempt, outcome=outcome, observed_at=NOW,
        create_request_attempted=attempted, document_may_exist=may_exist,
        receipt_sha256="3" * 64 if outcome == "EXACT_READBACK_MATCHED" else None)
    assert result["intent_sha256"] == attempt.intent_sha256
    assert journal.read_attempt(attempt.attempt_id)["reconciliation_required"] == (outcome == "STORE_OUTCOME_UNCERTAIN")


def test_attempt_and_terminal_cannot_be_overwritten(tmp_path):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    with pytest.raises(StoreJournalError):
        begin(journal)
    options = dict(outcome="REJECTED_BEFORE_STORE", observed_at=NOW,
                   create_request_attempted=False, document_may_exist=False)
    journal.finish(attempt, **options)
    with pytest.raises(StoreJournalError):
        journal.finish(attempt, **options)


def test_capacity_fails_before_another_attempt_and_preserves_existing_intent(tmp_path):
    journal = prepared(tmp_path, max_attempts=1)
    begin(journal)
    with pytest.raises(StoreJournalError, match="ATTEMPT_LIMIT"):
        begin(journal, "synthetic-other")
    assert journal.read_attempt("synthetic-attempt")["reconciliation_required"]


def test_changed_intent_cannot_be_closed_under_old_commitment(tmp_path):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    path = journal.run / "synthetic-attempt.intent.json"
    value = json.loads(path.read_text(encoding="utf-8"))
    value["document_id"] = "changed-document"
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(StoreJournalError, match="INTENT_CHANGED"):
        journal.finish(attempt, outcome="REJECTED_BEFORE_STORE", observed_at=NOW,
                       create_request_attempted=False, document_may_exist=False)


@pytest.mark.parametrize("attempt_id", ["../outside", "a/b", "a:stream", "a\\b", "*"])
def test_path_or_namespace_injection_is_refused(tmp_path, attempt_id):
    with pytest.raises(StoreJournalError):
        begin(prepared(tmp_path), attempt_id)


def test_unsafe_outcome_cannot_claim_that_attempted_store_was_rejected_before_io(tmp_path):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    with pytest.raises(StoreJournalError, match="REJECTION_STATE_DIFFERS"):
        journal.finish(attempt, outcome="REJECTED_BEFORE_STORE", observed_at=NOW,
                       create_request_attempted=True, document_may_exist=True)


def test_truncated_terminal_is_not_treated_as_success_or_clean_retry(tmp_path):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    path = journal.run / "synthetic-attempt.result.json"
    path.write_bytes(b'{"partial":')
    path.chmod(0o600)
    with pytest.raises(StoreJournalError):
        journal.read_attempt(attempt.attempt_id)


def test_callback_exception_content_is_suppressed(tmp_path):
    root = tmp_path / "private-journal"
    root.mkdir(mode=0o700)

    def denied(*_):
        raise ValueError("SYNTHETIC_PRIVATE_CALLBACK_CONTENT")

    with pytest.raises(StoreJournalError) as caught:
        StoreJournal.create(root, "synthetic-journal", permission_guard=denied)
    assert "SYNTHETIC_PRIVATE_CALLBACK_CONTENT" not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("change", [
    lambda row: {"intent_sha256": row["intent_sha256"]},
    lambda row: {**row, "outcome": "UNKNOWN"},
    lambda row: {**row, "create_request_attempted": 1},
    lambda row: {**row, "run_id": "other-run"},
    lambda row: {**row, "outcome": "EXACT_READBACK_MATCHED", "receipt_sha256": None},
])
def test_semantically_damaged_result_never_becomes_clean(tmp_path, change):
    journal = prepared(tmp_path)
    attempt = begin(journal)
    journal.finish(attempt, outcome="STORE_OUTCOME_UNCERTAIN", observed_at=NOW,
                   create_request_attempted=True, document_may_exist=True)
    path = journal.run / "synthetic-attempt.result.json"
    value = change(json.loads(path.read_text(encoding="utf-8")))
    path.write_text(json.dumps(value), encoding="utf-8")
    with pytest.raises(StoreJournalError):
        journal.read_attempt(attempt.attempt_id)
