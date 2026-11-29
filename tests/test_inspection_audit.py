"""Synthetic local audit boundaries; no model, service, VM or real secrets."""
import json
import multiprocessing
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from dashboard import audit
from dashboard.audit import InspectionAuditError, InspectionAuditLog

NOW = datetime(2026, 11, 29, 8, 0, tzinfo=UTC)
WORK = "2e236805-04ad-450c-94fb-2759323cb68b"
OBSERVATION = "obs-" + "a" * 64


def inspection(phase="INPUT"):
    output = phase == "OUTPUT"
    return {"schema_version": 1, "scope": "AI_DISPATCH_PATTERN_INSPECTION_ONLY",
        "inspection_version": "DISPATCH-INSPECTION-1", "phase": phase, "decision": "BLOCK",
        "reason_codes": ["OUTPUT_DESTRUCTIVE_COMMAND" if output else "PROMPT_DIRECT_OVERRIDE"],
        "content_sha256": "1" * 64, "content_bytes": 42, "input_sha256": None,
        "generate_request_dispatched": output, "generate_response_received": output,
        "model_executed": bool(output),
        "execution_outcome": "COMPLETED_OUTPUT_REJECTED" if output else "NOT_DISPATCHED",
        "raw_content_saved": False}


def append(store, *, subject_type="case", subject_id="web-sql-20261126-01", work_id=None, value=None):
    return store.append(subject_type=subject_type, subject_id=subject_id, work_id=work_id,
                        inspection=inspection() if value is None else value)


def history(store, *, subject_type="case", subject_id="web-sql-20261126-01", work_id=None, limit=10):
    return store.history(subject_type=subject_type, subject_id=subject_id, work_id=work_id, limit=limit)


def _worker_append(path, barrier, queue):
    store = InspectionAuditLog(Path(path))
    barrier.wait(timeout=15)
    try:
        queue.put(("OK", append(store)["record_id"]))
    except InspectionAuditError as error:
        queue.put(("BUSY", str(error)))


def _worker_hold_then_exit(path, connection):
    store = InspectionAuditLog(Path(path))
    with store._locked(create=True):
        connection.send("LOCKED")
        connection.recv()
        os._exit(0)  # Deliberate crash: no finally/unlink; OS must release lock.


def test_default_log_unchanged_and_missing_history_creates_nothing(tmp_path, monkeypatch):
    legacy = tmp_path / "legacy.jsonl"
    legacy.write_bytes(b"existing legacy audit bytes\n")
    monkeypatch.setattr(audit, "AUDIT_LOG_FILE", legacy)
    path = tmp_path / "inspection.jsonl"
    store = InspectionAuditLog(path)
    result = history(store)
    assert result == {"schema_version": 1, "scope": "LOCAL_AI_INSPECTION_HISTORY_ONLY", "status": "AVAILABLE",
        "binding_status": "RETAINED_ATTEMPTS_ONLY", "records": [], "raw_content_saved": False, "history_only": True}
    assert not path.exists() and not path.with_name(path.name + ".lock").exists()
    assert legacy.read_bytes() == b"existing legacy audit bytes\n"


def test_single_append_preserves_prefix_exact_format_nullable_sha_and_flags(tmp_path):
    path = tmp_path / "inspection.jsonl"
    store = InspectionAuditLog(path, clock=lambda: NOW)
    first = append(store)
    before = path.read_bytes()
    second = append(store, value=inspection("OUTPUT"))
    assert path.read_bytes().startswith(before)
    assert history(store)["records"] == [second, first]
    assert first["inspection"]["input_sha256"] is None and first["recorded_at_utc"] == "2026-11-29T08:00:00Z"
    assert second["inspection"]["model_executed"] is True
    outer = [json.loads(line) for line in path.read_bytes().splitlines()]
    assert all(set(row) == {"id", "timestamp", "type", "actor", "action", "result", "detail"} for row in outer)
    bodies = [json.loads(row["detail"]) for row in outer]
    assert bodies[1]["previous_entry_sha256"] == bodies[0]["entry_sha256"]
    first["inspection"]["reason_codes"].clear()
    assert history(store)["records"][-1]["inspection"]["reason_codes"] == ["PROMPT_DIRECT_OVERRIDE"]


def test_exact_subject_work_binding_and_latest_ten_only(tmp_path):
    store = InspectionAuditLog(tmp_path / "inspection.jsonl")
    for _ in range(12):
        append(store)
    observation = append(store, subject_type="observation", subject_id=OBSERVATION, work_id=WORK)
    append(store, subject_type="asset", subject_id="asset-victim")
    assert len(history(store)["records"]) == 10
    assert history(store, subject_id="other-case")["records"] == []
    assert history(store, subject_type="observation", subject_id=OBSERVATION, work_id=WORK)["records"] == [observation]
    assert history(store, subject_type="observation", subject_id=OBSERVATION,
        work_id="cf22b265-d06c-4a0c-b1e1-6308073f2005")["records"] == []


@pytest.mark.parametrize("changes", [{"subject_type": "other"}, {"subject_id": "../outside"},
    {"subject_id": "a" * 81}, {"work_id": WORK},
    {"subject_type": "observation", "subject_id": OBSERVATION, "work_id": None},
    {"subject_type": "observation", "subject_id": OBSERVATION, "work_id": "not-a-uuid"}])
def test_invalid_binding_never_creates_storage(tmp_path, changes):
    path = tmp_path / "inspection.jsonl"
    with pytest.raises(InspectionAuditError, match="^INSPECTION_AUDIT_UNAVAILABLE$"):
        append(InspectionAuditLog(path), **changes)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("mutation", ["raw", "secret_key", "wrong_phase_flags", "allow", "null_hash_wrong_type"])
def test_raw_sensitive_or_invalid_inspection_is_rejected_before_storage(tmp_path, mutation):
    value = inspection()
    if mutation == "raw": value["raw_content"] = "SYNTHETIC_PRIVATE_CANARY"
    elif mutation == "secret_key": value["password"] = "SYNTHETIC_PRIVATE_CANARY"
    elif mutation == "wrong_phase_flags": value["generate_request_dispatched"] = True
    elif mutation == "allow": value["decision"] = "ALLOW"
    else: value["input_sha256"] = {"raw": "SYNTHETIC_PRIVATE_CANARY"}
    with pytest.raises(InspectionAuditError) as caught:
        append(InspectionAuditLog(tmp_path / "inspection.jsonl"), value=value)
    assert str(caught.value) == "INSPECTION_AUDIT_UNAVAILABLE" and list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("mutation", ["partial_line", "hash", "duplicate_key", "sensitive_key", "nan"])
def test_corrupt_chain_or_json_rejects_read_and_append_without_changing_original(tmp_path, mutation):
    path = tmp_path / "inspection.jsonl"
    store = InspectionAuditLog(path)
    append(store)
    raw = path.read_bytes()
    if mutation == "partial_line": raw = raw[:-1]
    elif mutation == "duplicate_key": raw = raw.replace(b'{"action":', b'{"action":"DUPLICATE","action":', 1)
    elif mutation == "nan": raw = raw.replace(b'{"action":', b'{"unapproved":NaN,"action":', 1)
    else:
        outer = json.loads(raw)
        detail = json.loads(outer["detail"])
        if mutation == "hash": detail["entry_sha256"] = "0" * 64
        else: detail["inspection"]["token"] = "SYNTHETIC_PRIVATE_CANARY"
        outer["detail"] = json.dumps(detail)
        raw = (json.dumps(outer) + "\n").encode()
    path.write_bytes(raw)
    for call in (lambda: history(store), lambda: append(store)):
        with pytest.raises(InspectionAuditError, match="^INSPECTION_AUDIT_UNAVAILABLE$"):
            call()
        assert path.read_bytes() == raw


def test_path_hardlink_symlink_and_size_bounds(tmp_path, monkeypatch):
    with pytest.raises(InspectionAuditError): InspectionAuditLog(Path("relative.jsonl"))
    with pytest.raises(InspectionAuditError): InspectionAuditLog(tmp_path / "absent" / "file.jsonl")
    path = tmp_path / "inspection.jsonl"
    store = InspectionAuditLog(path)
    append(store)
    raw = path.read_bytes()
    monkeypatch.setattr(audit, "MAX_INSPECTION_BYTES", len(raw) - 1)
    with pytest.raises(InspectionAuditError): history(store)
    with pytest.raises(InspectionAuditError): append(store)
    assert path.read_bytes() == raw
    monkeypatch.setattr(audit, "MAX_INSPECTION_BYTES", 8 * 1024**2)
    linked = tmp_path / "hardlink.jsonl"
    try: os.link(path, linked)
    except OSError: pytest.skip("Hardlinks unavailable in this temporary filesystem")
    with pytest.raises(InspectionAuditError): history(store)
    with pytest.raises(InspectionAuditError): append(store)
    assert path.read_bytes() == raw


def test_symlink_parent_or_file_is_not_followed(tmp_path):
    target = tmp_path / "target"; target.mkdir()
    link = tmp_path / "linked"
    try: link.symlink_to(target, target_is_directory=True)
    except OSError: pytest.skip("Symlink creation unavailable to this user")
    with pytest.raises(InspectionAuditError): InspectionAuditLog(link / "inspection.jsonl")
    plain = tmp_path / "plain.jsonl"; plain.write_bytes(b"DO_NOT_TOUCH")
    alias = tmp_path / "alias.jsonl"; alias.symlink_to(plain)
    store = InspectionAuditLog(alias)
    with pytest.raises(InspectionAuditError): history(store)
    with pytest.raises(InspectionAuditError): append(store)
    assert plain.read_bytes() == b"DO_NOT_TOUCH"


def test_row_and_line_caps_do_not_rewrite_existing_bytes(tmp_path, monkeypatch):
    path = tmp_path / "inspection.jsonl"; store = InspectionAuditLog(path)
    append(store); raw = path.read_bytes()
    monkeypatch.setattr(audit, "MAX_INSPECTION_RECORDS", 1)
    with pytest.raises(InspectionAuditError): append(store)
    assert path.read_bytes() == raw
    monkeypatch.setattr(audit, "MAX_INSPECTION_RECORDS", 2048)
    monkeypatch.setattr(audit, "MAX_INSPECTION_LINE", len(raw) - 1)
    with pytest.raises(InspectionAuditError): history(store)
    with pytest.raises(InspectionAuditError): append(store)
    assert path.read_bytes() == raw


def test_path_replacement_after_read_is_rejected_before_any_append(tmp_path):
    path = tmp_path / "inspection.jsonl"
    append(InspectionAuditLog(path))
    before = path.read_bytes()
    moved = tmp_path / "preserved-original.jsonl"

    def changed_path():
        path.rename(moved)
        path.write_bytes(b"SYNTHETIC_REPLACEMENT_MUST_NOT_BE_APPENDED")
        return NOW

    with pytest.raises(InspectionAuditError):
        append(InspectionAuditLog(path, clock=changed_path))
    if moved.exists():
        assert moved.read_bytes() == before and path.read_bytes() == b"SYNTHETIC_REPLACEMENT_MUST_NOT_BE_APPENDED"
    else:
        assert path.read_bytes() == before  # Windows may deny rename of the open FD first.


def test_cross_process_successful_appends_are_not_lost(tmp_path):
    context = multiprocessing.get_context("spawn")
    path = tmp_path / "inspection.jsonl"
    barrier, queue = context.Barrier(2), context.Queue()
    workers = [context.Process(target=_worker_append, args=(str(path), barrier, queue)) for _ in range(2)]
    for worker in workers: worker.start()
    results = [queue.get(timeout=30) for _ in workers]
    for worker in workers:
        worker.join(timeout=30)
        assert worker.exitcode == 0
    succeeded = {value for status, value in results if status == "OK"}
    assert succeeded and all(status == "OK" or value == "INSPECTION_AUDIT_UNAVAILABLE" for status, value in results)
    records = history(InspectionAuditLog(path))["records"]
    assert len(records) == len(succeeded) and {row["record_id"] for row in records} == succeeded


def test_os_lock_releases_after_process_exit_without_deleting_lock_file(tmp_path):
    context = multiprocessing.get_context("spawn")
    path = tmp_path / "inspection.jsonl"; store = InspectionAuditLog(path)
    append(store)
    parent, child = context.Pipe()
    worker = context.Process(target=_worker_hold_then_exit, args=(str(path), child))
    worker.start()
    assert parent.poll(30) and parent.recv() == "LOCKED"
    try:
        with pytest.raises(InspectionAuditError): append(store)
        with pytest.raises(InspectionAuditError): history(store)
    finally:
        parent.send("EXIT"); worker.join(timeout=30)
    assert worker.exitcode == 0 and path.with_name(path.name + ".lock").exists()
    append(store)
    assert len(history(store)["records"]) == 2
