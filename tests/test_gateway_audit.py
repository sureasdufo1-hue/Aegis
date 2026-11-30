"""Synthetic digest-only gateway audit tests; no model/service/network use."""
import hashlib
import json
import multiprocessing
import os
import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest

from analyzer.ai.gateway import audit as gateway_audit
from analyzer.ai.gateway.audit import GatewayAuditError, GatewayAuditLog
from dashboard import audit as legacy_audit


def event(**changes):
    return {"request_id": "15f58028-cada-4576-8ebd-c268c4776c67", "route": "INSPECT", "phase": "INPUT",
            "decision": "BLOCK", "reason_code": "PROMPT_DIRECT_OVERRIDE", "subject_sha256": "1" * 64,
            "tenant_sha256": "2" * 64, "content_sha256": "3" * 64, "content_bytes": 64,
            "backend_attempted": False, "backend_response_received": False, "model_executed": False} | changes


def read(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def _append_worker(path, barrier, queue):
    try:
        sink = GatewayAuditLog(Path(path))
    except GatewayAuditError:
        sink = None
    barrier.wait(timeout=15)
    if sink is None:
        queue.put("BUSY")
        return
    try:
        sink.append(event())
        queue.put("OK")
    except GatewayAuditError:
        queue.put("BUSY")
    finally:
        sink.close()


def test_explicit_constructor_and_append_preserve_legacy_and_exact_outer_digest_shape(tmp_path, monkeypatch):
    legacy = tmp_path / "legacy.jsonl";legacy.write_bytes(b"existing legacy bytes\n")
    monkeypatch.setattr(legacy_audit, "AUDIT_LOG_FILE", legacy)
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    assert path.read_bytes() == b"" and path.with_name(path.name + ".lock").read_bytes() == b""
    assert sink.append(event()) is None
    prefix = path.read_bytes()
    sink.append(event(route="CHAT", phase="OUTPUT", decision="ALLOW", reason_code="OUTPUT_ALLOWED",
        backend_attempted=True, backend_response_received=True, model_executed=None))
    assert path.read_bytes().startswith(prefix) and legacy.read_bytes() == b"existing legacy bytes\n"
    rows = read(path)
    for row in rows:
        assert set(row) == {"id", "timestamp", "type", "actor", "action", "result", "detail"}
        assert uuid.UUID(row["id"]).version == 4
        stamp = datetime.fromisoformat(row["timestamp"])
        assert stamp.tzinfo is not None and stamp.utcoffset() == UTC.utcoffset(stamp)
        detail = json.loads(row["detail"])
        assert set(detail) == set(event()) | {"schema_version", "scope", "event_domain"}
        assert detail["scope"] == gateway_audit.SCOPE and detail["event_domain"] == "AI_SECURITY"
        assert row["type"] == "AI_ACTION" and row["actor"] == "authenticated-ai-gateway"
        assert row["action"] == "gateway." + detail["route"] and row["result"] == detail["decision"]
    sink.close();sink.close()
    with pytest.raises(GatewayAuditError):sink.append(event())


@pytest.mark.parametrize("changes", [{"raw_token": "SYNTHETIC_PRIVATE_CANARY"},
    {"body": "SYNTHETIC_PRIVATE_CANARY"}, {"exception": "SYNTHETIC_PRIVATE_CANARY"},
    {"reason_code": "contains raw words"}, {"reason_code": "A" * 65}, {"route": "../CHAT"},
    {"phase": "OTHER"}, {"decision": "PASS"}, {"request_id": "not-uuid"},
    {"subject_sha256": "raw-subject"}, {"tenant_sha256": 1}, {"content_bytes": True},
    {"content_bytes": -1}, {"content_bytes": 1048577}, {"backend_attempted": 1},
    {"backend_response_received": True}, {"model_executed": True}, {"model_executed": None}])
def test_unknown_raw_fields_and_impossible_flags_never_reach_log(tmp_path, changes):
    path = tmp_path / "gateway.jsonl";sink = GatewayAuditLog(path)
    with pytest.raises(GatewayAuditError) as caught:sink.append(event(**changes))
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and vars(caught.value) == {}
    assert caught.value.__context__ is None and path.read_bytes() == b""
    assert b"SYNTHETIC_PRIVATE_CANARY" not in path.read_bytes()


@pytest.mark.parametrize("corruption", ["partial", "duplicate", "extra", "nonfinite", "wrong_actor", "duplicate_id"])
def test_corrupt_existing_bytes_are_neither_skipped_repaired_nor_appended(tmp_path, corruption):
    path = tmp_path / "gateway.jsonl";sink = GatewayAuditLog(path);sink.append(event())
    raw = path.read_bytes()
    if corruption == "partial":raw = raw[:-1]
    elif corruption == "duplicate":raw = raw.replace(b'{"action":', b'{"action":"DUPLICATE","action":', 1)
    elif corruption == "extra":raw = raw.replace(b'{"action":', b'{"raw":"SYNTHETIC_PRIVATE_CANARY","action":', 1)
    elif corruption == "nonfinite":raw = raw.replace(b'{"action":', b'{"extra":NaN,"action":', 1)
    elif corruption == "wrong_actor":raw = raw.replace(b'authenticated-ai-gateway', b'arbitrary-self-reported')
    else:raw += raw
    path.write_bytes(raw)
    for call in (lambda: sink.append(event()), lambda: GatewayAuditLog(path)):
        with pytest.raises(GatewayAuditError, match="^GATEWAY_AUDIT_UNAVAILABLE$"):call()
        assert path.read_bytes() == raw


def test_explicit_absolute_existing_parent_and_plain_paths_only(tmp_path):
    for path in [Path("relative.jsonl"), tmp_path / "absent" / "gateway.jsonl"]:
        with pytest.raises(GatewayAuditError):GatewayAuditLog(path)
    path = tmp_path / "gateway.jsonl";sink = GatewayAuditLog(path);sink.append(event());sink.close()
    alias = tmp_path / "hardlink.jsonl"
    os.link(path, alias)
    with pytest.raises(GatewayAuditError):GatewayAuditLog(alias)
    with pytest.raises(GatewayAuditError):GatewayAuditLog(path)


def test_symlink_parent_and_file_are_rejected_when_supported(tmp_path):
    private = tmp_path / "private";private.mkdir()
    parent_alias = tmp_path / "alias"
    try:parent_alias.symlink_to(private, target_is_directory=True)
    except OSError:pytest.skip("User symlink privilege is not available")
    with pytest.raises(GatewayAuditError):GatewayAuditLog(parent_alias / "gateway.jsonl")
    target = private / "target.jsonl";target.write_bytes(b"")
    link = private / "link.jsonl";link.symlink_to(target)
    with pytest.raises(GatewayAuditError):GatewayAuditLog(link)


def test_bounds_and_fsync_failure_never_report_append_success(tmp_path, monkeypatch):
    path = tmp_path / "gateway.jsonl";sink = GatewayAuditLog(path);sink.append(event());prefix = path.read_bytes()
    monkeypatch.setattr(gateway_audit, "MAX_RECORDS", 1)
    with pytest.raises(GatewayAuditError):sink.append(event())
    assert path.read_bytes() == prefix
    monkeypatch.setattr(gateway_audit, "MAX_RECORDS", 8192)
    monkeypatch.setattr(gateway_audit, "MAX_BYTES", len(prefix))
    with pytest.raises(GatewayAuditError):sink.append(event())
    assert path.read_bytes() == prefix
    monkeypatch.setattr(gateway_audit, "MAX_BYTES", 4 * 1024**2)
    def failed_fsync(_fd):raise OSError("SYNTHETIC_PRIVATE_CANARY")
    monkeypatch.setattr(gateway_audit.os, "fsync", failed_fsync)
    with pytest.raises(GatewayAuditError) as caught:sink.append(event())
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and caught.value.__context__ is None
    assert path.read_bytes().startswith(prefix)  # No automatic rollback/truncation.


def test_deleted_storage_is_not_recreated_by_request_append(tmp_path):
    path = tmp_path / "gateway.jsonl";sink = GatewayAuditLog(path);path.unlink()
    with pytest.raises(GatewayAuditError):sink.append(event())
    assert not path.exists()


def test_request_batch_preserves_all_phases_with_one_fsync_and_readback(tmp_path, monkeypatch):
    path = tmp_path / "batch.jsonl"
    sink = GatewayAuditLog(path)
    real_fsync, calls = gateway_audit.os.fsync, []
    def sync(fd):
        calls.append(True)
        return real_fsync(fd)
    monkeypatch.setattr(gateway_audit.os, "fsync", sync)
    events = [event(phase="RECEIVED"), event(phase="INPUT"), event(phase="FINAL")]
    sink.append_many(events)
    assert len(calls) == 1
    assert [json.loads(row["detail"])["phase"] for row in read(path)] == ["RECEIVED", "INPUT", "FINAL"]
    GatewayAuditLog(path).close()


@pytest.mark.parametrize("kind", ["empty", "too-many", "mixed-request", "invalid-event"])
def test_invalid_batch_never_partially_appends(tmp_path, kind):
    path = tmp_path / "batch.jsonl"
    sink = GatewayAuditLog(path)
    rows = {"empty": [], "too-many": [event()] * 9,
            "mixed-request": [event(), event(request_id=str(uuid.uuid4()))],
            "invalid-event": [event(), event(content_bytes=True)]}[kind]
    with pytest.raises(GatewayAuditError):
        sink.append_many(rows)
    assert path.read_bytes() == b""


def test_two_processes_have_no_successful_lost_append_and_reopen_releases_lock(tmp_path):
    path = tmp_path / "gateway.jsonl";GatewayAuditLog(path).close()
    context = multiprocessing.get_context("spawn")
    barrier, queue = context.Barrier(2), context.Queue()
    workers = [context.Process(target=_append_worker, args=(str(path), barrier, queue)) for _ in range(2)]
    for worker in workers:worker.start()
    results = [queue.get(timeout=25) for _ in workers]
    for worker in workers:worker.join(timeout=20);assert worker.exitcode == 0
    assert "OK" in results and len(read(path)) == results.count("OK")
    sink = GatewayAuditLog(path);sink.append(event());sink.close()
    assert len(read(path)) == results.count("OK") + 1


def restore_event(**changes):
    return event(request_id="6d6e54d2-f303-4921-bfe5-1c7b49da1909", route="RESTORE", phase="FINAL",
        decision="ALLOW", reason_code="GATEWAY_RESTORATION_ALLOWED") | {
            "related_request_id": "15f58028-cada-4576-8ebd-c268c4776c67"} | changes


def test_restore_v2_appends_after_exact_v1_bytes_and_reopens_without_migration(tmp_path):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    original = event(route="CHAT", phase="FINAL", decision="MASK", reason_code="GATEWAY_OUTPUT_MASKED",
        backend_attempted=True, backend_response_received=True, model_executed=None)
    sink.append(original)
    prefix = path.read_bytes()
    prefix_sha = hashlib.sha256(prefix).hexdigest()
    sink.append(restore_event(phase="RECEIVED", decision="ATTEMPT", reason_code="GATEWAY_REQUEST_RECEIVED", related_request_id=None))
    sink.append(restore_event())
    sink.append(event(route="RAG", phase="FINAL", decision="REJECT", reason_code="GATEWAY_RAG_DENIED"))
    raw = path.read_bytes()
    assert raw[:len(prefix)] == prefix and hashlib.sha256(raw[:len(prefix)]).hexdigest() == prefix_sha
    sink.close()
    reopened = GatewayAuditLog(path)
    assert path.read_bytes() == raw
    rows = read(path)
    details = [json.loads(row["detail"]) for row in rows]
    assert [row["schema_version"] for row in details] == [1, 2, 2, 1]
    assert [len(row) for row in details] == [15, 16, 16, 15]
    assert details[0] == {"schema_version": 1, "scope": gateway_audit.SCOPE, "event_domain": "AI_SECURITY", **original}
    assert details[1]["related_request_id"] is None
    assert details[2]["related_request_id"] == original["request_id"]
    assert details[2]["request_id"] != details[2]["related_request_id"]
    assert rows[2]["action"] == "gateway.RESTORE"
    assert all(details[2][key] is False for key in ("backend_attempted", "backend_response_received", "model_executed"))
    assert all("related_request_id" not in details[index] for index in (0, 3))
    reopened.close()


@pytest.mark.parametrize("phase,decision,reason", [("RECEIVED", "ATTEMPT", "GATEWAY_REQUEST_RECEIVED"),
    ("FINAL", "REJECT", "GATEWAY_AUTHENTICATION_FAILED"), ("FINAL", "REJECT", "GATEWAY_RESTORATION_RESOURCE_INVALID"),
    ("FINAL", "UNAVAILABLE", "GATEWAY_RESTORATION_UNAVAILABLE")])
def test_restore_authentication_or_resource_failures_may_have_no_original_chat_reference(tmp_path, phase, decision, reason):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(restore_event(phase=phase, decision=decision, reason_code=reason, related_request_id=None))
    detail = json.loads(read(path)[0]["detail"])
    assert detail["schema_version"] == 2 and detail["related_request_id"] is None
    assert all(detail[key] is False for key in ("backend_attempted", "backend_response_received", "model_executed"))


@pytest.mark.parametrize("changes", [{"related_request_id": None}, {"related_request_id": "not-uuid"},
    {"related_request_id": "15F58028-CADA-4576-8EBD-C268C4776C67"},
    {"related_request_id": "15f58028-cada-1576-8ebd-c268c4776c67"}, {"related_request_id": 1},
    {"backend_attempted": True}, {"backend_attempted": True, "backend_response_received": True},
    {"backend_attempted": True, "backend_response_received": True, "model_executed": True},
    {"model_executed": None}, {"backend_attempted": 0}, {"backend_response_received": 0}, {"model_executed": 0},
    {"raw_token": "SYNTHETIC_PRIVATE_CANARY"}, {"query": "SYNTHETIC_PRIVATE_CANARY"},
    {"restored_text": "SYNTHETIC_PRIVATE_CANARY"}, {"pii": "SYNTHETIC_PRIVATE_CANARY"},
    {"vault_key": "SYNTHETIC_PRIVATE_CANARY"}])
def test_restore_missing_reference_false_execution_flags_or_plaintext_never_reach_log(tmp_path, changes):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(event())
    prefix = path.read_bytes()
    with pytest.raises(GatewayAuditError) as caught:
        sink.append(restore_event(**changes))
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and caught.value.__context__ is None
    assert path.read_bytes() == prefix and b"SYNTHETIC_PRIVATE_CANARY" not in path.read_bytes()


@pytest.mark.parametrize("route", ["INSPECT", "CHAT", "RAG"])
def test_related_request_id_cannot_expand_existing_route_v1_schema(tmp_path, route):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    with pytest.raises(GatewayAuditError):
        sink.append(event(route=route, related_request_id=None))
    assert path.read_bytes() == b""


def test_restore_event_requires_the_new_link_key_even_when_resource_is_unknown(tmp_path):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    value = restore_event(phase="FINAL", decision="REJECT", related_request_id=None)
    del value["related_request_id"]
    with pytest.raises(GatewayAuditError):
        sink.append(value)
    assert path.read_bytes() == b""


@pytest.mark.parametrize("corruption", ["restore-as-v1", "legacy-as-v2", "restore-missing-reference", "extra-raw-key", "null-allowed-reference",
    "restore-claims-model", "unknown-version", "bool-version"])
def test_mixed_schema_parser_rejects_invalid_version_route_or_restore_contract_without_rewriting(tmp_path, corruption):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(event())
    sink.append(restore_event())
    rows = read(path)
    detail = json.loads(rows[1]["detail"])
    if corruption == "restore-as-v1":
        detail["schema_version"] = 1
    elif corruption == "legacy-as-v2":
        detail["route"] = "CHAT"
        rows[1]["action"] = "gateway.CHAT"
    elif corruption == "restore-missing-reference":
        del detail["related_request_id"]
    elif corruption == "extra-raw-key":
        detail["raw"] = "SYNTHETIC_PRIVATE_CANARY"
    elif corruption == "null-allowed-reference":
        detail["related_request_id"] = None
    elif corruption == "restore-claims-model":
        detail.update(backend_attempted=True, backend_response_received=True, model_executed=True)
    elif corruption == "unknown-version":
        detail["schema_version"] = 3
    else:
        detail["schema_version"] = True
    rows[1]["detail"] = gateway_audit._encode(detail).decode("ascii")
    invalid = b"".join(gateway_audit._encode(row) + b"\n" for row in rows)
    path.write_bytes(invalid)
    for call in (lambda: GatewayAuditLog(path), lambda: sink.append(event())):
        with pytest.raises(GatewayAuditError, match="^GATEWAY_AUDIT_UNAVAILABLE$"):
            call()
        assert path.read_bytes() == invalid


def test_restore_append_fsync_error_is_not_success_and_does_not_truncate_prior_rows(tmp_path, monkeypatch):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(event())
    prefix = path.read_bytes()

    def failed_fsync(_fd):
        raise OSError("SYNTHETIC_PRIVATE_CANARY")

    monkeypatch.setattr(gateway_audit.os, "fsync", failed_fsync)
    with pytest.raises(GatewayAuditError) as caught:
        sink.append(restore_event())
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and caught.value.__context__ is None
    assert path.read_bytes().startswith(prefix)
    assert b"SYNTHETIC_PRIVATE_CANARY" not in path.read_bytes()


def hitl_event(**changes):
    return event(request_id="ddda9c71-33fe-4dce-8c3b-c69ec08d5593", route="HITL", phase="FINAL",
        decision="ALLOW", reason_code="GATEWAY_HITL_REVIEW_COMMIT_PREPARED") | {
            "related_request_id": "da771cbe-2a3f-4f8e-9957-747482ef8d8a"} | changes


def test_hitl_v3_keeps_exact_v1_v2_prefix_and_reopens_all_three_schemas(tmp_path):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    originals = [event(route="CHAT"), restore_event()]
    for original in originals:
        sink.append(original)
    prefix = path.read_bytes()
    prefix_sha = hashlib.sha256(prefix).hexdigest()
    sink.append(hitl_event(phase="RECEIVED", decision="ATTEMPT", reason_code="GATEWAY_REQUEST_RECEIVED",
        related_request_id=None))
    sink.append(hitl_event(phase="OUTPUT", reason_code="GATEWAY_HITL_CATALOG_ALLOWED", related_request_id=None))
    sink.append(hitl_event())
    raw = path.read_bytes()
    assert raw[:len(prefix)] == prefix and hashlib.sha256(raw[:len(prefix)]).hexdigest() == prefix_sha
    sink.close()
    GatewayAuditLog(path).close()
    assert path.read_bytes() == raw
    rows = read(path)
    details = [json.loads(row["detail"]) for row in rows]
    assert [detail["schema_version"] for detail in details] == [1, 2, 3, 3, 3]
    assert [len(detail) for detail in details] == [15, 16, 16, 16, 16]
    for index, original in enumerate(originals):
        assert details[index] == {"schema_version": index + 1, "scope": gateway_audit.SCOPE,
            "event_domain": "AI_SECURITY", **original}
    assert all(set(row) == gateway_audit._OUTER for row in rows)
    assert details[-1] == {"schema_version": 3, "scope": gateway_audit.SCOPE,
        "event_domain": "AI_SECURITY", **hitl_event()}
    assert rows[-1]["action"] == "gateway.HITL" and rows[-1]["result"] == "ALLOW"
    assert details[-1]["request_id"] != details[-1]["related_request_id"]
    assert all(details[-1][key] is False for key in (
        "backend_attempted", "backend_response_received", "model_executed"))
    # This receipt precedes the ticket-store commit; ALLOW is not execution or user receipt proof.
    assert details[-1]["reason_code"] == "GATEWAY_HITL_REVIEW_COMMIT_PREPARED"


@pytest.mark.parametrize("phase,decision,reason", [
    ("RECEIVED", "ATTEMPT", "GATEWAY_REQUEST_RECEIVED"),
    ("FINAL", "REJECT", "GATEWAY_AUTHENTICATION_FAILED"),
    ("FINAL", "REJECT", "GATEWAY_HITL_RESOURCE_INVALID"),
    ("FINAL", "UNAVAILABLE", "GATEWAY_HITL_UNAVAILABLE"),
    ("OUTPUT", "ALLOW", "GATEWAY_HITL_CATALOG_ALLOWED"),
])
def test_hitl_auth_resource_or_catalog_events_do_not_invent_ticket_identity(tmp_path, phase, decision, reason):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(hitl_event(phase=phase, decision=decision, reason_code=reason, related_request_id=None))
    detail = json.loads(read(path)[0]["detail"])
    assert detail["schema_version"] == 3 and detail["related_request_id"] is None
    assert all(detail[key] is False for key in ("backend_attempted", "backend_response_received", "model_executed"))


@pytest.mark.parametrize("changes", [
    {"related_request_id": None}, {"related_request_id": "not-uuid"},
    {"related_request_id": "DA771CBE-2A3F-4F8E-9957-747482EF8D8A"},
    {"related_request_id": "da771cbe-2a3f-1f8e-9957-747482ef8d8a"}, {"related_request_id": True},
    {"backend_attempted": True}, {"backend_attempted": True, "backend_response_received": True},
    {"backend_attempted": True, "backend_response_received": True, "model_executed": True},
    {"model_executed": None}, {"backend_attempted": 0}, {"backend_response_received": 0}, {"model_executed": 0},
    {"nonce": "SYNTHETIC_PRIVATE_CANARY"}, {"jwt": "SYNTHETIC_PRIVATE_CANARY"},
    {"raw_token": "SYNTHETIC_PRIVATE_CANARY"}, {"query": "SYNTHETIC_PRIVATE_CANARY"},
    {"pii": "SYNTHETIC_PRIVATE_CANARY"}, {"key": "SYNTHETIC_PRIVATE_CANARY"},
    {"reason_code": "raw@example.invalid"},
])
def test_hitl_ticket_flags_or_raw_fields_fail_closed_before_append(tmp_path, changes):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(event())
    sink.append(restore_event())
    prefix = path.read_bytes()
    with pytest.raises(GatewayAuditError) as caught:
        sink.append(hitl_event(**changes))
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and caught.value.__context__ is None
    assert path.read_bytes() == prefix and b"SYNTHETIC_PRIVATE_CANARY" not in prefix


def test_hitl_missing_link_key_is_not_an_older_schema_event(tmp_path):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    value = hitl_event(phase="FINAL", decision="REJECT", related_request_id=None)
    del value["related_request_id"]
    with pytest.raises(GatewayAuditError):
        sink.append(value)
    assert path.read_bytes() == b""


@pytest.mark.parametrize("corruption", [
    "hitl-as-v1", "hitl-as-v2", "restore-as-v3", "legacy-as-v3", "missing-link",
    "null-final-allow-link", "extra-nonce", "extra-jwt", "claims-model", "unknown-version", "bool-version",
])
def test_three_schema_parser_rejects_cross_version_or_corrupt_hitl_without_rewriting(tmp_path, corruption):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    for value in (event(), restore_event(), hitl_event()):
        sink.append(value)
    rows = read(path)
    detail = json.loads(rows[2]["detail"])
    if corruption in {"hitl-as-v1", "hitl-as-v2"}:
        detail["schema_version"] = 1 if corruption == "hitl-as-v1" else 2
    elif corruption in {"restore-as-v3", "legacy-as-v3"}:
        detail["route"] = "RESTORE" if corruption == "restore-as-v3" else "CHAT"
        rows[2]["action"] = "gateway." + detail["route"]
        if corruption == "legacy-as-v3":
            del detail["related_request_id"]
    elif corruption == "missing-link":
        del detail["related_request_id"]
    elif corruption == "null-final-allow-link":
        detail["related_request_id"] = None
    elif corruption in {"extra-nonce", "extra-jwt"}:
        detail[corruption.removeprefix("extra-")] = "SYNTHETIC_PRIVATE_CANARY"
    elif corruption == "claims-model":
        detail.update(backend_attempted=True, backend_response_received=True, model_executed=True)
    else:
        detail["schema_version"] = 4 if corruption == "unknown-version" else True
    rows[2]["detail"] = gateway_audit._encode(detail).decode("ascii")
    invalid = b"".join(gateway_audit._encode(row) + b"\n" for row in rows)
    path.write_bytes(invalid)
    for call in (lambda: GatewayAuditLog(path), lambda: sink.append(hitl_event())):
        with pytest.raises(GatewayAuditError, match="^GATEWAY_AUDIT_UNAVAILABLE$"):
            call()
        assert path.read_bytes() == invalid


def test_hitl_fsync_failure_does_not_report_prepared_commit_or_rewrite_prefix(tmp_path, monkeypatch):
    path = tmp_path / "gateway.jsonl"
    sink = GatewayAuditLog(path)
    sink.append(event())
    sink.append(restore_event())
    prefix = path.read_bytes()

    def failed_fsync(_fd):
        raise OSError("SYNTHETIC_PRIVATE_CANARY")

    monkeypatch.setattr(gateway_audit.os, "fsync", failed_fsync)
    with pytest.raises(GatewayAuditError) as caught:
        sink.append(hitl_event())
    assert str(caught.value) == "GATEWAY_AUDIT_UNAVAILABLE" and caught.value.__context__ is None
    assert path.read_bytes().startswith(prefix)
    assert b"SYNTHETIC_PRIVATE_CANARY" not in path.read_bytes()
