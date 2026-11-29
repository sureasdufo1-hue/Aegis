"""Synthetic digest-only gateway audit tests; no model/service/network use."""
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
