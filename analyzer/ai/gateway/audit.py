"""Explicit digest-only local gateway audit; not WORM or SIEM delivery.

The CLI operator selects an existing private parent and verifies its NTFS ACL.
File modes alone do not establish that ACL or power-loss durability. Records
are never rotated, truncated, migrated or deleted by this module.
"""
from __future__ import annotations

import json
import os
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

from analyzer.evidence import decode_json_object
from analyzer.raw_archive import _same_named_fd
from dashboard.audit import AuditLogRecord, InspectionAuditLog, _inspection_identity

SCOPE = "AUTHENTICATED_AI_GATEWAY_LOCAL_AUDIT_ONLY"
MAX_BYTES, MAX_RECORDS, MAX_LINE = 4 * 1024**2, 8192, 8192
_OUTER = {"id", "timestamp", "type", "actor", "action", "result", "detail"}
_EVENT = {"request_id", "route", "phase", "decision", "reason_code", "subject_sha256",
          "tenant_sha256", "content_sha256", "content_bytes", "backend_attempted",
          "backend_response_received", "model_executed"}
_DETAIL = _EVENT | {"schema_version", "scope", "event_domain"}
_RESTORE_EVENT = _EVENT | {"related_request_id"}
_RESTORE_DETAIL = _DETAIL | {"related_request_id"}
# HITL links a ticket, not an original model request; its wire shape is schema 3.
_HITL_DETAIL = _RESTORE_DETAIL
_CANARY_FIELDS = {"event_type", "canary_id_sha256", "match_variant"}
_CANARY_EVENT = _EVENT | _CANARY_FIELDS
_CANARY_DETAIL = _DETAIL | _CANARY_FIELDS
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}\Z")


class GatewayAuditError(ValueError):
    """A fixed failure without paths, input data or OS exception details."""

    def __init__(self):
        super().__init__("GATEWAY_AUDIT_UNAVAILABLE")


def _need(value):
    if not value:
        raise GatewayAuditError()


def _uuid(value):
    _need(type(value) is str)
    parsed = uuid.UUID(value)
    _need(parsed.version == 4 and str(parsed) == value)


def _event(value):
    _need(type(value) is dict)
    linked = value.get("route") in {"RESTORE", "HITL"}
    canary = bool(set(value) & _CANARY_FIELDS)
    _need(set(value) == (_CANARY_EVENT if canary else _RESTORE_EVENT if linked else _EVENT))
    if canary:
        triggered = (value["event_type"] == "AI_DECEPTION_CANARY_TRIGGERED" and value["decision"] == "BLOCK" and
                     value["reason_code"] == "AI_DECEPTION_CANARY_LEAK" and value["match_variant"] in {"NORMALIZED", "DECODED"})
        checked = (value["event_type"] == "AI_DECEPTION_CANARY_CHECKED" and value["decision"] in {"ALLOW", "MASK"} and
                   value["reason_code"] == "GATEWAY_OUTPUT_ALLOWED" and value["match_variant"] == "NONE")
        _need(value["route"] == "CHAT" and value["phase"] == "FINAL" and (triggered or checked) and
              value["backend_attempted"] is True and value["backend_response_received"] is True and
              type(value["content_sha256"]) is str and _HASH.fullmatch(value["content_sha256"]) is not None and
              type(value["canary_id_sha256"]) is str and _HASH.fullmatch(value["canary_id_sha256"]) is not None)
    _uuid(value["request_id"])
    _need(type(value["route"]) is str and value["route"] in {"INSPECT", "CHAT", "RAG", "RESTORE", "HITL"} and
          type(value["phase"]) is str and value["phase"] in {"RECEIVED", "INPUT", "DISPATCH", "OUTPUT", "FINAL"} and
          type(value["decision"]) is str and value["decision"] in {"ALLOW", "MASK", "BLOCK", "REJECT", "UNAVAILABLE", "ATTEMPT"} and
          type(value["reason_code"]) is str and _CODE.fullmatch(value["reason_code"]) is not None)
    for key in ("subject_sha256", "tenant_sha256", "content_sha256"):
        _need(value[key] is None or type(value[key]) is str and _HASH.fullmatch(value[key]) is not None)
    _need(value["content_bytes"] is None or type(value["content_bytes"]) is int and
          0 <= value["content_bytes"] <= 1048576)
    _need(type(value["backend_attempted"]) is bool and type(value["backend_response_received"]) is bool and
          (value["model_executed"] is None or type(value["model_executed"]) is bool))
    _need(not value["backend_response_received"] or value["backend_attempted"])
    _need(value["model_executed"] is not True or
          value["backend_attempted"] and value["backend_response_received"])
    _need(value["backend_attempted"] or value["model_executed"] is False)
    if linked:
        _need(value["backend_attempted"] is False and value["backend_response_received"] is False and
              value["model_executed"] is False)
        related = value["related_request_id"]
        if related is not None:
            _uuid(related)
        if value["phase"] == "FINAL" and value["decision"] == "ALLOW":
            _need(related is not None)
    return dict(value)


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


class _GatewayFile(InspectionAuditLog):
    """Reuse the existing plain-file/ancestor/OS-lock guards, not its schema."""

    def _parse(self, raw):
        _need(len(raw) <= MAX_BYTES and (not raw or raw.endswith(b"\n")))
        lines = raw.splitlines(keepends=True)
        _need(len(lines) <= MAX_RECORDS)
        records, ids = [], set()
        for line in lines:
            _need(0 < len(line) <= MAX_LINE and line.endswith(b"\n"))
            outer = decode_json_object(line)
            _need(set(outer) == _OUTER and all(type(value) is str for value in outer.values()))
            AuditLogRecord.model_validate(outer)
            _uuid(outer["id"])
            _need(outer["id"] not in ids and 20 <= len(outer["timestamp"]) <= 40)
            occurred = datetime.fromisoformat(outer["timestamp"])
            _need(occurred.tzinfo is not None and occurred.utcoffset() == UTC.utcoffset(occurred))
            detail = decode_json_object(outer["detail"].encode("utf-8"))
            _need(type(detail.get("schema_version")) is int and detail["scope"] == SCOPE and
                  detail["event_domain"] == "AI_SECURITY")
            version = detail["schema_version"]
            _need((version == 1 and set(detail) == _DETAIL and detail["route"] in {"INSPECT", "CHAT", "RAG"}) or
                  (version == 2 and set(detail) == _RESTORE_DETAIL and detail["route"] == "RESTORE") or
                  (version == 3 and set(detail) == _HITL_DETAIL and detail["route"] == "HITL") or
                  (version in {4, 5} and set(detail) == _CANARY_DETAIL and detail["route"] == "CHAT" and
                   detail["event_type"] == ("AI_DECEPTION_CANARY_TRIGGERED" if version == 4 else "AI_DECEPTION_CANARY_CHECKED")))
            event = _event({key: detail[key] for key in
                            (_CANARY_EVENT if version in {4, 5} else _RESTORE_EVENT if version in {2, 3} else _EVENT)})
            _need(outer["type"] == "AI_ACTION" and outer["actor"] == "authenticated-ai-gateway" and
                  outer["action"] == "gateway." + event["route"] and outer["result"] == event["decision"])
            ids.add(outer["id"])
            records.append(outer)
        return records

    def _read(self, stream):
        self._check_parents()
        named, before = self.path.lstat(), os.fstat(stream.fileno())
        self._file(named); self._file(before)
        _need(before.st_size <= MAX_BYTES and _same_named_fd(before, named))
        stream.seek(0)
        raw = stream.read(MAX_BYTES + 1)
        after, named_after = os.fstat(stream.fileno()), self.path.lstat()
        _need(_inspection_identity(before) == _inspection_identity(after) and
              _inspection_identity(named) == _inspection_identity(named_after) and
              _same_named_fd(after, named_after) and len(raw) == before.st_size)
        self._check_parents()
        return raw, self._parse(raw), _inspection_identity(after)


class GatewayAuditLog:
    """Constructor-only storage creation; append success requires fsync/readback.

    Cooperative threads/processes use the existing persistent empty .lock file
    with an OS lock released when its FD closes, including after process death.
    The filename's existence is never treated as ownership of a lock.
    """

    def __init__(self, path: Path):
        try:
            self._store = _GatewayFile(path)
            self._closed = False
            with self._store._mutex, self._store._locked(create=True):
                flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                try:
                    path.lstat()
                except FileNotFoundError:
                    flags |= os.O_CREAT | os.O_EXCL
                with os.fdopen(os.open(path, flags, 0o600), "r+b", buffering=0) as stream:
                    self._store._read(stream)
                    stream.flush()
                    os.fsync(stream.fileno())
            return
        except Exception:  # noqa: BLE001, S110 - Never log private paths or parser data.
            pass
        raise GatewayAuditError()

    def append(self, event: dict) -> None:
        self.append_many([event])

    def append_many(self, events: list[dict]) -> None:
        """Commit one bounded request batch, retaining every phase and fsync.

        No dispatch or successful HTTP response may precede this call's return.
        Partial writes/fsync errors remain failures; never truncate or repair.
        """
        try:
            _need(type(events) is list and 1 <= len(events) <= 8)
            events = [_event(event) for event in events]
            _need(len({event["request_id"] for event in events}) == 1)
            store = self._store
            with store._mutex:
                _need(not self._closed)
                with store._locked(create=False) as lock_fd:
                    flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                    with os.fdopen(os.open(store.path, flags), "r+b", buffering=0) as stream:
                        prior, records, prior_identity = store._read(stream)
                        _need(len(records) + len(events) <= MAX_RECORDS)
                        rows, lines = [], []
                        for event in events:
                            detail = {"schema_version": (4 if event["event_type"] == "AI_DECEPTION_CANARY_TRIGGERED" else 5) if "event_type" in event else
                                      {"RESTORE": 2, "HITL": 3}.get(event["route"], 1),
                                "scope": SCOPE, "event_domain": "AI_SECURITY", **event}
                            outer = AuditLogRecord(id=str(uuid.uuid4()), timestamp=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                                type="AI_ACTION", actor="authenticated-ai-gateway", action="gateway." + event["route"],
                                result=event["decision"], detail=_encode(detail).decode("ascii"))
                            line = _encode(outer.model_dump()) + b"\n"
                            _need(len(line) <= MAX_LINE)
                            rows.append(outer.model_dump())
                            lines.append(line)
                        batch = b"".join(lines)
                        _need(len(prior) + len(batch) <= MAX_BYTES)
                        store._check_lock(lock_fd)
                        named, descriptor = store.path.lstat(), os.fstat(stream.fileno())
                        store._file(named); store._file(descriptor)
                        _need(_inspection_identity(descriptor) == prior_identity and _same_named_fd(descriptor, named))
                        _need(stream.write(batch) == len(batch))
                        stream.flush()
                        os.fsync(stream.fileno())
                        actual, after, _ = store._read(stream)
                        _need(actual == prior + batch and after[-len(rows):] == rows)
            return
        except Exception:  # noqa: BLE001, S110 - Do not log private I/O exceptions; fail closed.
            pass
        raise GatewayAuditError()

    def close(self):
        # Per-operation FDs have already closed; close only disables this sink.
        with self._store._mutex:
            self._closed = True
