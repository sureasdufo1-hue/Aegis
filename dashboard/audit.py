import hashlib
import json
import os
import re
import stat
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from analyzer.evidence import decode_json_object
from analyzer.ingestion import _checked_path
from analyzer.raw_archive import _plain, _same_named_fd

AUDIT_LOG_FILE = Path("logs/audit_log.jsonl")


class AuditLogRecord(BaseModel):
    id: str = Field(description="Unique audit record ID")
    timestamp: str = Field(description="ISO 8601 timestamp")
    type: str = Field(description="Event category: AUTH, POLICY, INCIDENT, AI_ACTION, SYSTEM")
    actor: str = Field(description="User or system triggering the event")
    action: str = Field(description="Short human-readable action description")
    result: str = Field(default="NOT VERIFIED", description="Caller-declared result; missing results remain NOT VERIFIED")
    detail: str = Field(default="", description="Extended context or technical parameters")


INITIAL_AUDIT_SEEDS: list[dict[str, Any]] = [
    {
        "id": "AUD-001",
        "timestamp": "2026-09-16T17:08:33+09:00",
        "type": "AUTH",
        "actor": "admin",
        "action": "Administrator login",
        "result": "SUCCESS",
        "detail": "Console login via Web UI (10.10.70.151) using local credentials.",
    },
    {
        "id": "AUD-002",
        "timestamp": "2026-09-16T17:07:21+09:00",
        "type": "SYSTEM",
        "actor": "system",
        "action": "Suricata rule reload",
        "result": "SUCCESS",
        "detail": "Live reload signal sent to PID 1240. 128 active rules verified (suricata -T ok).",
    },
    {
        "id": "AUD-003",
        "timestamp": "2026-09-16T17:06:19+09:00",
        "type": "INCIDENT",
        "actor": "wazuh-agent",
        "action": "Wazuh alert received",
        "result": "SUCCESS",
        "detail": "Event forwarded from soc-sensor to soc-wazuh-manager (10.77.10.10:1514).",
    },
    {
        "id": "AUD-004",
        "timestamp": "2026-09-16T17:05:14+09:00",
        "type": "AI_ACTION",
        "actor": "ai-copilot",
        "action": "AI correlation completed",
        "result": "SUCCESS",
        "detail": "Cross-correlated 3 attack stages for IP 10.77.20.20 -> INC-10.77.20.20.",
    },
    {
        "id": "AUD-005",
        "timestamp": "2026-09-16T17:04:02+09:00",
        "type": "POLICY",
        "actor": "soc-analyst",
        "action": "IP block approved",
        "result": "SUCCESS",
        "detail": "HITL proposal APR-20.20-001 approved in Dry-Run mode for gateway nftables.",
    },
]


def init_audit_log_if_needed() -> None:
    if not AUDIT_LOG_FILE.exists():
        AUDIT_LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
        try:
            with open(AUDIT_LOG_FILE, "x", encoding="utf-8"):
                pass  # New logs start empty; known demonstration rows are never observations.
        except FileExistsError:
            pass


def record_audit_log(
    event_type: str,
    action: str,
    actor: str = "soc-analyst",
    result: str = "NOT VERIFIED",
    detail: Any = "",
) -> AuditLogRecord:
    init_audit_log_if_needed()
    now_str = datetime.now(UTC).isoformat()
    record_id = f"AUD-{int(datetime.now(UTC).timestamp() * 1000) % 1000000:06d}"
    if isinstance(detail, (dict, list)):
        detail_str = json.dumps(detail, ensure_ascii=False)
    else:
        detail_str = str(detail)
    rec = AuditLogRecord(
        id=record_id,
        timestamp=now_str,
        type=event_type,
        actor=actor,
        action=action,
        result=result,
        detail=detail_str,
    )
    with open(AUDIT_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec.model_dump(), ensure_ascii=False) + "\n")
    return rec


def get_audit_logs(limit: int = 100) -> list[AuditLogRecord]:
    records: list[AuditLogRecord] = []
    if not AUDIT_LOG_FILE.exists():
        return records
    with open(AUDIT_LOG_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    value = json.loads(line)
                    if value in INITIAL_AUDIT_SEEDS:
                        continue  # Preserve old files, exclude exact known demonstration rows.
                    records.append(AuditLogRecord.model_validate(value))
                except (json.JSONDecodeError, ValueError, KeyError):
                    continue
    records.sort(key=lambda x: x.timestamp, reverse=True)
    return records[:limit]


INSPECTION_HISTORY_SCOPE = "LOCAL_AI_INSPECTION_HISTORY_ONLY"
MAX_INSPECTION_BYTES, MAX_INSPECTION_RECORDS, MAX_INSPECTION_LINE = 8 * 1024**2, 2048, 16 * 1024
_AUDIT_KEYS = {"id", "timestamp", "type", "actor", "action", "result", "detail"}
_INSPECTION_KEYS = {"record_id", "recorded_at_utc", "subject_type", "subject_id", "work_id", "inspection"}
_DETAIL_KEYS = _INSPECTION_KEYS | {"schema_version", "scope", "sequence", "previous_entry_sha256", "entry_sha256"}


class InspectionAuditError(ValueError):
    """Fixed unavailable state; no input, storage path or OS exception reflection."""


def _inspection_need(value):
    if not value:
        raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE") from None


def _inspection_encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _inspection_sha(value):
    return hashlib.sha256(_inspection_encode(value)).hexdigest()


def _inspection_binding(subject_type, subject_id, work_id):
    _inspection_need(type(subject_type) is str and subject_type in {"case", "asset", "observation"} and
        type(subject_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", subject_id))
    if subject_type == "observation":
        _inspection_need(re.fullmatch(r"obs-[a-f0-9]{64}", subject_id) and type(work_id) is str)
        parsed = uuid.UUID(work_id)
        _inspection_need(parsed.version == 4 and str(parsed) == work_id)
    else:
        _inspection_need(work_id is None)
    return subject_type, subject_id, work_id


def _inspection_annotation(value):
    # Runtime-local import avoids audit/service import cycles. Reuse the exact
    # approved plaintext-free annotation, including nullable input SHA/flags.
    from dashboard.case_briefing import security_inspection_annotation
    return security_inspection_annotation(value)


def _inspection_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


class InspectionAuditLog:
    """Opt-in private JSONL using the existing AuditLogRecord seven-key shape.

    The local operator supplies an existing private parent and verifies its ACL.
    Modes/path checks are not an ACL attestation or administrator-resistant WORM.
    A persistent plain .lock file uses OS locks released when its FD closes;
    the file's existence never means a lock is held. No old log is migrated.
    """

    def __init__(self, path: Path, *, clock=None):
        try:
            _inspection_need(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts and
                re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", path.name) and
                (clock is None or callable(clock)))
            _checked_path(path.parent, "directory")
            self.path, self._clock, self._mutex = path, clock, threading.RLock()
            self._parent_identity = self._parents()
        except Exception:  # noqa: BLE001 - Public optional-storage errors never reflect private content.
            raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE") from None

    def _parents(self):
        _checked_path(self.path.parent, "directory")
        return tuple((info.st_dev, info.st_ino) for info in (parent.lstat() for parent in reversed(self.path.parents)))

    def _check_parents(self):
        _inspection_need(self._parents() == self._parent_identity)

    def _file(self, info):
        _inspection_need(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1)

    def _check_lock(self, descriptor):
        info, named = os.fstat(descriptor), self.path.with_name(self.path.name + ".lock").lstat()
        self._file(info)
        self._file(named)
        _inspection_need(info.st_size == named.st_size == 0 and _same_named_fd(info, named))
        self._check_parents()

    @contextmanager
    def _locked(self, *, create):
        self._check_parents()
        lock = self.path.with_name(self.path.name + ".lock")
        flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        descriptor = None
        try:
            if create:
                try:
                    descriptor = os.open(lock, flags | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    descriptor = os.open(lock, flags)
            else:
                descriptor = os.open(lock, flags)  # GET never creates storage.
            self._check_lock(descriptor)
            if os.name == "nt":
                import msvcrt
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Windows byte-range locks may extend past the empty file's EOF.
            # Keep this file empty; it contains no user data or stale sentinel.
            self._check_lock(descriptor)
            yield descriptor
            self._check_lock(descriptor)
        finally:
            if descriptor is not None:
                # Closing the FD releases its OS lock even after an exception;
                # process termination also releases it. Never unlink/adopt it.
                os.close(descriptor)

    def _parse(self, raw):
        _inspection_need(len(raw) <= MAX_INSPECTION_BYTES and (not raw or raw.endswith(b"\n")))
        lines = raw.splitlines(keepends=True)
        _inspection_need(len(lines) <= MAX_INSPECTION_RECORDS)
        records, ids, previous = [], set(), None
        for sequence, line in enumerate(lines, 1):
            _inspection_need(0 < len(line) <= MAX_INSPECTION_LINE and line.endswith(b"\n"))
            outer = decode_json_object(line)
            _inspection_need(set(outer) == _AUDIT_KEYS and all(type(value) is str for value in outer.values()))
            AuditLogRecord.model_validate(outer)
            _inspection_need(outer["type"] == "AI_ACTION" and outer["actor"] == "local-ai-inspection" and outer["result"] == "BLOCK")
            body = decode_json_object(outer["detail"].encode("utf-8"))
            _inspection_need(set(body) == _DETAIL_KEYS and type(body["schema_version"]) is int and body["schema_version"] == 1 and
                body["scope"] == INSPECTION_HISTORY_SCOPE and type(body["sequence"]) is int and body["sequence"] == sequence and
                body["previous_entry_sha256"] == previous and outer["id"] == body["record_id"] and outer["timestamp"] == body["recorded_at_utc"])
            _inspection_binding(body["subject_type"], body["subject_id"], body["work_id"])
            identity = body["record_id"]
            _inspection_need(type(identity) is str and identity.startswith("INSP-") and identity not in ids)
            parsed_id = uuid.UUID(identity[5:])
            _inspection_need(parsed_id.version == 4 and "INSP-" + str(parsed_id) == identity)
            stamp = body["recorded_at_utc"]
            _inspection_need(type(stamp) is str and 20 <= len(stamp) <= 40)
            occurred = datetime.fromisoformat(stamp)
            _inspection_need(occurred.tzinfo is not None and occurred.utcoffset() == UTC.utcoffset(occurred))
            annotation = _inspection_annotation(body["inspection"])
            _inspection_need(outer["action"] == annotation["phase"] + "_INSPECTION_BLOCKED" and
                type(body["entry_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", body["entry_sha256"]) and
                body["entry_sha256"] == _inspection_sha({key: value for key, value in body.items() if key != "entry_sha256"}))
            ids.add(identity)
            previous = body["entry_sha256"]
            records.append(body)
        return records

    def _read(self, stream):
        self._check_parents()
        named, before = self.path.lstat(), os.fstat(stream.fileno())
        self._file(named)
        self._file(before)
        _inspection_need(before.st_size <= MAX_INSPECTION_BYTES and _same_named_fd(before, named))
        stream.seek(0)
        raw = stream.read(MAX_INSPECTION_BYTES + 1)
        after, named_after = os.fstat(stream.fileno()), self.path.lstat()
        _inspection_need(_inspection_identity(before) == _inspection_identity(after) and
            _inspection_identity(named) == _inspection_identity(named_after) and _same_named_fd(after, named_after) and len(raw) == before.st_size)
        self._check_parents()
        return raw, self._parse(raw), _inspection_identity(after)

    def append(self, *, subject_type, subject_id, work_id, inspection):
        try:
            _inspection_binding(subject_type, subject_id, work_id)
            annotation = _inspection_annotation(inspection)
            with self._mutex, self._locked(create=True) as lock_fd:
                flags = os.O_RDWR | os.O_APPEND | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                try:
                    self.path.lstat()
                except FileNotFoundError:
                    flags |= os.O_CREAT | os.O_EXCL
                with os.fdopen(os.open(self.path, flags, 0o600), "r+b", buffering=0) as stream:
                    prior, records, prior_identity = self._read(stream)
                    _inspection_need(len(records) < MAX_INSPECTION_RECORDS)
                    now = datetime.now(UTC) if self._clock is None else self._clock()
                    _inspection_need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None)
                    body = {"record_id": "INSP-" + str(uuid.uuid4()), "recorded_at_utc": now.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                        "subject_type": subject_type, "subject_id": subject_id, "work_id": work_id, "inspection": annotation,
                        "schema_version": 1, "scope": INSPECTION_HISTORY_SCOPE, "sequence": len(records) + 1,
                        "previous_entry_sha256": records[-1]["entry_sha256"] if records else None}
                    body["entry_sha256"] = _inspection_sha(body)
                    outer = AuditLogRecord(id=body["record_id"], timestamp=body["recorded_at_utc"], type="AI_ACTION",
                        actor="local-ai-inspection", action=annotation["phase"] + "_INSPECTION_BLOCKED", result="BLOCK",
                        detail=_inspection_encode(body).decode("utf-8"))
                    line = _inspection_encode(outer.model_dump()) + b"\n"
                    _inspection_need(len(line) <= MAX_INSPECTION_LINE and len(prior) + len(line) <= MAX_INSPECTION_BYTES)
                    self._check_lock(lock_fd)
                    named, descriptor = self.path.lstat(), os.fstat(stream.fileno())
                    self._file(named)
                    self._file(descriptor)
                    _inspection_need(_inspection_identity(descriptor) == prior_identity and _same_named_fd(descriptor, named))
                    _inspection_need(stream.write(line) == len(line))  # One append; no rewrite/truncate/retry.
                    stream.flush()
                    os.fsync(stream.fileno())
                    actual, after, _ = self._read(stream)
                    _inspection_need(actual == prior + line and after[-1] == body)
                    return {key: body[key] for key in _INSPECTION_KEYS}
        except Exception:  # noqa: BLE001 - Includes unavailable optional annotation imports/clocks.
            raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE") from None

    def history(self, *, subject_type, subject_id, work_id, limit=10):
        try:
            binding = _inspection_binding(subject_type, subject_id, work_id)
            _inspection_need(type(limit) is int and 1 <= limit <= 10)
            with self._mutex:
                self._check_parents()
                try:
                    self.path.lstat()
                except FileNotFoundError:
                    records = []
                else:
                    with self._locked(create=False):
                        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                        with os.fdopen(os.open(self.path, flags), "rb") as stream:
                            _, records, _ = self._read(stream)
                selected = [record for record in reversed(records) if
                    (record["subject_type"], record["subject_id"], record["work_id"]) == binding][:limit]
                return {"schema_version": 1, "scope": INSPECTION_HISTORY_SCOPE, "status": "AVAILABLE",
                    "binding_status": "RETAINED_ATTEMPTS_ONLY", "records": [{key: record[key] for key in _INSPECTION_KEYS} for record in selected],
                    "raw_content_saved": False, "history_only": True}
        except Exception:  # noqa: BLE001 - Corrupt/unavailable private history has one fixed public code.
            raise InspectionAuditError("INSPECTION_AUDIT_UNAVAILABLE") from None
