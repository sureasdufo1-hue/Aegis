import json
import os
import stat
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from analyzer.ai.actions.executor import ActionExecutor, approval_lifetime_valid
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import (
    ActionApprovalRecord,
    ApprovalStatus,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)
from analyzer.ingestion import _checked_path
from analyzer.raw_archive import _plain, _same_named_fd

MAX_APPROVAL_BYTES = 4 * 1024**2
MAX_APPROVAL_RECORDS = 4096


class ApprovalRepositoryError(ValueError):
    def __init__(self):
        super().__init__("APPROVAL_STORE_UNAVAILABLE")


def _need(value):
    if not value:
        raise ApprovalRepositoryError()


def _parents(path):
    _need(isinstance(path, Path) and ".." not in path.parts)
    _checked_path(path.parent, "directory")
    return tuple((parent.stat().st_dev, parent.stat().st_ino) for parent in reversed(path.absolute().parents))


def _file(info):
    _need(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1)


def _file_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


@contextmanager
def approval_state_lock(path: Path, *, create=False):
    """Cooperative process lock; its persistent empty file is not a lock token."""
    descriptor = None
    failed = False
    try:
        parents = _parents(path)
        lock = path.with_name(path.name + ".lock")
        flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        if create:
            try:descriptor = os.open(lock, flags | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:descriptor = os.open(lock, flags)
        else:
            descriptor = os.open(lock, flags)
        def check():
            current, named = os.fstat(descriptor), lock.lstat()
            _file(current); _file(named)
            _need(current.st_size == named.st_size == 0 and _same_named_fd(current, named) and _parents(path) == parents)
        check()
        if os.name == "nt":
            import msvcrt
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        check()
        yield
        check()
    except Exception:  # noqa: BLE001 - Private path/record errors have one fixed public code.
        failed = True
    finally:
        if descriptor is not None:os.close(descriptor)
    if failed:
        raise ApprovalRepositoryError()


def read_approval_state(path: Path) -> bytes | None:
    """Bounded exact bytes, or None only for an absent file; no repair/create."""
    try:
        parents = _parents(path)
        try:named = path.lstat()
        except FileNotFoundError:return None
        _file(named)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            before = os.fstat(stream.fileno());_file(before)
            _need(before.st_size <= MAX_APPROVAL_BYTES and _same_named_fd(before, named))
            raw = stream.read(MAX_APPROVAL_BYTES + 1)
            after, named_after = os.fstat(stream.fileno()), path.lstat()
            _need(_file_identity(before) == _file_identity(after) and _same_named_fd(after, named_after) and
                  len(raw) == before.st_size and _parents(path) == parents)
        return raw
    except Exception:  # noqa: BLE001, S110 - Do not reflect file content or OS diagnostics.
        pass
    raise ApprovalRepositoryError()


def commit_approval_state(path: Path, expected_raw: bytes | None, replacement: bytes) -> None:
    """Under approval_state_lock: fsync temp, exact preimage, atomic replace.

    If post-replace verification fails, callers must remain unavailable rather
    than report success or blindly restore a state another process may own.
    """
    temporary = temporary_identity = None
    try:
        _need(type(replacement) is bytes and len(replacement) <= MAX_APPROVAL_BYTES)
        parents = _parents(path)
        _need(read_approval_state(path) == expected_raw)
        before = path.lstat() if expected_raw is not None else None
        temporary = path.with_name("." + path.name + "." + uuid.uuid4().hex + ".tmp")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(temporary, flags, 0o600), "wb") as stream:
            if before is not None and os.name != "nt":
                os.fchown(stream.fileno(), before.st_uid, before.st_gid)
                os.fchmod(stream.fileno(), stat.S_IMODE(before.st_mode))
            opened = os.fstat(stream.fileno())
            temporary_identity = (opened.st_dev, opened.st_ino)
            _need(stream.write(replacement) == len(replacement));stream.flush();os.fsync(stream.fileno())
        _need(_parents(path) == parents and read_approval_state(path) == expected_raw)
        if before is not None:_need(_file_identity(path.lstat()) == _file_identity(before))
        os.replace(temporary, path);temporary = None
        _need(read_approval_state(path) == replacement and _parents(path) == parents)
        return
    except Exception:  # noqa: BLE001, S110 - No write failure may become a success or reveal a private path.
        pass
    finally:
        if temporary is not None:
            try:
                observed = temporary.lstat()
                if (temporary_identity is not None and _plain(observed) and stat.S_ISREG(observed.st_mode) and
                        observed.st_nlink == 1 and (observed.st_dev, observed.st_ino) == temporary_identity):
                    temporary.unlink()
            except OSError:pass
    raise ApprovalRepositoryError()


class ApprovalRepository:
    """Optional bounded local state; corruption disables this feature, not Core.

    Returned models are detached snapshots. Existing long-lived/invalid-time
    records remain readable but cannot be approved or executed under the 900s
    contract. No JWT/human attestation or distributed nonce is provided here.
    """

    def __init__(self, storage_path: Path | None = None, *, clock=None):
        self.storage_path = storage_path if storage_path is not None else Path("logs/approvals_store.json")
        self._clock = clock or (lambda: datetime.now(UTC))
        self._mutex, self._records, self._raw_records, self._known = threading.RLock(), {}, {}, {}
        self.available = True
        self._load()

    @staticmethod
    def _encode(value):
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")

    @staticmethod
    def _immutable(record):
        data = record.model_dump(mode="json")
        immutable = {key: data[key] for key in
            ("approval_id", "incident_id", "proposed_action", "policy_validation", "execution_mode", "created_at", "expires_at")}
        if record.authorization is not None:
            immutable["authorization"] = {key: value for key, value in data["authorization"].items()
                if key not in {"nonce_consumed_at", "reviewer_principal_sha256"}}
        return ApprovalRepository._encode(immutable)

    def _now(self):
        value = self._clock()
        _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None)
        return value

    def _read(self):
        raw = read_approval_state(self.storage_path)
        if raw is None:return None, {}, {}
        def pairs(items):
            value = {}
            for key, part in items:
                _need(key not in value);value[key] = part
            return value
        def invalid(_value):raise ApprovalRepositoryError()
        rows = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=invalid)
        _need(type(rows) is list and len(rows) <= MAX_APPROVAL_RECORDS)
        records, originals = {}, {}
        for row in rows:
            _need(type(row) is dict and type(row.get("created_at")) is str)
            record = ActionApprovalRecord.model_validate(row)
            _need(record.approval_id not in records)
            _need(record.approval_id not in self._known or self._known[record.approval_id] == self._immutable(record))
            records[record.approval_id], originals[record.approval_id] = record, row
        return raw, records, originals

    def _adopt(self, records, originals):
        self._records, self._raw_records = records, originals
        for identity, record in records.items():self._known.setdefault(identity, self._immutable(record))

    def _load(self):
        try:
            with self._mutex:
                if not self.storage_path.exists() and not self.storage_path.parent.exists():
                    _need(isinstance(self.storage_path, Path) and ".." not in self.storage_path.parts)
                    self._records, self._raw_records = {}, {}
                    self.available = False
                    return  # Import does not create optional approval directories.
                _, records, originals = self._read();self._adopt(records, originals)
                self.available = True
            return
        except Exception:  # noqa: BLE001 - Optional corrupt data never prevents Core import.
            self.available = False

    def _transaction(self, operation):
        try:
            with self._mutex:
                _need(self.available)
                with approval_state_lock(self.storage_path, create=True):
                    raw, records, originals = self._read()
                    result, changed = operation(records, originals, self._now())
                    if changed:
                        replacement = self._encode(list(originals.values())) + b"\n"
                        commit_approval_state(self.storage_path, raw, replacement)
                    self._adopt(records, originals)
                    return result
        except Exception:  # noqa: BLE001 - A failed state transition is never acknowledged as saved.
            self.available = False
        raise ApprovalRepositoryError()

    def _save(self):
        # Old callers cannot silently persist arbitrary mutations of a snapshot.
        with self._mutex:
            _need(self.available)
            _, records, originals = self._read()
            _need({key: rec.model_dump(mode="json") for key, rec in records.items()} ==
                  {key: rec.model_dump(mode="json") for key, rec in self._records.items()})
            self._adopt(records, originals)

    def create_approval_request(self, incident_id: str, proposed_action: ProposedAction,
                                policy_result: PolicyValidationResult, ttl_minutes: int = 15,
                                *, execution_mode=ExecutionMode.DRY_RUN) -> ActionApprovalRecord:
        _need(type(ttl_minutes) is int and 1 <= ttl_minutes <= 15 and
              type(proposed_action) is ProposedAction and type(policy_result) is PolicyValidationResult and
              incident_id == proposed_action.incident_id and
              execution_mode in {ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY})
        def create(records, originals, now):
            _need(len(records) < MAX_APPROVAL_RECORDS)
            record = ActionApprovalRecord(approval_id=str(uuid.uuid4()), incident_id=incident_id,
                proposed_action=proposed_action.model_copy(deep=True), policy_validation=policy_result.model_copy(deep=True),
                status=ApprovalStatus.PENDING, execution_mode=execution_mode, created_at=now,
                expires_at=now + timedelta(minutes=ttl_minutes))
            records[record.approval_id] = record;originals[record.approval_id] = record.model_dump(mode="json")
            return record.model_copy(deep=True), True
        return self._transaction(create)

    @staticmethod
    def _expire(record, now):
        values = (record.created_at, record.expires_at, now)
        if (record.status not in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED} or
                any(type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None for value in values)):
            return False
        if 0 < (record.expires_at - record.created_at).total_seconds() <= 900 and record.created_at <= now and now >= record.expires_at:
            record.status = ApprovalStatus.EXPIRED
            return True
        return False

    def get(self, approval_id: str) -> ActionApprovalRecord | None:
        def selected(records, originals, now):
            record = records.get(approval_id)
            changed = record is not None and self._expire(record, now)
            if changed:originals[approval_id] = record.model_dump(mode="json")
            return None if record is None else record.model_copy(deep=True), changed
        return self._transaction(selected)

    def list_all(self, incident_id: str | None = None) -> list[ActionApprovalRecord]:
        if not self.storage_path.exists() and not self._records:
            _need(self.available)
            return []
        def selected(records, originals, now):
            changed = False
            for identity, record in records.items():
                if self._expire(record, now):originals[identity] = record.model_dump(mode="json");changed = True
            values = [record.model_copy(deep=True) for record in records.values() if incident_id is None or record.incident_id == incident_id]
            values.sort(key=lambda item: item.created_at.isoformat(), reverse=True)
            return values, changed
        return self._transaction(selected)

    def review_approval(self, approval_id, decision, reviewer="soc-analyst", notes=None):
        def review(records, originals, now):
            record = records.get(approval_id)
            if record is None:return (False, "APPROVAL_NOT_FOUND"), False
            if record.authorization is not None:
                return (False, "APPROVAL_AUTHENTICATED_REVIEW_REQUIRED"), False
            if self._expire(record, now):
                originals[approval_id] = record.model_dump(mode="json")
                return (False, "APPROVAL_EXPIRED"), True
            if record.status != ApprovalStatus.PENDING or not approval_lifetime_valid(record.created_at, record.expires_at, now=now):
                return (False, "APPROVAL_LIFETIME_OR_STATUS_INVALID"), False
            if (type(decision) is not ApprovalStatus or decision not in {ApprovalStatus.APPROVED, ApprovalStatus.REJECTED} or
                    type(reviewer) is not str or not 0 < len(reviewer) <= 128 or reviewer != reviewer.strip() or
                    not reviewer.isprintable() or notes is not None and (type(notes) is not str or len(notes) > 4096)):
                return (False, "APPROVAL_REVIEW_INVALID"), False
            if decision == ApprovalStatus.APPROVED and (not record.policy_validation.is_valid or
                    record.policy_validation.verdict != PolicyVerdict.ALLOWED or
                    record.policy_validation.target != record.proposed_action.target or
                    record.incident_id != record.proposed_action.incident_id or
                    not PolicyValidator.validate_proposal(record.proposed_action).is_valid):
                return (False, "APPROVAL_POLICY_DENIED"), False
            record.status, record.reviewed_by, record.reviewed_at = decision, reviewer, now
            record.review_notes = notes or "Local self-reported review; no authenticated human or operational approval asserted"
            originals[approval_id] = record.model_dump(mode="json")
            return (True, record.model_copy(deep=True)), True
        return self._transaction(review)

    def execute_approved(self, approval_id, executor):
        if type(executor) is not ActionExecutor or executor.mode not in {ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY}:
            return False, "APPROVAL_EXECUTION_AUTHORITY_OR_MODE_DENIED"
        record = self.get(approval_id)
        if record is None:return False, "APPROVAL_NOT_FOUND"
        if record.authorization is not None:
            return False, "APPROVAL_AUTHENTICATED_EXECUTION_REQUIRED"
        if record.execution_mode != executor.mode:
            return False, "APPROVAL_EXECUTION_AUTHORITY_OR_MODE_DENIED"
        expected = record.model_dump(mode="json")
        committed = False
        def persist(candidate):
            nonlocal committed
            def consume(records, originals, now):
                current = records.get(approval_id)
                if (current is None or current.model_dump(mode="json") != expected or
                        current.status != ApprovalStatus.APPROVED or
                        not approval_lifetime_valid(current.created_at, current.expires_at, now=now)):
                    return False, False
                _need(candidate.approval_id == approval_id and candidate.status == ApprovalStatus.EXECUTED and
                      self._immutable(candidate) == self._immutable(current))
                records[approval_id] = candidate.model_copy(deep=True)
                originals[approval_id] = candidate.model_dump(mode="json")
                return True, True
            saved = self._transaction(consume)
            if saved is True:
                committed = True
            return saved
        success, output = executor.execute_approved_action(record, persist=persist)
        if not success:return False, output
        if not committed:
            return False, "APPROVAL_EXECUTION_COMMIT_NOT_VERIFIED"
        terminal = self.get(approval_id)
        if (terminal is None or terminal.status != ApprovalStatus.EXECUTED or
                terminal.executed_at is None or terminal.execution_output != output or
                terminal.execution_mode != executor.mode or self._immutable(terminal) != self._immutable(record)):
            return False, "APPROVAL_EXECUTION_COMMIT_NOT_VERIFIED"
        return True, output
