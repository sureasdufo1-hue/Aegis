"""Bounded private intent/result journal for explicitly requested store attempts.

An unclosed intent means the attempt needs reconciliation; it is never replayed.
Originals stay in their sealed RawArchive. This is metadata staging, not the
approved soc-dlq-* service, filesystem WORM, or proof of a server transaction.
Windows ACL verification is an explicit caller responsibility, as in RawArchive.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
import hashlib
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
import threading
from typing import Any

from analyzer.evidence import decode_json_object
from analyzer.ingestion import _checked_path
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.raw_archive import PermissionGuard, _meta, _plain, _same_named_fd


class StoreJournalError(ValueError):
    """Fixed codes only; partial files are preserved on failure."""


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise StoreJournalError(code) from None


def _safe(value: Any, pattern: str, code: str) -> str:
    _need(type(value) is str and re.fullmatch(pattern, value) is not None, code)
    return value


def _observed(value: datetime) -> str:
    _need(isinstance(value, datetime) and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "JOURNAL_UTC_OBSERVATION_REQUIRED")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class JournalAttempt:
    attempt_id: str
    intent_sha256: str


class StoreJournal:
    """One private run, immutable per-attempt intent and terminal metadata files.

    Directory entries and total bytes are bounded, including partial artifacts.
    Writes use exclusive creation, an empty-file permission check and fsync.
    A process crash/disk loss can leave partial or missing files; reconciliation
    must fail closed. No automatic cleanup, retention deletion or retry exists.
    """
    MAX_FILE_BYTES = 16 * 1024

    @classmethod
    def create(cls, root: Path, run_id: str, *, permission_guard: PermissionGuard | None,
               max_attempts: int = 64, max_total_bytes: int = 2 * 1024 * 1024):
        _need(isinstance(root, Path) and root.is_absolute(), "JOURNAL_ABSOLUTE_ROOT_REQUIRED")
        _safe(run_id, r"[a-z0-9][a-z0-9-]{0,63}", "JOURNAL_RUN_ID_REQUIRED")
        _need(type(max_attempts) is int and 1 <= max_attempts <= 512 and
              type(max_total_bytes) is int and cls.MAX_FILE_BYTES <= max_total_bytes <= 16 * 1024 * 1024,
              "JOURNAL_BOUNDED_LIMITS_REQUIRED")
        _need(permission_guard is None or callable(permission_guard), "JOURNAL_PERMISSION_GUARD_REQUIRED")
        _need(os.name != "nt" or callable(permission_guard), "JOURNAL_WINDOWS_ACL_GUARD_REQUIRED")
        self = cls()
        self.root, self.run_id, self.run = root, run_id, root / run_id
        self.permission_guard = permission_guard
        self.max_attempts, self.max_total_bytes = max_attempts, max_total_bytes
        self._identities: dict[Path, tuple[int, int]] = {}
        self._lock = threading.RLock()
        try:
            self._directory(root)
            self.run.mkdir(mode=0o700, exist_ok=False)
            self._check_dirs()
        except StoreJournalError:
            raise
        except Exception:
            raise StoreJournalError("JOURNAL_NEW_PRIVATE_RUN_REQUIRED") from None
        return self

    def _permission(self, path: Path, kind: str, mode: int) -> None:
        observed = path.lstat()
        if os.name != "nt":
            _need(observed.st_uid == os.geteuid() and stat.S_IMODE(observed.st_mode) == mode,
                  "JOURNAL_PRIVATE_OWNER_MODE_REQUIRED")
        if self.permission_guard is not None:
            try:
                allowed = self.permission_guard(path, kind, mode)
            except Exception:
                raise StoreJournalError("JOURNAL_PERMISSION_CHECK_FAILED") from None
            _need(allowed is True, "JOURNAL_PERMISSIONS_NOT_VERIFIED")

    def _directory(self, path: Path) -> None:
        _checked_path(path, "directory")
        before = path.lstat()
        identity = before.st_dev, before.st_ino
        _need(before.st_ino > 0 and self._identities.get(path, identity) == identity,
              "JOURNAL_DIRECTORY_CHANGED")
        self._permission(path, "directory", 0o700)
        after = path.lstat()
        _need(_plain(after) and stat.S_ISDIR(after.st_mode) and
              (after.st_dev, after.st_ino) == identity, "JOURNAL_DIRECTORY_GUARD_RACE")
        self._identities[path] = identity

    def _check_dirs(self) -> None:
        self._directory(self.root)
        self._directory(self.run)

    def _path(self, attempt_id: str, kind: str) -> Path:
        _safe(attempt_id, r"[a-z0-9][a-z0-9-]{0,63}", "JOURNAL_ATTEMPT_ID_REQUIRED")
        _need(kind in {"intent", "result"}, "JOURNAL_FILE_KIND_REQUIRED")
        return self.run / f"{attempt_id}.{kind}.json"

    def _inventory(self) -> tuple[int, int]:
        self._check_dirs()
        entries = list(islice(self.run.iterdir(), 2 * self.max_attempts + 1))
        _need(len(entries) <= 2 * self.max_attempts, "JOURNAL_ENTRY_LIMIT")
        total, intents = 0, 0
        for path in entries:
            _safe(path.name, r"[a-z0-9][a-z0-9-]{0,63}\.(?:intent|result)\.json", "JOURNAL_UNEXPECTED_ENTRY")
            st = path.lstat()
            _need(_plain(st) and stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                  0 <= st.st_size <= self.MAX_FILE_BYTES, "JOURNAL_UNSAFE_ENTRY")
            self._permission(path, "file", 0o600)
            total += st.st_size
            intents += path.name.endswith(".intent.json")
        _need(total <= self.max_total_bytes, "JOURNAL_TOTAL_BYTE_LIMIT")
        return intents, total

    def _read(self, path: Path) -> bytes:
        self._check_dirs()
        before = path.lstat()
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              0 < before.st_size <= self.MAX_FILE_BYTES, "JOURNAL_BOUNDED_FILE_REQUIRED")
        self._permission(path, "file", 0o600)
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(_same_named_fd(opened, before), "JOURNAL_READ_OPEN_RACE")
            raw = stream.read(self.MAX_FILE_BYTES + 1)
            after = os.fstat(stream.fileno())
            _need(_meta(opened) == _meta(after) and _same_named_fd(after, path.lstat()) and
                  len(raw) == opened.st_size, "JOURNAL_READ_CHANGED")
        self._check_dirs()
        return raw

    def _write(self, path: Path, value: dict[str, Any]) -> str:
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
        _, total = self._inventory()
        _need(0 < len(raw) <= self.MAX_FILE_BYTES and total + len(raw) <= self.max_total_bytes,
              "JOURNAL_WRITE_BYTE_LIMIT")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
            before = os.fstat(stream.fileno())
            _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                  before.st_size == 0 and _same_named_fd(before, path.lstat()), "JOURNAL_NEW_REGULAR_FILE_REQUIRED")
            self._permission(path, "file", 0o600)
            _need(_meta(before) == _meta(os.fstat(stream.fileno())) and
                  _same_named_fd(os.fstat(stream.fileno()), path.lstat()), "JOURNAL_EMPTY_FILE_GUARD_RACE")
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            after = os.fstat(stream.fileno())
            _need((after.st_dev, after.st_ino) == (before.st_dev, before.st_ino) and
                  after.st_nlink == 1 and _same_named_fd(after, path.lstat()), "JOURNAL_WRITE_CHANGED")
        _need(self._read(path) == raw, "JOURNAL_READBACK_DIFFERS")
        return hashlib.sha256(raw).hexdigest()

    def begin(self, attempt_id: str, *, document_id: str, raw_event_ref: str,
              observation_id: str, target_sha256: str, observed_at: datetime) -> JournalAttempt:
        """Must complete before any export/network attempt; no original content."""
        try:
            with self._lock:
                path = self._path(attempt_id, "intent")
                intents, _ = self._inventory()
                _need(intents < self.max_attempts, "JOURNAL_ATTEMPT_LIMIT")
                _safe(document_id, r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", "JOURNAL_DOCUMENT_ID_REQUIRED")
                _safe(raw_event_ref, r"sha256:[0-9a-f]{64}", "JOURNAL_ORIGINAL_DIGEST_REQUIRED")
                _safe(observation_id, r"[a-z0-9][a-z0-9-]{0,63}:[0-9]{6}", "JOURNAL_OBSERVATION_ID_REQUIRED")
                _safe(target_sha256, r"[0-9a-f]{64}", "JOURNAL_TARGET_DIGEST_REQUIRED")
                value = {"scope": "LOCAL_STORE_INTENT_NOT_TRANSACTION_ACK", "run_id": self.run_id,
                         "attempt_id": attempt_id, "document_id": document_id, "raw_event_ref": raw_event_ref,
                         "observation_id": observation_id, "target_sha256": target_sha256,
                         "observed_at": _observed(observed_at), "automatic_replay": False}
                return JournalAttempt(attempt_id, self._write(path, value))
        except StoreJournalError:
            raise
        except Exception:
            raise StoreJournalError("JOURNAL_INTENT_NOT_RECORDED") from None

    def finish(self, attempt: JournalAttempt, *, outcome: str, observed_at: datetime,
               create_request_attempted: bool, document_may_exist: bool,
               receipt_sha256: str | None = None) -> dict[str, Any]:
        """Terminal metadata only. Failure here leaves an unresolved intent."""
        try:
            with self._lock:
                _need(type(attempt) is JournalAttempt, "JOURNAL_ATTEMPT_TOKEN_REQUIRED")
                _safe(attempt.intent_sha256, r"[0-9a-f]{64}", "JOURNAL_INTENT_DIGEST_REQUIRED")
                raw = self._read(self._path(attempt.attempt_id, "intent"))
                _need(hashlib.sha256(raw).hexdigest() == attempt.intent_sha256, "JOURNAL_INTENT_CHANGED")
                _need(outcome in {"REJECTED_BEFORE_STORE", "STORE_OUTCOME_UNCERTAIN", "EXACT_READBACK_MATCHED"} and
                      type(create_request_attempted) is bool and type(document_may_exist) is bool,
                      "JOURNAL_TYPED_OUTCOME_REQUIRED")
                if receipt_sha256 is not None:
                    _safe(receipt_sha256, r"[0-9a-f]{64}", "JOURNAL_RECEIPT_DIGEST_REQUIRED")
                _need(outcome != "EXACT_READBACK_MATCHED" or
                      (create_request_attempted and document_may_exist and receipt_sha256 is not None),
                      "JOURNAL_MATCH_RECEIPT_REQUIRED")
                _need(outcome != "REJECTED_BEFORE_STORE" or
                      (not create_request_attempted and not document_may_exist), "JOURNAL_REJECTION_STATE_DIFFERS")
                _need(outcome != "STORE_OUTCOME_UNCERTAIN" or
                      (create_request_attempted and document_may_exist), "JOURNAL_UNCERTAINTY_STATE_DIFFERS")
                value = {"scope": "LOCAL_STORE_RESULT_NOT_RUNTIME_ACCEPTANCE", "run_id": self.run_id,
                         "attempt_id": attempt.attempt_id, "intent_sha256": attempt.intent_sha256,
                         "outcome": outcome, "observed_at": _observed(observed_at),
                         "create_request_attempted": create_request_attempted,
                         "document_may_exist": document_may_exist, "receipt_sha256": receipt_sha256,
                         "automatic_replay": False}
                self._write(self._path(attempt.attempt_id, "result"), value)
                return value
        except StoreJournalError:
            raise
        except Exception:
            raise StoreJournalError("JOURNAL_TERMINAL_NOT_RECORDED") from None

    def read_attempt(self, attempt_id: str) -> dict[str, Any]:
        """Inspect, never replay. Malformed/partial/changed records are errors."""
        try:
            with self._lock:
                intent = self._read(self._path(attempt_id, "intent"))
                descriptor = decode_json_object(intent)
                _need(set(descriptor) == {"scope", "run_id", "attempt_id", "document_id", "raw_event_ref",
                          "observation_id", "target_sha256", "observed_at", "automatic_replay"} and
                      descriptor["scope"] == "LOCAL_STORE_INTENT_NOT_TRANSACTION_ACK" and
                      descriptor["run_id"] == self.run_id and descriptor["attempt_id"] == attempt_id and
                      descriptor["automatic_replay"] is False, "JOURNAL_INTENT_SCHEMA_DIFFERS")
                _safe(descriptor["document_id"], r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", "JOURNAL_DOCUMENT_ID_REQUIRED")
                _safe(descriptor["raw_event_ref"], r"sha256:[0-9a-f]{64}", "JOURNAL_ORIGINAL_DIGEST_REQUIRED")
                _safe(descriptor["observation_id"], r"[a-z0-9][a-z0-9-]{0,63}:[0-9]{6}", "JOURNAL_OBSERVATION_ID_REQUIRED")
                _safe(descriptor["target_sha256"], r"[0-9a-f]{64}", "JOURNAL_TARGET_DIGEST_REQUIRED")
                _need(_observed(parse_source_timestamp(descriptor["observed_at"])) == descriptor["observed_at"],
                      "JOURNAL_INTENT_TIME_REQUIRED")
                result_path = self._path(attempt_id, "result")
                try:
                    result = decode_json_object(self._read(result_path))
                except FileNotFoundError:
                    result = None
                if result is not None:
                    _need(set(result) == {"scope", "run_id", "attempt_id", "intent_sha256", "outcome",
                              "observed_at", "create_request_attempted", "document_may_exist", "receipt_sha256",
                              "automatic_replay"} and
                          result["scope"] == "LOCAL_STORE_RESULT_NOT_RUNTIME_ACCEPTANCE" and
                          result["run_id"] == self.run_id and result["attempt_id"] == attempt_id and
                          result["automatic_replay"] is False, "JOURNAL_RESULT_SCHEMA_DIFFERS")
                    _need(result["intent_sha256"] == hashlib.sha256(intent).hexdigest(),
                          "JOURNAL_RESULT_COMMITMENT_DIFFERS")
                    _need(_observed(parse_source_timestamp(result["observed_at"])) == result["observed_at"],
                          "JOURNAL_RESULT_TIME_REQUIRED")
                    attempted, exists, outcome = (result["create_request_attempted"], result["document_may_exist"], result["outcome"])
                    _need(type(attempted) is bool and type(exists) is bool and type(outcome) is str and
                          outcome in {"REJECTED_BEFORE_STORE", "STORE_OUTCOME_UNCERTAIN", "EXACT_READBACK_MATCHED"},
                          "JOURNAL_TYPED_OUTCOME_REQUIRED")
                    if result["receipt_sha256"] is not None:
                        _safe(result["receipt_sha256"], r"[0-9a-f]{64}", "JOURNAL_RECEIPT_DIGEST_REQUIRED")
                    _need((outcome == "REJECTED_BEFORE_STORE" and not attempted and not exists) or
                          (outcome == "STORE_OUTCOME_UNCERTAIN" and attempted and exists) or
                          (outcome == "EXACT_READBACK_MATCHED" and attempted and exists and result["receipt_sha256"] is not None),
                          "JOURNAL_OUTCOME_STATE_DIFFERS")
                return {"intent": descriptor, "result": result,
                        "reconciliation_required": result is None or result.get("outcome") == "STORE_OUTCOME_UNCERTAIN"}
        except StoreJournalError:
            raise
        except Exception:
            raise StoreJournalError("JOURNAL_RECONCILIATION_READ_FAILED") from None
