"""Explicit local review metadata, separate from model output and case verdicts.

The trusted caller configures an existing private directory and verifies its ACL
and local-volume mapping. POSIX modes do not prove Windows ACLs. Cooperative
exclusive lock + atomic replacement prevents ordinary concurrent lost updates;
neither hash chains nor path checks resist an administrator rewriting storage.
No model, action, approval, rule or knowledge-promotion operation is performed.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text

CASE_IDS = {"web-sql-20261125", "diagnostic-20261124"}
MAX_RECORDS, MAX_BYTES = 128, 512 * 1024
_PRESENTATION = {"review", "review_status", "review_writable", "draft_sha256"}
_RECORD_KEYS = {"review_id", "sequence", "case_id", "draft_sha256", "input_sha256",
                "runtime_proof_sha256", "decision", "reviewer", "reason", "corrected_summary",
                "principal_trust", "scope", "recorded_at_utc", "previous_review_id",
                "previous_entry_sha256", "entry_sha256", "case_verdict_changed",
                "actions_created", "knowledge_promoted"}


class ReviewUnavailable(ValueError):
    """Fixed content-free storage or input rejection."""


class ReviewConflict(ReviewUnavailable):
    """A concurrent/stale review must be explicitly refreshed, never retried."""


def _need(ok, code="AI_REVIEW_UNAVAILABLE"):
    if not ok:
        raise ReviewUnavailable(code)


def _encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_encode(value)).hexdigest()


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value), "AI_REVIEW_DIGEST_REQUIRED")
    return value


def _text(value, maximum, *, optional=False):
    if optional and value is None:
        return None
    _need(type(value) is str and 0 < len(value.strip()) <= maximum, "AI_REVIEW_TEXT_REQUIRED")
    _need(not any(ord(c) < 32 and c not in "\n\t" for c in value), "AI_REVIEW_TEXT_REJECTED")
    try:
        clean = bounded_analysis_text(value.strip(), max_chars=maximum)
    except ValueError:
        raise ReviewUnavailable("AI_REVIEW_TEXT_REJECTED") from None
    _need(clean != WITHHELD_TEXT, "AI_REVIEW_TEXT_REJECTED")
    return clean


def _allowed_case_ids(value=None) -> frozenset[str]:
    """Copy an explicit trusted scope; public requests cannot register cases."""
    values = CASE_IDS if value is None else value
    _need(type(values) in (tuple, list, set, frozenset) and 1 <= len(values) <= 256,
          "AI_REVIEW_EXPLICIT_CASE_SCOPE_REQUIRED")
    _need(all(type(case_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", case_id)
              for case_id in values), "AI_REVIEW_EXPLICIT_CASE_SCOPE_REQUIRED")
    scope = frozenset(values)
    _need(len(scope) == len(values), "AI_REVIEW_EXPLICIT_CASE_SCOPE_REQUIRED")
    return scope


def canonical_draft_sha256(draft: dict, *, allowed_case_ids=None) -> str:
    """Bind exact original draft; only top-level review presentation is omitted."""
    scope = _allowed_case_ids(allowed_case_ids)
    _need(type(draft) is dict and type(draft.get("case_id")) is str and
          draft["case_id"] in scope, "AI_REVIEW_CASE_REQUIRED")
    try:
        return _digest({key: value for key, value in draft.items() if key not in _PRESENTATION})
    except (TypeError, ValueError, UnicodeError):
        raise ReviewUnavailable("AI_REVIEW_DRAFT_INVALID") from None


def _plain(info):
    return not stat.S_ISLNK(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _same_named_fd(named, descriptor):
    if os.name == "nt":
        # Different API mode/ctime projections; each API is bracketed separately.
        def project(s):
            return s.st_dev, s.st_ino, stat.S_IFMT(s.st_mode), s.st_nlink, s.st_size, s.st_mtime_ns
        return project(named) == project(descriptor)
    return _identity(named) == _identity(descriptor)


class CaseAIReviewStore:
    """Bounded local journal. ACCEPT adopts an investigation draft only."""

    def __init__(self, path: Path, *, allowed_case_ids=None):
        self._case_ids = _allowed_case_ids(allowed_case_ids)
        _need(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts,
              "AI_REVIEW_EXPLICIT_ABSOLUTE_PATH_REQUIRED")
        _need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", path.name), "AI_REVIEW_FILE_NAME_REQUIRED")
        if os.name == "nt":
            _need(not str(path).startswith(("\\\\", "//")), "AI_REVIEW_LOCAL_PATH_REQUIRED")
        self.path, self._lock = path, threading.RLock()
        self._parent_identity = self._parents()

    @property
    def allowed_case_ids(self) -> frozenset[str]:
        """The immutable case scope selected by the trusted local caller."""
        return self._case_ids

    def _parents(self):
        identities = []
        for parent in reversed(self.path.parents):
            info = parent.lstat()
            _need(_plain(info) and stat.S_ISDIR(info.st_mode), "AI_REVIEW_UNSAFE_DIRECTORY")
            identities.append((info.st_dev, info.st_ino))
        return tuple(identities)

    def _check_parents(self):
        _need(self._parents() == self._parent_identity, "AI_REVIEW_DIRECTORY_CHANGED")

    def _read(self):
        self._check_parents()
        try:
            before = self.path.lstat()
        except FileNotFoundError:
            return [], None
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              0 < before.st_size <= MAX_BYTES, "AI_REVIEW_BOUNDED_REGULAR_FILE_REQUIRED")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(self.path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(_same_named_fd(before, opened), "AI_REVIEW_READ_RACE")
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = self.path.lstat()
        _need(_identity(before) == _identity(named) and _identity(opened) == _identity(after)
              and _same_named_fd(named, after) and len(raw) == before.st_size, "AI_REVIEW_READ_CHANGED")
        self._check_parents()
        def unique(pairs):
            value = {}
            for key, item in pairs:
                _need(key not in value, "AI_REVIEW_DUPLICATE_KEY")
                value[key] = item
            return value
        try:
            document = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique)
            _need(type(document) is dict and set(document) == {"schema_version", "records"}
                  and type(document["schema_version"]) is int and document["schema_version"] == 1,
                  "AI_REVIEW_FORMAT_INVALID")
            rows = document["records"]
            _need(type(rows) is list and len(rows) <= MAX_RECORDS, "AI_REVIEW_RECORD_LIMIT")
            tail, ids, latest = None, set(), {}
            for seq, row in enumerate(rows, 1):
                _need(type(row) is dict and set(row) == _RECORD_KEYS, "AI_REVIEW_RECORD_INVALID")
                _need(type(row["review_id"]) is str and type(row["recorded_at_utc"]) is str)
                parsed_id = uuid.UUID(row["review_id"])
                _need(parsed_id.version == 4 and str(parsed_id) == row["review_id"] and row["review_id"] not in ids)
                _need(type(row["sequence"]) is int and row["sequence"] == seq and
                      type(row["case_id"]) is str and row["case_id"] in self._case_ids)
                for field in ("draft_sha256", "input_sha256", "runtime_proof_sha256", "entry_sha256"):
                    _sha(row[field])
                _need(row["decision"] in {"ACCEPT", "REJECT"} and row["principal_trust"] == "LOCAL_SELF_REPORTED"
                      and row["scope"] == "INVESTIGATION_DRAFT_REVIEW_ONLY"
                      and row["case_verdict_changed"] is False and type(row["actions_created"]) is int
                      and row["actions_created"] == 0 and row["knowledge_promoted"] is False)
                for field, maximum in (("reviewer", 80), ("reason", 2000), ("corrected_summary", 1000)):
                    _need(_text(row[field], maximum, optional=field == "corrected_summary") == row[field])
                recorded = datetime.fromisoformat(row["recorded_at_utc"])
                _need(recorded.tzinfo is not None and recorded.utcoffset().total_seconds() == 0)
                key = row["case_id"], row["draft_sha256"]
                _need(row["previous_review_id"] == latest.get(key) and row["previous_entry_sha256"] == tail)
                _need(row["entry_sha256"] == _digest({k: v for k, v in row.items() if k != "entry_sha256"}),
                      "AI_REVIEW_DIGEST_CHANGED")
                tail, latest[key] = row["entry_sha256"], row["review_id"]
                ids.add(row["review_id"])
            return rows, _identity(named)
        except (KeyError, TypeError, ValueError, UnicodeError):
            raise ReviewUnavailable("AI_REVIEW_JOURNAL_INVALID") from None

    def latest(self, case_id: str, draft_sha256: str):
        _need(type(case_id) is str and case_id in self._case_ids, "AI_REVIEW_CASE_REQUIRED")
        _sha(draft_sha256)
        with self._lock:
            rows, _ = self._read()
            return next((row for row in reversed(rows)
                         if (row["case_id"], row["draft_sha256"]) == (case_id, draft_sha256)), None)

    def append(self, *, case_id: str, draft_sha256: str, input_sha256: str,
               runtime_proof_sha256: str, decision: str, reviewer: str, reason: str,
               corrected_summary: str | None = None, previous_review_id: str | None = None):
        _need(type(case_id) is str and case_id in self._case_ids and
              type(decision) is str and decision in {"ACCEPT", "REJECT"}, "AI_REVIEW_DECISION_REQUIRED")
        for value in (draft_sha256, input_sha256, runtime_proof_sha256):
            _sha(value)
        reviewer, reason = _text(reviewer, 80), _text(reason, 2000)
        corrected_summary = _text(corrected_summary, 1000, optional=True)
        with self._lock:
            self._check_parents()
            lock_path = self.path.with_name(self.path.name + ".lock")
            try:
                lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                raise ReviewConflict("AI_REVIEW_BUSY") from None
            temp, temp_identity = None, None
            lock_info = os.fstat(lock_fd)
            try:
                rows, prior_identity = self._read()
                latest = next((r for r in reversed(rows) if (r["case_id"], r["draft_sha256"]) == (case_id, draft_sha256)), None)
                if previous_review_id != (latest["review_id"] if latest else None):
                    raise ReviewConflict("AI_REVIEW_STALE_REVISION")
                _need(len(rows) < MAX_RECORDS, "AI_REVIEW_RECORD_LIMIT")
                row = {"review_id": str(uuid.uuid4()), "sequence": len(rows) + 1, "case_id": case_id,
                       "draft_sha256": draft_sha256, "input_sha256": input_sha256,
                       "runtime_proof_sha256": runtime_proof_sha256, "decision": decision,
                       "reviewer": reviewer, "reason": reason, "corrected_summary": corrected_summary,
                       "principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_DRAFT_REVIEW_ONLY",
                       "recorded_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                       "previous_review_id": previous_review_id,
                       "previous_entry_sha256": rows[-1]["entry_sha256"] if rows else None,
                       "case_verdict_changed": False, "actions_created": 0, "knowledge_promoted": False}
                row["entry_sha256"] = _digest(row)
                raw = _encode({"schema_version": 1, "records": [*rows, row]}) + b"\n"
                _need(len(raw) <= MAX_BYTES, "AI_REVIEW_BYTE_LIMIT")
                temp = self.path.with_name(f".{self.path.name}.{uuid.uuid4().hex}.tmp")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                with os.fdopen(os.open(temp, flags, 0o600), "wb") as stream:
                    opened = os.fstat(stream.fileno())
                    temp_identity = (opened.st_dev, opened.st_ino)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                self._check_parents()
                _, current_identity = self._read()
                _need(current_identity == prior_identity, "AI_REVIEW_WRITE_RACE")
                named_temp = temp.lstat()
                _need(_plain(named_temp) and stat.S_ISREG(named_temp.st_mode) and named_temp.st_nlink == 1
                      and (named_temp.st_dev, named_temp.st_ino) == temp_identity, "AI_REVIEW_TEMP_CHANGED")
                os.replace(temp, self.path)
                return row
            finally:
                os.close(lock_fd)
                if temp is not None and temp_identity is not None:
                    try:
                        info = temp.lstat()
                        if _plain(info) and (info.st_dev, info.st_ino) == temp_identity:
                            temp.unlink()
                    except FileNotFoundError:
                        pass
                try:
                    info = lock_path.lstat()
                    if _plain(info) and stat.S_ISREG(info.st_mode) and _same_named_fd(info, lock_info):
                        lock_path.unlink()
                except FileNotFoundError:
                    pass
