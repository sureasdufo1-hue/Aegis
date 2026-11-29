"""Immutable, proposal-only feedback for explicitly scoped reviewed cases.

The trusted caller admits the current source, original draft, latest ACCEPT
review and fixed case/playbook template before calling this module. Stored
history is not proof that those inputs are still current: callers must recheck
them on every request. No model, action, verdict or knowledge change occurs.

Storage is an explicitly configured, existing private local directory used only
for these records. The launcher verifies its ACL/local-volume mapping; POSIX
modes do not establish Windows ACLs. Exclusive cooperative locking and atomic
rename publish complete records. Hashes/path checks are not signatures and do
not resist an administrator rewriting that directory.
"""
from __future__ import annotations

import json
import os
import re
import stat
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from dashboard.case_ai_review import (
    CASE_IDS,
    ReviewUnavailable,
    _digest,
    _encode,
    _identity,
    _plain,
    _same_named_fd,
    _text,
)

MAX_RECORDS, MAX_BYTES = 128, 32 * 1024
KINDS = frozenset({"PLAYBOOK_UPDATE", "DETECTION_TUNING"})
CASE_PLAYBOOKS = {"web-sql-20261125": "playbooks/03_web_attack_investigation.md",
                  "diagnostic-20261124": "playbooks/01_port_scan_investigation.md",
                  "web-sql-20261126-01": "playbooks/03_web_attack_investigation.md"}
_SHA = re.compile(r"[0-9a-f]{64}")
_FILE = re.compile(r"([0-9a-f]{64})\.json")
_LOCK = ".feedback.lock"
_BOUND_KEYS = {"schema_version", "scope", "origin", "case_id", "kind", "status",
               "applied", "lesson", "proposed_change", "expected_result", "playbook",
               "evidence_refs", "source_sha256", "draft_sha256", "input_sha256",
               "runtime_proof_sha256", "review_id", "review_entry_sha256", "reviewer",
               "reviewer_trust", "actions_created", "knowledge_promoted", "case_verdict_changed"}
_RECORD_KEYS = _BOUND_KEYS | {"candidate_id", "created_at_utc"}


class FeedbackUnavailable(ValueError):
    """Fixed, content-free input or storage rejection."""


class FeedbackConflict(FeedbackUnavailable):
    """Storage is busy; refresh explicitly rather than retrying automatically."""


def _need(ok, code="CASE_FEEDBACK_INVALID"):
    if not ok:
        raise FeedbackUnavailable(code)


def _sha(value):
    _need(type(value) is str and _SHA.fullmatch(value), "CASE_FEEDBACK_DIGEST_REQUIRED")
    return value


def _safe_text(value, maximum):
    try:
        return _text(value, maximum)
    except ReviewUnavailable:
        raise FeedbackUnavailable("CASE_FEEDBACK_TEXT_REJECTED") from None


def _review_binding(review, *, case_id, draft_sha256, input_sha256, runtime_proof_sha256):
    """Check a server-selected review, never establish its currentness here."""
    _need(type(review) is dict and review.get("decision") == "ACCEPT"
          and review.get("case_id") == case_id
          and review.get("draft_sha256") == draft_sha256
          and review.get("input_sha256") == input_sha256
          and review.get("runtime_proof_sha256") == runtime_proof_sha256,
          "CASE_FEEDBACK_ACCEPT_BINDING_REQUIRED")
    _need(review.get("scope") == "INVESTIGATION_DRAFT_REVIEW_ONLY"
          and review.get("principal_trust") == "LOCAL_SELF_REPORTED"
          and review.get("case_verdict_changed") is False
          and type(review.get("actions_created")) is int and review["actions_created"] == 0
          and review.get("knowledge_promoted") is False, "CASE_FEEDBACK_REVIEW_SCOPE_REQUIRED")
    try:
        review_id = uuid.UUID(review["review_id"])
        _need(review_id.version == 4 and str(review_id) == review["review_id"])
        _sha(review["entry_sha256"])
        _need(review["entry_sha256"] == _digest({k: v for k, v in review.items() if k != "entry_sha256"}),
              "CASE_FEEDBACK_REVIEW_DIGEST_CHANGED")
        _need(_safe_text(review["reviewer"], 80) == review["reviewer"])
    except (KeyError, TypeError, ValueError, UnicodeError, AttributeError):
        raise FeedbackUnavailable("CASE_FEEDBACK_REVIEW_INVALID") from None
    return {"review_id": review["review_id"], "review_entry_sha256": review["entry_sha256"],
            "reviewer": review["reviewer"], "reviewer_trust": review["principal_trust"]}


def _allowed_case_ids(value=None):
    values = CASE_IDS if value is None else value
    _need(type(values) in (tuple, list, set, frozenset) and 1 <= len(values) <= len(CASE_PLAYBOOKS),
          "CASE_FEEDBACK_EXPLICIT_CASE_SCOPE_REQUIRED")
    _need(all(type(case_id) is str and case_id in CASE_PLAYBOOKS for case_id in values),
          "CASE_FEEDBACK_EXPLICIT_CASE_SCOPE_REQUIRED")
    scope = frozenset(values)
    _need(len(scope) == len(values), "CASE_FEEDBACK_EXPLICIT_CASE_SCOPE_REQUIRED")
    return scope


def _validate_bound(payload, *, allowed_case_ids=None):
    scope = _allowed_case_ids(allowed_case_ids)
    _need(type(payload) is dict and set(payload) == _BOUND_KEYS)
    _need(type(payload["schema_version"]) is int and payload["schema_version"] == 1
          and payload["scope"] == "REVIEWED_CASE_IMPROVEMENT_CANDIDATE"
          and payload["origin"] == "HISTORICAL_MEASURED"
          and type(payload["case_id"]) is str and payload["case_id"] in scope
          and type(payload["kind"]) is str and payload["kind"] in KINDS and payload["status"] == "PROPOSAL_ONLY"
          and payload["applied"] is False and payload["case_verdict_changed"] is False
          and payload["knowledge_promoted"] is False
          and type(payload["actions_created"]) is int and payload["actions_created"] == 0)
    _need(payload["case_id"] != "web-sql-20261126-01" or payload["kind"] == "PLAYBOOK_UPDATE",
          "CASE_FEEDBACK_KIND_NOT_ALLOWED")
    for field in ("source_sha256", "draft_sha256", "input_sha256", "runtime_proof_sha256", "review_entry_sha256"):
        _sha(payload[field])
    for field, maximum in (("lesson", 2000), ("proposed_change", 2000), ("expected_result", 2000), ("reviewer", 80)):
        _need(_safe_text(payload[field], maximum) == payload[field])
    _need(payload["reviewer_trust"] == "LOCAL_SELF_REPORTED")
    try:
        review_id = uuid.UUID(payload["review_id"])
        _need(review_id.version == 4 and str(review_id) == payload["review_id"])
    except (ValueError, TypeError, AttributeError):
        raise FeedbackUnavailable("CASE_FEEDBACK_REVIEW_INVALID") from None
    refs = payload["evidence_refs"]
    _need(type(refs) is list and 0 < len(refs) <= 32 and
          all(type(ref) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", ref) for ref in refs)
          and len(set(refs)) == len(refs), "CASE_FEEDBACK_EVIDENCE_REQUIRED")
    playbook = payload["playbook"]
    _need(type(playbook) is dict and set(playbook) == {"path", "sha256"}, "CASE_FEEDBACK_PLAYBOOK_REQUIRED")
    path = playbook["path"]
    _need(type(path) is str and 0 < len(path) <= 240 and "\\" not in path and ":" not in path
          and re.fullmatch(r"[A-Za-z0-9_./-]+", path), "CASE_FEEDBACK_PLAYBOOK_REQUIRED")
    parts = PurePosixPath(path).parts
    _need(not path.startswith("/") and ".." not in parts and "." not in path.split("/")
          and "" not in path.split("/") and path.endswith(".md")
          and parts[0] == "playbooks" and path == CASE_PLAYBOOKS[payload["case_id"]],
          "CASE_FEEDBACK_PLAYBOOK_REQUIRED")
    _sha(playbook["sha256"])


def build_feedback_candidate(*, case_id, evidence_refs, source_sha256, draft_sha256,
                             input_sha256, runtime_proof_sha256, review, kind, lesson,
                             proposed_change, expected_result, playbook, allowed_case_ids=None):
    """Bind only server-admitted sources and a fixed server-selected template."""
    binding = _review_binding(review, case_id=case_id, draft_sha256=draft_sha256,
                              input_sha256=input_sha256, runtime_proof_sha256=runtime_proof_sha256)
    payload = {"schema_version": 1, "scope": "REVIEWED_CASE_IMPROVEMENT_CANDIDATE",
               "origin": "HISTORICAL_MEASURED", "case_id": case_id, "kind": kind,
               "status": "PROPOSAL_ONLY", "applied": False,
               "lesson": _safe_text(lesson, 2000), "proposed_change": _safe_text(proposed_change, 2000),
               "expected_result": _safe_text(expected_result, 2000), "playbook": playbook,
               "evidence_refs": evidence_refs, "source_sha256": source_sha256,
               "draft_sha256": draft_sha256, "input_sha256": input_sha256,
               "runtime_proof_sha256": runtime_proof_sha256, **binding,
               "actions_created": 0, "knowledge_promoted": False, "case_verdict_changed": False}
    _validate_bound(payload, allowed_case_ids=allowed_case_ids)
    # Own nested values so a trusted caller's later template edits cannot mutate it.
    return json.loads(_encode(payload))


def candidate_matches_binding(record, *, source_sha256, draft_sha256, input_sha256, review, playbook_sha256,
                              allowed_case_ids=None):
    """Presentation freshness only; the caller first re-admits current sources."""
    try:
        bound = {k: v for k, v in record.items() if k not in {"candidate_id", "created_at_utc"}}
        _validate_bound(bound, allowed_case_ids=allowed_case_ids)
        binding = _review_binding(review, case_id=record["case_id"], draft_sha256=draft_sha256,
                                  input_sha256=input_sha256, runtime_proof_sha256=record["runtime_proof_sha256"])
        return (record["source_sha256"] == _sha(source_sha256)
                and record["draft_sha256"] == _sha(draft_sha256)
                and record["input_sha256"] == _sha(input_sha256)
                and record["playbook"]["sha256"] == _sha(playbook_sha256)
                and all(record[key] == value for key, value in binding.items()))
    except (FeedbackUnavailable, KeyError, TypeError, AttributeError):
        return False


class CaseFeedbackStore:
    """Create-only records in one dedicated private directory, with no defaults."""

    _bound_keys = _BOUND_KEYS

    def _admit_scope(self, value):
        return _allowed_case_ids(value)

    def _validate_payload(self, payload):
        _validate_bound(payload, allowed_case_ids=self._case_ids)

    def _record_subject(self, record):
        return record["case_id"]

    def __init__(self, directory: Path, *, allowed_case_ids=None):
        self._case_ids = self._admit_scope(allowed_case_ids)
        _need(isinstance(directory, Path) and directory.is_absolute() and ".." not in directory.parts,
              "CASE_FEEDBACK_EXPLICIT_ABSOLUTE_DIRECTORY_REQUIRED")
        if os.name == "nt":
            _need(not str(directory).startswith(("\\\\", "//")), "CASE_FEEDBACK_LOCAL_DIRECTORY_REQUIRED")
        self.directory, self._lock = directory, threading.RLock()
        try:
            self._parent_identity = self._parents()
        except OSError:
            raise FeedbackUnavailable("CASE_FEEDBACK_DIRECTORY_UNAVAILABLE") from None

    @property
    def allowed_case_ids(self):
        """Immutable trusted scope; HTTP cannot register a candidate subject."""
        return self._case_ids

    def _parents(self):
        identities = []
        for parent in [*reversed(self.directory.parents), self.directory]:
            info = parent.lstat()
            _need(_plain(info) and stat.S_ISDIR(info.st_mode), "CASE_FEEDBACK_UNSAFE_DIRECTORY")
            identities.append((info.st_dev, info.st_ino))
        return tuple(identities)

    def _check_parents(self):
        _need(self._parents() == self._parent_identity, "CASE_FEEDBACK_DIRECTORY_CHANGED")

    def _paths(self, *, owned_lock=False):
        self._check_parents()
        paths = []
        with os.scandir(self.directory) as entries:
            for count, entry in enumerate(entries, 1):
                _need(count <= MAX_RECORDS + 1, "CASE_FEEDBACK_RECORD_LIMIT")
                if entry.name == _LOCK:
                    if not owned_lock:
                        raise FeedbackConflict("CASE_FEEDBACK_BUSY")
                    continue
                _need(_FILE.fullmatch(entry.name), "CASE_FEEDBACK_UNEXPECTED_ENTRY")
                paths.append(self.directory / entry.name)
        _need(len(paths) <= MAX_RECORDS, "CASE_FEEDBACK_RECORD_LIMIT")
        self._check_parents()
        return sorted(paths)

    def _read(self, path):
        self._check_parents()
        before = path.lstat()
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1
              and 0 < before.st_size <= MAX_BYTES, "CASE_FEEDBACK_BOUNDED_REGULAR_FILE_REQUIRED")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(_same_named_fd(before, opened), "CASE_FEEDBACK_READ_RACE")
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = path.lstat()
        _need(_identity(before) == _identity(named) and _identity(opened) == _identity(after)
              and _same_named_fd(named, after) and len(raw) == before.st_size, "CASE_FEEDBACK_READ_CHANGED")
        self._check_parents()
        def unique(pairs):
            value = {}
            for key, item in pairs:
                _need(key not in value, "CASE_FEEDBACK_DUPLICATE_KEY")
                value[key] = item
            return value
        try:
            record = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique)
            _need(type(record) is dict and set(record) == self._bound_keys | {"candidate_id", "created_at_utc"})
            bound = {k: v for k, v in record.items() if k in self._bound_keys}
            self._validate_payload(bound)
            _need(record["candidate_id"] == _digest(bound) and path.name == record["candidate_id"] + ".json",
                  "CASE_FEEDBACK_DIGEST_CHANGED")
            _need(type(record["created_at_utc"]) is str and record["created_at_utc"].endswith("Z"))
            created = datetime.fromisoformat(record["created_at_utc"])
            _need(created.tzinfo is not None and created.utcoffset().total_seconds() == 0)
            _need(raw == _encode(record) + b"\n", "CASE_FEEDBACK_NONCANONICAL_RECORD")
            return record
        except (KeyError, TypeError, ValueError, UnicodeError):
            raise FeedbackUnavailable("CASE_FEEDBACK_RECORD_INVALID") from None

    def get(self, candidate_id):
        _sha(candidate_id)
        with self._lock:
            try:
                return self._read(self.directory / (candidate_id + ".json"))
            except FileNotFoundError:
                raise FeedbackUnavailable("CASE_FEEDBACK_NOT_FOUND") from None
            except OSError:
                raise FeedbackUnavailable("CASE_FEEDBACK_STORAGE_UNAVAILABLE") from None

    def list(self, case_id=None):
        _need(case_id is None or (type(case_id) is str and case_id in self._case_ids), "CASE_FEEDBACK_CASE_REQUIRED")
        with self._lock:
            try:
                rows = [self._read(path) for path in self._paths()]
                return [row for row in rows if case_id is None or self._record_subject(row) == case_id]
            except OSError:
                raise FeedbackUnavailable("CASE_FEEDBACK_STORAGE_UNAVAILABLE") from None

    def create(self, payload):
        self._validate_payload(payload)
        payload = json.loads(_encode(payload))
        candidate_id = _digest(payload)
        path = self.directory / (candidate_id + ".json")
        lock_path = self.directory / _LOCK
        with self._lock:
            lock_fd, lock_info, temp, temp_identity = None, None, None, None
            try:
                self._check_parents()
                try:
                    lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                except FileExistsError:
                    raise FeedbackConflict("CASE_FEEDBACK_BUSY") from None
                lock_info = os.fstat(lock_fd)
                paths = self._paths(owned_lock=True)
                # Validate every existing record before extending this store.
                rows = [self._read(existing) for existing in paths]
                existing = next((row for row in rows if row["candidate_id"] == candidate_id), None)
                if existing is not None:
                    _need({k: v for k, v in existing.items() if k in self._bound_keys} == payload,
                          "CASE_FEEDBACK_ID_COLLISION")
                    return existing
                _need(len(rows) < MAX_RECORDS, "CASE_FEEDBACK_RECORD_LIMIT")
                row = {**payload, "candidate_id": candidate_id,
                       "created_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z")}
                raw = _encode(row) + b"\n"
                _need(len(raw) <= MAX_BYTES, "CASE_FEEDBACK_BYTE_LIMIT")
                temp = self.directory / (".feedback." + uuid.uuid4().hex + ".tmp")
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
                with os.fdopen(os.open(temp, flags, 0o600), "wb") as stream:
                    opened = os.fstat(stream.fileno())
                    temp_identity = (opened.st_dev, opened.st_ino)
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                self._check_parents()
                named = temp.lstat()
                _need(_plain(named) and stat.S_ISREG(named.st_mode) and named.st_nlink == 1
                      and (named.st_dev, named.st_ino) == temp_identity, "CASE_FEEDBACK_TEMP_CHANGED")
                _need(not os.path.lexists(path), "CASE_FEEDBACK_WRITE_RACE")
                # Windows rename refuses replacement. Other platforms rely on the
                # same exclusive cooperative lock within this private directory.
                os.rename(temp, path)
                return self._read(path)
            except OSError:
                raise FeedbackUnavailable("CASE_FEEDBACK_STORAGE_UNAVAILABLE") from None
            finally:
                if lock_fd is not None:
                    os.close(lock_fd)
                if temp is not None and temp_identity is not None:
                    try:
                        info = temp.lstat()
                        if _plain(info) and (info.st_dev, info.st_ino) == temp_identity:
                            temp.unlink()
                    except FileNotFoundError:
                        pass
                if lock_info is not None:
                    try:
                        info = lock_path.lstat()
                        if _plain(info) and stat.S_ISREG(info.st_mode) and _same_named_fd(info, lock_info):
                            lock_path.unlink()
                    except FileNotFoundError:
                        pass
