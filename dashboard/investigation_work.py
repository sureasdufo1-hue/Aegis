"""Explicit local investigation work, separate from source verdicts and actions.

The trusted launcher selects an existing private local directory and verifies
its ACLs. HTTP callers must never supply source contexts. The JSON journal keeps
every revision; cooperative locking and atomic replacement prevent ordinary lost
updates. Hashes do not authenticate people or resist an administrator rewriting
the journal. No model, source resource, approval or operational action is called.
"""
from __future__ import annotations

import json
import math
import os
import re
import stat
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path

from dashboard.case_ai_review import (
    ReviewUnavailable,
    _digest,
    _encode,
    _identity,
    _plain,
    _same_named_fd,
    _text,
)
from dashboard.investigation_checklist import ChecklistInvalid, validate_stored
from dashboard.investigation_timeline import (
    TimelineInvalid,
    TimelineSelectionChanged,
    build_timeline,
)
from dashboard.investigation_timeline import validate_stored as validate_timeline
from dashboard.record_investigation import RecordInvestigationInvalid
from dashboard.record_investigation import validate_stored as validate_record_checks

MAX_RECORDS, MAX_ITEMS, MAX_BYTES = 512, 256, 2 * 1024 * 1024
MAX_CONTEXT_BYTES = 24 * 1024
PRIORITY_VERSION = "WORK_PRIORITY_V1"
SCOPE = "INVESTIGATION_WORK_ONLY"
STATUSES = frozenset({"NEW", "IN_PROGRESS", "WAITING", "CLOSED"})
CRITICALITIES = frozenset({"UNKNOWN", "STANDARD", "IMPORTANT", "CRITICAL"})
EXPOSURES = frozenset({"UNKNOWN", "INTERNAL", "EXTERNAL"})
SIGNAL_KINDS = frozenset({"CONFIRMED_INCIDENT", "CONFIRMED_VULNERABILITY",
                          "UNRESOLVED_INCIDENT", "VULNERABILITY_REVIEW", "CLASSIFICATION_REVIEW"})
ORIGINS = {"measured": "HISTORICAL_MEASURED", "unverified": "NOT_VERIFIED", "synthetic": "SYNTHETIC"}
_CONTEXT_KEYS = {"subject_type", "subject_id", "origin", "source_origin", "title",
                 "source_context_sha256", "evidence_refs", "native_facts", "signals"}
_EDITABLE = {"status", "assignee", "next_action", "closure_summary", "manual_criticality",
             "exposure", "context_reason"}
_RECORD_KEYS = {"work_id", "sequence", "revision", "context", "created_at_utc", "recorded_at_utc",
                "actor", "reason", "priority", "previous_revision_sha256", "previous_entry_sha256",
                "entry_sha256", "principal_trust", "scope", "actions_created", "approval_requests",
                "verdict_changed", "case_verdict_changed", "knowledge_promoted"} | _EDITABLE
_UNSET = object()


class WorkUnavailable(ValueError):
    """Fixed, content-free validation or local-storage rejection."""


class WorkConflict(WorkUnavailable):
    """Busy or stale work must be explicitly refreshed, never retried."""


class WorkNotFound(WorkUnavailable):
    """No work item with the requested UUID exists."""


def _need(value, code="WORK_INVALID"):
    if not value:
        raise WorkUnavailable(code)


def _safe_text(value, maximum, *, optional=False):
    if optional and (value is None or type(value) is str and not value.strip()):
        return None
    try:
        return _text(value, maximum)
    except ReviewUnavailable:
        raise WorkUnavailable("WORK_TEXT_REJECTED") from None


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), "WORK_DIGEST_REQUIRED")
    return value


def _work_id(value):
    try:
        parsed = uuid.UUID(value) if type(value) is str else None
        _need(parsed is not None and parsed.version == 4 and str(parsed) == value, "WORK_ID_REQUIRED")
    except (ValueError, AttributeError):
        raise WorkUnavailable("WORK_ID_REQUIRED") from None
    return value


def _refs(values):
    _need(type(values) is list and len(values) <= 64, "WORK_REFERENCES_INVALID")
    _need(all(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,239}", value)
              for value in values) and len(set(values)) == len(values), "WORK_REFERENCES_INVALID")
    return values


def _facts(value, *, allow_auth_location=False):
    """Bound trusted safe projections; this is not a raw-record admission API."""
    remaining = [256]

    def check(item, depth, path=()):
        remaining[0] -= 1
        _need(remaining[0] >= 0 and depth <= 5, "WORK_FACTS_OUT_OF_BOUNDS")
        if item is None or type(item) is bool:
            return
        if type(item) in (int, float):
            _need(abs(item) <= 2**53 - 1 and math.isfinite(item), "WORK_FACTS_INVALID")
        elif type(item) is str:
            fixed_auth_source = (allow_auth_location and path == ("observation", "location")
                                 and item == "/var/log/auth.log")
            _need(fixed_auth_source or not item or _safe_text(item, 2048) == item, "WORK_FACTS_INVALID")
        elif type(item) is list:
            _need(len(item) <= 64, "WORK_FACTS_OUT_OF_BOUNDS")
            for index, child in enumerate(item):
                check(child, depth + 1, (*path, index))
        elif type(item) is dict:
            _need(len(item) <= 32 and all(type(key) is str and
                  re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", key) for key in item), "WORK_FACTS_INVALID")
            for key, child in item.items():
                check(child, depth + 1, (*path, key))
        else:
            raise WorkUnavailable("WORK_FACTS_INVALID")

    _need(type(value) is dict, "WORK_FACTS_INVALID")
    check(value, 0)
    _need(len(_encode(value)) <= 12 * 1024, "WORK_FACTS_OUT_OF_BOUNDS")


def _context(value):
    _need(type(value) is dict and _CONTEXT_KEYS <= set(value) <= _CONTEXT_KEYS | {"observed_at"},
          "WORK_CONTEXT_INVALID")
    _need(type(value["subject_type"]) is str and value["subject_type"] in {"case", "asset", "observation"} and type(value["subject_id"]) is str and
          re.fullmatch(r"[a-z][a-z0-9-]{0,79}", value["subject_id"]), "WORK_SUBJECT_INVALID")
    origin = value["origin"]
    _need(type(origin) is str and origin in ORIGINS and value["source_origin"] == ORIGINS[origin] and
          (value["subject_type"] != "case" or origin == "measured") and
          (value["subject_type"] != "observation" or origin == "unverified"), "WORK_ORIGIN_INVALID")
    _need(_safe_text(value["title"], 1024) == value["title"], "WORK_CONTEXT_INVALID")
    _sha(value["source_context_sha256"])
    refs = _refs(value["evidence_refs"])
    facts = value["native_facts"]
    native = facts.get("observation") if type(facts) is dict else None
    allow_auth_location = (value["subject_type"] == "observation" and origin == "unverified" and
                           type(native) is dict and native.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY" and
                           native.get("identity_basis") == "MANAGER_EVENT_AND_SOURCE_IDENTITY" and
                           native.get("manager_name") == "soc-wazuh-manager" and native.get("agent_id") == "002" and
                           native.get("agent_name") == "soc-victim" and native.get("decoder") == "sshd")
    _facts(facts, allow_auth_location=allow_auth_location)
    signals = value["signals"]
    _need(type(signals) is list and len(signals) <= len(SIGNAL_KINDS), "WORK_SIGNALS_INVALID")
    if value["subject_type"] == "observation":
        # A bounded Manager projection is a received observation, not a reviewed
        # case, incident verdict, accepted alert or AI/operational approval.
        facts = value["native_facts"]
        _need(re.fullmatch(r"obs-[a-f0-9]{64}", value["subject_id"]) and refs == [value["subject_id"]] and
              not signals and facts.get("source_review") == "NOT_VERIFIED" and
              facts.get("counts_as_accepted_alert") is False and
              facts.get("incident_verdict") in (None, "UNRESOLVED"), "WORK_OBSERVATION_INVALID")
        try:
            received = facts.get("observed_at_utc")
            _need(type(received) is str and len(received) <= 64)
            _need(datetime.fromisoformat(received).tzinfo is not None)
        except (ValueError, TypeError):
            raise WorkUnavailable("WORK_OBSERVATION_TIME_INVALID") from None
    seen = set()
    for signal in signals:
        _need(type(signal) is dict and set(signal) == {"kind", "refs"} and
              type(signal["kind"]) is str and signal["kind"] in SIGNAL_KINDS and
              signal["kind"] not in seen, "WORK_SIGNALS_INVALID")
        seen.add(signal["kind"])
        _need(_refs(signal["refs"]) and set(signal["refs"]) <= set(refs), "WORK_SIGNAL_REFERENCES_REQUIRED")
    if value.get("observed_at") is not None:
        try:
            _need(type(value["observed_at"]) is str and len(value["observed_at"]) <= 64)
            observed = datetime.fromisoformat(value["observed_at"])
            _need(observed.tzinfo is not None)
        except (ValueError, TypeError):
            raise WorkUnavailable("WORK_OBSERVATION_TIME_INVALID") from None
    _need(len(_encode(value)) <= MAX_CONTEXT_BYTES, "WORK_CONTEXT_OUT_OF_BOUNDS")
    return json.loads(_encode(value))


def _business(criticality, exposure, reason):
    _need(type(criticality) is str and criticality in CRITICALITIES and
          type(exposure) is str and exposure in EXPOSURES, "WORK_BUSINESS_CONTEXT_INVALID")
    reason = _safe_text(reason, 2000, optional=True)
    _need(criticality == exposure == "UNKNOWN" or reason is not None, "WORK_CONTEXT_REASON_REQUIRED")
    return reason


def priority_for(context, manual_criticality="UNKNOWN", exposure="UNKNOWN", context_reason=None):
    """Deterministic investigation recommendation on explicitly bound records."""
    context = _context(context)
    _business(manual_criticality, exposure, context_reason)
    missing = []
    if context["source_origin"] != "HISTORICAL_MEASURED":
        missing.append("MEASURED_SOURCE_PROVENANCE")
    if manual_criticality == "UNKNOWN":
        missing.append("MANUAL_CRITICALITY")
    if exposure == "UNKNOWN":
        missing.append("EXPOSURE")

    def result(level, code, text, refs):
        return {"version": PRIORITY_VERSION, "level": level,
                "reasons": [{"code": code, "text": text, "evidence_refs": refs}],
                "missing_criteria": missing, "context_authority": "LOCAL_SELF_REPORTED",
                "scope": "BOUND_RECORD_INVESTIGATION_RECOMMENDATION_ONLY"}

    if context["source_origin"] != "HISTORICAL_MEASURED":
        return result("SOURCE_REVIEW", "SOURCE_NOT_MEASURED",
                      "출처가 실측으로 입증되지 않아 원천 확인을 먼저 권고합니다.", context["evidence_refs"])
    if missing:
        return result("CONTEXT_REVIEW", "BUSINESS_CONTEXT_INCOMPLETE",
                      "자산 중요도 또는 노출 맥락이 미확인이라 업무 맥락 확인을 권고합니다.", [])
    confirmed = {"CONFIRMED_INCIDENT", "CONFIRMED_VULNERABILITY"}
    reviews = {"UNRESOLVED_INCIDENT", "VULNERABILITY_REVIEW", "CLASSIFICATION_REVIEW"}
    signals = context["signals"]

    def signal_refs(kinds):
        selected = {ref for signal in signals if signal["kind"] in kinds for ref in signal["refs"]}
        return [ref for ref in context["evidence_refs"] if ref in selected]

    if any(signal["kind"] in confirmed for signal in signals) and manual_criticality in {"IMPORTANT", "CRITICAL"}:
        urgent = manual_criticality == "CRITICAL" and exposure == "EXTERNAL"
        return result("URGENT" if urgent else "HIGH", "CONFIRMED_RECORD_AND_CRITICAL_EXTERNAL_CONTEXT" if urgent
                      else "CONFIRMED_RECORD_AND_IMPORTANT_CONTEXT",
                      "확인 판정이 있는 보존 기록과 자기 신고 업무 맥락에 따라 우선 조사를 권고합니다. 현재 침해나 조치 승인을 뜻하지 않습니다.",
                      signal_refs(confirmed))
    if any(signal["kind"] in reviews for signal in signals):
        high = manual_criticality == "CRITICAL"
        return result("HIGH" if high else "NORMAL", "REVIEW_RECORD_AND_CRITICAL_CONTEXT" if high else "RECORD_REVIEW_REQUIRED",
                      "미해결 또는 분류·취약점 검토 기록에 대한 조사를 권고합니다. 원 판정은 변경하지 않습니다.",
                      signal_refs(reviews))
    return result("ROUTINE", "NO_ELEVATING_RECORDED_SIGNAL",
                  "제공된 기록과 자기 신고 맥락에 상향 조사 조건이 없습니다. 현재 안전을 판정한 결과는 아닙니다.", context["evidence_refs"])


def _fields(values):
    _need(type(values["status"]) is str and values["status"] in STATUSES, "WORK_STATUS_INVALID")
    fields = {"status": values["status"]}
    for name, maximum in (("assignee", 80), ("next_action", 2000), ("closure_summary", 2000)):
        fields[name] = _safe_text(values[name], maximum, optional=True)
    _need(fields["status"] != "CLOSED" or fields["closure_summary"] is not None, "WORK_CLOSURE_REQUIRED")
    _need(fields["status"] == "CLOSED" or fields["closure_summary"] is None, "WORK_CLOSURE_STATUS_REQUIRED")
    fields["manual_criticality"], fields["exposure"] = values["manual_criticality"], values["exposure"]
    fields["context_reason"] = _business(fields["manual_criticality"], fields["exposure"], values["context_reason"])
    return fields


class WorkStore:
    """Append-only revision history in one explicit bounded local JSON journal."""

    def __init__(self, path: Path):
        _need(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts,
              "WORK_EXPLICIT_ABSOLUTE_PATH_REQUIRED")
        _need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}", path.name), "WORK_FILE_NAME_REQUIRED")
        if os.name == "nt":
            _need(not str(path).startswith(("\\\\", "//")), "WORK_LOCAL_PATH_REQUIRED")
        self.path, self._lock = path, threading.RLock()
        try:
            self._parent_identity = self._parents()
        except OSError:
            raise WorkUnavailable("WORK_DIRECTORY_UNAVAILABLE") from None

    def _parents(self):
        identities = []
        for parent in reversed(self.path.parents):
            info = parent.lstat()
            _need(_plain(info) and stat.S_ISDIR(info.st_mode), "WORK_UNSAFE_DIRECTORY")
            identities.append((info.st_dev, info.st_ino))
        return tuple(identities)

    def _check_parents(self):
        _need(self._parents() == self._parent_identity, "WORK_DIRECTORY_CHANGED")

    def _validate_rows(self, rows):
        _need(type(rows) is list and len(rows) <= MAX_RECORDS, "WORK_RECORD_LIMIT")
        latest, subjects, history, tail = {}, {}, {}, None
        for sequence, row in enumerate(rows, 1):
            _need(type(row) is dict and _RECORD_KEYS <= set(row) <=
                  _RECORD_KEYS | {"investigation_checklist", "investigation_timeline", "record_investigation"}, "WORK_RECORD_INVALID")
            work_id = _work_id(row["work_id"])
            context = _context(row["context"])
            subject = tuple(context[key] for key in ("subject_type", "subject_id", "origin", "source_context_sha256"))
            prior = latest.get(work_id)
            _need(type(row["sequence"]) is int and row["sequence"] == sequence and type(row["revision"]) is int and
                  row["revision"] == (prior["revision"] + 1 if prior else 1), "WORK_REVISION_INVALID")
            _need(row["previous_entry_sha256"] == tail and row["previous_revision_sha256"] ==
                  (prior["entry_sha256"] if prior else None), "WORK_CHAIN_INVALID")
            if prior:
                _need(context == prior["context"] and row["created_at_utc"] == prior["created_at_utc"], "WORK_CONTEXT_CHANGED")
            else:
                _need(subject not in subjects and len(subjects) < MAX_ITEMS, "WORK_SUBJECT_DUPLICATE_OR_LIMIT")
                subjects[subject] = work_id
            _need(_fields(row) == {key: row[key] for key in _EDITABLE}, "WORK_FIELDS_INVALID")
            if "investigation_checklist" in row:
                try:
                    validate_stored(row["investigation_checklist"], context)
                except ChecklistInvalid:
                    raise WorkUnavailable("WORK_CHECKLIST_INVALID") from None
            if "investigation_timeline" in row:
                try:
                    validate_timeline(row["investigation_timeline"], context, work_id, history)
                except TimelineInvalid:
                    raise WorkUnavailable("WORK_TIMELINE_INVALID") from None
            if "record_investigation" in row:
                try:
                    validate_record_checks(row["record_investigation"], context)
                except RecordInvestigationInvalid:
                    raise WorkUnavailable("WORK_RECORD_CHECKS_INVALID") from None
            for name, maximum in (("actor", 80), ("reason", 2000)):
                _need(_safe_text(row[name], maximum) == row[name], "WORK_TEXT_REJECTED")
            for name in ("created_at_utc", "recorded_at_utc"):
                _need(type(row[name]) is str and len(row[name]) <= 64)
                timestamp = datetime.fromisoformat(row[name])
                _need(timestamp.tzinfo is not None and timestamp.utcoffset().total_seconds() == 0, "WORK_TIME_INVALID")
            _need(row["priority"] == priority_for(context, row["manual_criticality"], row["exposure"], row["context_reason"]),
                  "WORK_PRIORITY_CHANGED")
            _need(row["principal_trust"] == "LOCAL_SELF_REPORTED" and row["scope"] == SCOPE and
                  type(row["actions_created"]) is int and row["actions_created"] == 0 and row["approval_requests"] == [] and
                  row["verdict_changed"] is False and row["case_verdict_changed"] is False and
                  row["knowledge_promoted"] is False, "WORK_AUTHORITY_INVALID")
            _sha(row["entry_sha256"])
            _need(row["entry_sha256"] == _digest({key: value for key, value in row.items() if key != "entry_sha256"}),
                  "WORK_DIGEST_CHANGED")
            latest[work_id], tail = row, row["entry_sha256"]
            history[(work_id, row["revision"])] = row
        return latest

    def _read(self):
        self._check_parents()
        try:
            before = self.path.lstat()
        except FileNotFoundError:
            return [], None
        _need(_plain(before) and stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
              0 < before.st_size <= MAX_BYTES, "WORK_BOUNDED_REGULAR_FILE_REQUIRED")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(self.path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(_same_named_fd(before, opened), "WORK_READ_RACE")
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
        named = self.path.lstat()
        _need(_identity(before) == _identity(named) and _identity(opened) == _identity(after) and
              _same_named_fd(named, after) and len(raw) == before.st_size, "WORK_READ_CHANGED")
        self._check_parents()

        def unique(pairs):
            value = {}
            for key, item in pairs:
                _need(key not in value, "WORK_DUPLICATE_KEY")
                value[key] = item
            return value

        try:
            document = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=unique)
            _need(type(document) is dict and set(document) == {"schema_version", "records"} and
                  type(document["schema_version"]) is int and document["schema_version"] == 1, "WORK_FORMAT_INVALID")
            self._validate_rows(document["records"])
            return document["records"], _identity(named)
        except (KeyError, TypeError, ValueError, UnicodeError, OverflowError):
            raise WorkUnavailable("WORK_JOURNAL_INVALID") from None

    def list(self):
        try:
            with self._lock:
                rows, _ = self._read()
                latest = {row["work_id"]: row for row in rows}
                return sorted(latest.values(), key=lambda row: row["sequence"], reverse=True)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def get(self, work_id):
        _work_id(work_id)
        try:
            with self._lock:
                rows, _ = self._read()
                history = [row for row in rows if row["work_id"] == work_id]
                if not history:
                    raise WorkNotFound("WORK_NOT_FOUND")
                return {"latest": history[-1], "history": history}
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def _commit(self, build):
        with self._lock:
            self._check_parents()
            lock_path = self.path.with_name(self.path.name + ".lock")
            try:
                lock_fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                raise WorkConflict("WORK_BUSY") from None
            temp, temp_identity = None, None
            lock_info = os.fstat(lock_fd)
            try:
                rows, prior_identity = self._read()
                row, append = build(rows)
                if not append:
                    return row
                _need(len(rows) < MAX_RECORDS, "WORK_RECORD_LIMIT")
                row["sequence"] = len(rows) + 1
                row["previous_entry_sha256"] = rows[-1]["entry_sha256"] if rows else None
                row["entry_sha256"] = _digest(row)
                self._validate_rows([*rows, row])
                raw = _encode({"schema_version": 1, "records": [*rows, row]}) + b"\n"
                _need(len(raw) <= MAX_BYTES, "WORK_BYTE_LIMIT")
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
                _need(current_identity == prior_identity, "WORK_WRITE_RACE")
                info = temp.lstat()
                _need(_plain(info) and stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      (info.st_dev, info.st_ino) == temp_identity, "WORK_TEMP_CHANGED")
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

    def _revision(self, *, context, fields, actor, reason, prior=None):
        timestamp = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        row = {"work_id": prior["work_id"] if prior else str(uuid.uuid4()),
                "revision": prior["revision"] + 1 if prior else 1, "context": context,
                "created_at_utc": prior["created_at_utc"] if prior else timestamp, "recorded_at_utc": timestamp,
                "actor": actor, "reason": reason, **fields,
                "priority": priority_for(context, fields["manual_criticality"], fields["exposure"], fields["context_reason"]),
                "previous_revision_sha256": prior["entry_sha256"] if prior else None,
                "principal_trust": "LOCAL_SELF_REPORTED", "scope": SCOPE, "actions_created": 0,
                "approval_requests": [], "verdict_changed": False, "case_verdict_changed": False,
                "knowledge_promoted": False}
        if prior is not None and "investigation_checklist" in prior:
            row["investigation_checklist"] = json.loads(_encode(prior["investigation_checklist"]))
        if prior is not None and "investigation_timeline" in prior:
            row["investigation_timeline"] = json.loads(_encode(prior["investigation_timeline"]))
        if prior is not None and "record_investigation" in prior:
            row["record_investigation"] = json.loads(_encode(prior["record_investigation"]))
        return row

    def create(self, context, *, actor, reason, status="NEW", assignee=None, next_action=None,
               closure_summary=None, manual_criticality="UNKNOWN", exposure="UNKNOWN", context_reason=None):
        context = _context(context)
        actor, reason = _safe_text(actor, 80), _safe_text(reason, 2000)
        fields = _fields({"status": status, "assignee": assignee, "next_action": next_action,
                          "closure_summary": closure_summary, "manual_criticality": manual_criticality,
                          "exposure": exposure, "context_reason": context_reason})

        def build(rows):
            keys = ("subject_type", "subject_id", "origin", "source_context_sha256")
            existing = next((row for row in reversed(rows) if all(row["context"][key] == context[key] for key in keys)), None)
            if existing:
                return existing, False
            _need(len({row["work_id"] for row in rows}) < MAX_ITEMS, "WORK_ITEM_LIMIT")
            return self._revision(context=context, fields=fields, actor=actor, reason=reason), True

        try:
            return self._commit(build)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def update(self, work_id, *, expected_revision, actor, reason, status=_UNSET, assignee=_UNSET,
               next_action=_UNSET, closure_summary=_UNSET, manual_criticality=_UNSET, exposure=_UNSET,
               context_reason=_UNSET):
        _work_id(work_id)
        _need(type(expected_revision) is int and expected_revision >= 1, "WORK_EXPECTED_REVISION_REQUIRED")
        actor, reason = _safe_text(actor, 80), _safe_text(reason, 2000)
        patch = {"status": status, "assignee": assignee, "next_action": next_action,
                 "closure_summary": closure_summary, "manual_criticality": manual_criticality,
                 "exposure": exposure, "context_reason": context_reason}

        def build(rows):
            prior = next((row for row in reversed(rows) if row["work_id"] == work_id), None)
            if prior is None:
                raise WorkNotFound("WORK_NOT_FOUND")
            if prior["revision"] != expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            values = {key: prior[key] if value is _UNSET else value for key, value in patch.items()}
            if prior["status"] == "CLOSED" and values["status"] != "CLOSED" and closure_summary is _UNSET:
                values["closure_summary"] = None
            fields = _fields(values)
            return self._revision(context=prior["context"], fields=fields, actor=actor, reason=reason, prior=prior), True

        try:
            return self._commit(build)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def save_checklist(self, work_id, *, expected_revision, actor, reason, checklist):
        """One explicit analyst revision; basis admission remains outside store locks."""
        _work_id(work_id)
        _need(type(expected_revision) is int and expected_revision >= 1, "WORK_EXPECTED_REVISION_REQUIRED")
        actor, reason = _safe_text(actor, 80), _safe_text(reason, 2000)

        def build(rows):
            prior = next((row for row in reversed(rows) if row["work_id"] == work_id), None)
            if prior is None:
                raise WorkNotFound("WORK_NOT_FOUND")
            if prior["revision"] != expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            if prior["status"] == "CLOSED":
                raise WorkConflict("WORK_CHECKLIST_CLOSED")
            try:
                admitted = validate_stored(checklist, prior["context"])
            except ChecklistInvalid:
                raise WorkUnavailable("WORK_QUESTIONS_INVALID") from None
            previous = prior.get("investigation_checklist")
            if previous is not None and previous["basis_sha256"] != admitted["basis_sha256"]:
                raise WorkConflict("WORK_QUESTIONS_STALE")
            fields = {key: prior[key] for key in _EDITABLE}
            row = self._revision(context=prior["context"], fields=fields, actor=actor, reason=reason, prior=prior)
            row["investigation_checklist"] = admitted
            return row, True

        try:
            return self._commit(build)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def save_record_checks(self, work_id, *, expected_revision, actor, reason, record_checks):
        """Append explicit answers to a frozen app reference, never AI adoption."""
        _work_id(work_id)
        _need(type(expected_revision) is int and expected_revision >= 1, "WORK_EXPECTED_REVISION_REQUIRED")
        actor, reason = _safe_text(actor, 80), _safe_text(reason, 2000)

        def build(rows):
            prior = next((row for row in reversed(rows) if row["work_id"] == work_id), None)
            if prior is None:
                raise WorkNotFound("WORK_NOT_FOUND")
            if prior["revision"] != expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            if prior["status"] == "CLOSED":
                raise WorkConflict("WORK_RECORD_CHECKS_CLOSED")
            try:
                admitted = validate_record_checks(record_checks, prior["context"])
            except RecordInvestigationInvalid:
                raise WorkUnavailable("WORK_RECORD_CHECKS_INVALID") from None
            previous = prior.get("record_investigation")
            if previous is not None and previous["basis_sha256"] != admitted["basis_sha256"]:
                raise WorkConflict("WORK_RECORD_CHECKS_STALE")
            row = self._revision(context=prior["context"], fields={key: prior[key] for key in _EDITABLE},
                                 actor=actor, reason=reason, prior=prior)
            row["record_investigation"] = admitted
            return row, True

        try:
            return self._commit(build)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None

    def save_timeline(self, work_id, *, expected_revision, actor, reason, selected, analyst_assessment):
        """Select registered revisions atomically inside the existing journal transaction."""
        _work_id(work_id)
        _need(type(expected_revision) is int and expected_revision >= 1, "WORK_EXPECTED_REVISION_REQUIRED")
        actor, reason = _safe_text(actor, 80), _safe_text(reason, 2000)

        def build(rows):
            latest = {row["work_id"]: row for row in rows}
            prior = latest.get(work_id)
            if prior is None:
                raise WorkNotFound("WORK_NOT_FOUND")
            if prior["revision"] != expected_revision:
                raise WorkConflict("WORK_STALE_REVISION")
            if prior["status"] == "CLOSED":
                raise WorkConflict("WORK_TIMELINE_CLOSED")
            try:
                timeline = build_timeline(prior, selected, analyst_assessment, latest)
            except TimelineSelectionChanged:
                raise WorkConflict("WORK_TIMELINE_SELECTION_CHANGED") from None
            except TimelineInvalid:
                raise WorkUnavailable("WORK_TIMELINE_INVALID") from None
            fields = {key: prior[key] for key in _EDITABLE}
            row = self._revision(context=prior["context"], fields=fields, actor=actor, reason=reason, prior=prior)
            row["investigation_timeline"] = timeline
            return row, True

        try:
            return self._commit(build)
        except OSError:
            raise WorkUnavailable("WORK_STORAGE_UNAVAILABLE") from None
