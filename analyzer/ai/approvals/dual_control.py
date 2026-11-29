"""Local two-reviewer records with bounded, durable simulation lifecycles.

Reviewer labels and SHA digests are not authenticated human signatures. This
module neither issues JWT approval capabilities nor implements Redis nonces,
live firewall execution, a ticketing integration or a SIEM audit stream.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from analyzer.ai.actions.executor import ActionExecutor, approval_lifetime_valid
from analyzer.ai.approvals.repository import (
    approval_state_lock,
    commit_approval_state,
    read_approval_state,
)
from analyzer.ai.schemas.actions import (
    ActionApprovalRecord,
    ApprovalStatus,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)


class UserRole(StrEnum):
    L1_ANALYST = "L1_ANALYST"
    L2_ANALYST = "L2_ANALYST"
    L3_LEAD = "L3_LEAD"
    SOC_MANAGER = "SOC_MANAGER"
    DEVSECOPS_ADMIN = "DEVSECOPS_ADMIN"


class DualApprovalStatus(StrEnum):
    PENDING_FIRST = "PENDING_FIRST"
    PENDING_SECOND = "PENDING_SECOND"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"


class DualControlUnavailable(ValueError):
    def __init__(self):
        super().__init__("DUAL_CONTROL_UNAVAILABLE")


def _need(value):
    if not value:
        raise DualControlUnavailable()


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result)
        result[key] = value
    return result


class ApprovalSignature(BaseModel):
    """Self-reported reviewer annotation; checksum integrity is not authentication."""
    model_config = ConfigDict(extra="forbid")
    approver_id: str = Field(min_length=1, max_length=128)
    role: UserRole
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    comment: str = Field(max_length=2048)
    nonce: str = Field(default_factory=lambda: secrets.token_hex(32))
    digest: str = Field(default="", description="Local checksum, not a digital signature")

    def checksum(self):
        payload = f"{self.approver_id}:{self.role.value}:{self.timestamp.isoformat()}:{self.nonce}:{self.comment}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def model_post_init(self, __context, /):
        if not self.digest:
            self.digest = self.checksum()


class DualControlRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: str
    incident_id: str
    proposed_action: ProposedAction
    policy_validation: PolicyValidationResult
    status: DualApprovalStatus = DualApprovalStatus.PENDING_FIRST
    execution_mode: ExecutionMode = ExecutionMode.DRY_RUN
    first_approval: ApprovalSignature | None = None
    second_approval: ApprovalSignature | None = None
    rejection_reason: str | None = None
    rejected_by: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    expires_at: datetime
    executed_at: datetime | None = None
    execution_output: str | None = None


class DualControlManager:
    FIRST_APPROVER_ROLES = frozenset({UserRole.L2_ANALYST, UserRole.L3_LEAD, UserRole.SOC_MANAGER})
    SECOND_APPROVER_ROLES = frozenset({UserRole.L3_LEAD, UserRole.SOC_MANAGER, UserRole.DEVSECOPS_ADMIN})
    ACTIVE = frozenset({DualApprovalStatus.PENDING_FIRST, DualApprovalStatus.PENDING_SECOND, DualApprovalStatus.APPROVED})

    def __init__(self, storage_path: Path | None = None, ttl_minutes: int = 15, *, clock=None):
        if type(ttl_minutes) is not int or not 1 <= ttl_minutes <= 15:
            raise DualControlUnavailable()
        self.storage_path = storage_path or Path("logs/dual_approvals_store.json")
        self.ttl_minutes = ttl_minutes
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.RLock()
        self._records: dict[str, DualControlRecord] = {}
        self._original_rows = {}
        self._raw = None
        self.available = True
        self._last_now = None
        self._load()

    def _now(self):
        now = self._clock()
        _need(type(now) is datetime and now.tzinfo is not None and now.utcoffset() is not None)
        now = now.astimezone(UTC)
        _need(self._last_now is None or now >= self._last_now)
        self._last_now = now
        return now

    def _load(self):
        # An optional damaged store disables this feature, not Core imports.
        try:
            with self._lock, approval_state_lock(self.storage_path, create=True):
                raw = read_approval_state(self.storage_path)
                rows = [] if raw is None else json.loads(raw, object_pairs_hook=_pairs)
                _need(type(rows) is list and len(rows) <= 1024)
                parsed = {}
                for item in rows:
                    rec = DualControlRecord.model_validate(item)
                    _need(rec.request_id not in parsed)
                    parsed[rec.request_id] = rec
                self._records, self._raw = parsed, raw
                self._original_rows = {item["request_id"]: item for item in rows}
        except Exception:  # noqa: BLE001 - Optional local data failures never expose private content.
            self.available = False

    @contextmanager
    def _operation(self):
        try:
            with self._lock, approval_state_lock(self.storage_path, create=True):
                _need(self.available and read_approval_state(self.storage_path) == self._raw)
                yield
        except Exception:  # noqa: BLE001 - Storage paths and malformed records are not error messages.
            self.available = False
            raise DualControlUnavailable() from None

    def _save(self):
        payload = json.dumps(list(self._original_rows.values()),
                             indent=2, ensure_ascii=True, allow_nan=False).encode("utf-8")
        commit_approval_state(self.storage_path, self._raw, payload)
        self._raw = payload

    def _replace(self, candidate):
        prior = self._records.get(candidate.request_id)
        prior_row = self._original_rows.get(candidate.request_id)
        self._records[candidate.request_id] = candidate
        self._original_rows[candidate.request_id] = candidate.model_dump(mode="json")
        try:
            self._save()
        except Exception:  # noqa: BLE001 - Do not manufacture success after a failed/uncertain commit.
            if prior is None:
                self._records.pop(candidate.request_id, None)
                self._original_rows.pop(candidate.request_id, None)
            else:
                self._records[candidate.request_id] = prior
                self._original_rows[candidate.request_id] = prior_row
            self.available = False
            raise DualControlUnavailable() from None
        return candidate.model_copy(deep=True)

    def _get(self, request_id):
        rec = self._records.get(request_id)
        now = self._now()
        # Preserve legacy invalid/overlong lifetime bytes; they are read-only
        # history, never a renewed or executable 900-second approval.
        known_window = (rec is not None and rec.created_at.tzinfo is not None
            and rec.created_at.utcoffset() is not None and rec.expires_at.tzinfo is not None
            and rec.expires_at.utcoffset() is not None
            and 0 < (rec.expires_at - rec.created_at).total_seconds() <= 900)
        if known_window and rec.status in self.ACTIVE and rec.created_at <= now and now >= rec.expires_at:
            candidate = rec.model_copy(deep=True)
            candidate.status = DualApprovalStatus.EXPIRED
            self._replace(candidate)
            rec = self._records[request_id]
        return rec

    @staticmethod
    def _policy(rec):
        return (rec.policy_validation.is_valid is True and rec.policy_validation.verdict == PolicyVerdict.ALLOWED
                and rec.policy_validation.target == rec.proposed_action.target
                and rec.incident_id == rec.proposed_action.incident_id)

    @staticmethod
    def _signature(signature, rec, now):
        return (type(signature) is ApprovalSignature and signature.digest == signature.checksum()
                and type(signature.timestamp) is datetime and signature.timestamp.tzinfo is not None
                and signature.timestamp.utcoffset() is not None
                and rec.created_at <= signature.timestamp <= now < rec.expires_at)

    def create_request(self, incident_id, proposed_action, policy_result):
        with self._operation():
            _need(len(self._records) < 1024)
            now = self._now()
            # Existing identifiers remain readable; new tickets use the approved UUIDv4 form.
            identity = str(uuid.uuid4())
            record = DualControlRecord(request_id=identity, incident_id=incident_id,
                proposed_action=proposed_action.model_copy(deep=True), policy_validation=policy_result.model_copy(deep=True),
                created_at=now, expires_at=now + timedelta(minutes=self.ttl_minutes))
            return self._replace(record)

    def get(self, request_id):
        with self._operation():
            rec = self._get(request_id)
            return None if rec is None else rec.model_copy(deep=True)

    def list_all(self, status=None):
        with self._operation():
            for request_id in tuple(self._records):
                self._get(request_id)
            rows = [r.model_copy(deep=True) for r in self._records.values() if status is None or r.status == status]
            return sorted(rows, key=lambda x: x.created_at, reverse=True)

    def first_approve(self, request_id, approver_id, role, comment="First local review annotation"):
        try:
            with self._operation():
                rec = self._get(request_id)
                if rec is None or rec.status != DualApprovalStatus.PENDING_FIRST:
                    return False, "DUAL_FIRST_APPROVAL_STATE_DENIED"
                if (role not in self.FIRST_APPROVER_ROLES or not self._policy(rec)
                        or not approval_lifetime_valid(rec.created_at, rec.expires_at, now=self._now())):
                    return False, "DUAL_FIRST_APPROVAL_POLICY_OR_ROLE_DENIED"
                candidate = rec.model_copy(deep=True)
                candidate.first_approval = ApprovalSignature(approver_id=approver_id, role=role,
                    timestamp=self._now(), comment=comment)
                candidate.status = DualApprovalStatus.PENDING_SECOND
                self._replace(candidate)
                current = self._get(request_id)
                return (True, current.model_copy(deep=True)) if current.status == candidate.status else (False, "DUAL_APPROVAL_EXPIRED")
        except DualControlUnavailable:
            return False, "DUAL_CONTROL_UNAVAILABLE"

    def second_approve(self, request_id, approver_id, role, comment="Second local review annotation"):
        try:
            with self._operation():
                rec = self._get(request_id)
                if rec is None or rec.status != DualApprovalStatus.PENDING_SECOND:
                    return False, "DUAL_SECOND_APPROVAL_STATE_DENIED"
                if (not approval_lifetime_valid(rec.created_at, rec.expires_at, now=self._now())
                        or not self._signature(rec.first_approval, rec, self._now()) or not self._policy(rec)):
                    return False, "DUAL_SECOND_APPROVAL_POLICY_DENIED"
                if approver_id == rec.first_approval.approver_id:
                    return False, "Two-person rule requires distinct first and second approvers"
                if role not in self.SECOND_APPROVER_ROLES:
                    return False, "Role is not authorized for second approval"
                candidate = rec.model_copy(deep=True)
                candidate.second_approval = ApprovalSignature(approver_id=approver_id, role=role,
                    timestamp=self._now(), comment=comment)
                candidate.status = DualApprovalStatus.APPROVED
                self._replace(candidate)
                current = self._get(request_id)
                return (True, current.model_copy(deep=True)) if current.status == candidate.status else (False, "DUAL_APPROVAL_EXPIRED")
        except DualControlUnavailable:
            return False, "DUAL_CONTROL_UNAVAILABLE"

    def reject(self, request_id, rejecter_id, role, reason):
        try:
            with self._operation():
                rec = self._get(request_id)
                if rec is None or rec.status not in {DualApprovalStatus.PENDING_FIRST, DualApprovalStatus.PENDING_SECOND}:
                    return False, "DUAL_REJECTION_STATE_DENIED"
                _need(type(role) is UserRole and type(rejecter_id) is str and 0 < len(rejecter_id) <= 128
                      and type(reason) is str and len(reason) <= 2048)
                candidate = rec.model_copy(deep=True)
                candidate.status = DualApprovalStatus.REJECTED
                candidate.rejected_by, candidate.rejection_reason = f"{rejecter_id} ({role.value})", reason
                return True, self._replace(candidate)
        except DualControlUnavailable:
            return False, "DUAL_CONTROL_UNAVAILABLE"

    def execute_approved(self, request_id, executor):
        try:
            with self._operation():
                rec = self._get(request_id)
                if rec is None or rec.status != DualApprovalStatus.APPROVED:
                    return False, "DUAL_EXECUTION_STATE_DENIED"
                now = self._now()
                if (not isinstance(executor, ActionExecutor) or rec.execution_mode not in
                        {ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY} or executor.mode != rec.execution_mode
                        or not approval_lifetime_valid(rec.created_at, rec.expires_at, now=now)
                        or not self._policy(rec) or not self._signature(rec.first_approval, rec, now)
                        or not self._signature(rec.second_approval, rec, now)
                        or rec.first_approval.approver_id == rec.second_approval.approver_id
                        or rec.first_approval.role not in self.FIRST_APPROVER_ROLES
                        or rec.second_approval.role not in self.SECOND_APPROVER_ROLES):
                    return False, "DUAL_EXECUTION_AUTHORITY_OR_MODE_DENIED"
                execution = ActionApprovalRecord(approval_id=rec.request_id, incident_id=rec.incident_id,
                    proposed_action=rec.proposed_action.model_copy(deep=True), policy_validation=rec.policy_validation.model_copy(deep=True),
                    status=ApprovalStatus.APPROVED, execution_mode=rec.execution_mode,
                    created_at=rec.created_at, expires_at=rec.expires_at, reviewed_by=rec.second_approval.approver_id,
                    reviewed_at=rec.second_approval.timestamp)

                committed = False

                def persist(result):
                    nonlocal committed
                    _need(approval_lifetime_valid(rec.created_at, rec.expires_at, now=self._now()))
                    terminal = rec.model_copy(deep=True)
                    terminal.status = DualApprovalStatus.EXECUTED
                    terminal.executed_at = result.executed_at
                    terminal.execution_output = ("[LOCAL DUAL-CONTROL SIMULATION ONLY]\n"
                        f"First Approver: {rec.first_approval.approver_id}\n"
                        f"Second Approver: {rec.second_approval.approver_id}\n" + result.execution_output)
                    self._replace(terminal)
                    committed = True
                    return True

                ok, output = executor.execute_approved_action(execution, persist=persist)
                if not ok:
                    return False, output
                terminal = self._records[request_id]
                if (not committed or terminal.status != DualApprovalStatus.EXECUTED
                        or type(terminal.execution_output) is not str or not terminal.execution_output
                        or terminal.executed_at is None):
                    return False, "DUAL_EXECUTION_COMMIT_NOT_VERIFIED"
                return True, terminal.execution_output
        except DualControlUnavailable:
            return False, "DUAL_CONTROL_UNAVAILABLE"
