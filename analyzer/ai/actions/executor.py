"""Bounded local simulation/ticket previews; never a live action or signed nonce."""
import threading
from datetime import UTC, datetime
from typing import ClassVar

from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import (
    ActionApprovalRecord,
    ApprovalStatus,
    ExecutionMode,
    PolicyVerdict,
)


def approval_lifetime_valid(created_at, expires_at, *, now):
    """The approved 900-second ticket window, with no skew or inferred dates."""
    values = (created_at, expires_at, now)
    if any(type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None for value in values):
        return False
    try:
        return created_at <= now < expires_at and 0 < (expires_at - created_at).total_seconds() <= 900
    except (ValueError, TypeError, OverflowError):
        return False


class ActionExecutor:
    """Process replay guard plus optional authoritative store commit.

    A persist callback must atomically compare and consume its stored record.
    This process-local guard is not a distributed cryptographic nonce.
    """
    _lock = threading.RLock()
    _consumed: ClassVar[dict[str, datetime]] = {}

    def __init__(self, mode: ExecutionMode = ExecutionMode.DRY_RUN, *, clock=None):
        self.mode = mode
        self._clock = clock or (lambda: datetime.now(UTC))

    def execute_approved_action(self, record: ActionApprovalRecord, *, persist=None) -> tuple[bool, str]:
        try:
            with self._lock:
                now = self._clock()
                if (type(record) is not ActionApprovalRecord or not record._explicit_lifetime or
                        record._lifetime_binding != (record.created_at, record.expires_at) or
                        not approval_lifetime_valid(record.created_at, record.expires_at, now=now)):
                    return False, "APPROVAL_LIFETIME_INVALID"
                if record.authorization is not None:
                    return False, "AUTHENTICATED_APPROVAL_EXECUTION_NOT_ENABLED"
                if self.mode not in {ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY} or record.execution_mode != self.mode:
                    return False, "APPROVAL_EXECUTION_MODE_DENIED"
                if record.status != ApprovalStatus.APPROVED or record.executed_at is not None or record.execution_output is not None:
                    return False, "APPROVAL_ALREADY_USED_OR_NOT_APPROVED"
                if (record.reviewed_at is None or not record.reviewed_by or type(record.reviewed_at) is not datetime or
                        record.reviewed_at.tzinfo is None or record.reviewed_at.utcoffset() is None or
                        not record.created_at <= record.reviewed_at <= now):
                    return False, "APPROVAL_REVIEW_INVALID"
                action, policy = record.proposed_action, record.policy_validation
                if (record.incident_id != action.incident_id or not policy.is_valid or policy.verdict != PolicyVerdict.ALLOWED or
                        policy.target != action.target or not PolicyValidator.validate_proposal(action).is_valid):
                    return False, "APPROVAL_POLICY_OR_BINDING_DENIED"
                for identity, expires in tuple(self._consumed.items()):
                    if type(expires) is datetime and expires <= now:
                        del self._consumed[identity]
                if record.approval_id in self._consumed:
                    return False, "APPROVAL_ALREADY_CONSUMED"
                if len(self._consumed) >= 4096 or persist is not None and not callable(persist):
                    return False, "APPROVAL_EXECUTION_UNAVAILABLE"
                candidate = record.model_copy(deep=True)
                stamp = now.astimezone(UTC).isoformat()
                if self.mode == ExecutionMode.DRY_RUN:
                    output = (f"[DRY-RUN EXECUTION SIMULATION] {stamp}\n"
                        f"Action Type: {action.action_type.value}\nTarget: {action.target} (Direction: {action.direction.value})\n"
                        f"Generated Rule Syntax:\n  {action.rule_syntax_preview}\n"
                        f"Quarantine TTL proposal: {action.duration_minutes} minutes\n"
                        "Status: SIMULATED_ONLY; zero host modification; no authenticated human or live execution claimed")
                else:
                    output = (f"[LOCAL TICKET PREVIEW ONLY] {stamp}\nIncident Ref: {record.incident_id}\n"
                        f"Recommended Action: {action.action_type.value} on {action.target}\n"
                        f"Rule Preview: {action.rule_syntax_preview}\nNo external ticket was issued; zero host modification")
                candidate.status, candidate.executed_at, candidate.execution_output = ApprovalStatus.EXECUTED, now, output
                if persist is not None and persist(candidate) is False:
                    return False, "APPROVAL_PERSISTENCE_FAILED"
                # A successful authoritative callback is the commit point;
                # do not report false after its terminal state was persisted.
                if persist is None and not approval_lifetime_valid(record.created_at, record.expires_at, now=self._clock()):
                    return False, "APPROVAL_LIFETIME_INVALID"
                self._consumed[record.approval_id] = record.expires_at
                record.status, record.executed_at, record.execution_output = candidate.status, candidate.executed_at, candidate.execution_output
                return True, output
        except Exception:  # noqa: BLE001 - Policy/persistence diagnostics must not expose private action data.
            return False, "APPROVAL_EXECUTION_UNAVAILABLE"
