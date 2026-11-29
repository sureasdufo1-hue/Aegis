"""Explicitly configured local JWT-principal approvals; no live execution.

The caller must verify the JWT signature and the session-token/nonce HMAC at
the HTTP boundary. A Python principal is not proof of that verification.
Nonce consumption is serialized by the existing local repository transaction,
not by Redis or a distributed exactly-once service. Audit callbacks receive
digests only and must fail by raising or returning False.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from analyzer.ai.actions.executor import approval_lifetime_valid
from analyzer.ai.approvals.repository import (
    MAX_APPROVAL_RECORDS,
    ApprovalRepository,
    ApprovalRepositoryError,
)
from analyzer.ai.gateway.auth import AuthenticatedPrincipal, GatewayAuthenticationError
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import (
    ActionApprovalRecord,
    ApprovalAuthorization,
    ApprovalStatus,
    ExecutionMode,
    PolicyVerdict,
    ProposedAction,
)

_SHA = re.compile(r"[a-f0-9]{64}\Z")
_CODES = frozenset({"AUTHENTICATED_APPROVAL_DENIED", "AUTHENTICATED_APPROVAL_UNAVAILABLE",
                    "AUTHENTICATED_APPROVAL_EXPIRED", "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED"})


class ApprovalAuthorizationError(ValueError):
    def __init__(self, reason_code="AUTHENTICATED_APPROVAL_DENIED"):
        self.reason_code = reason_code if reason_code in _CODES else "AUTHENTICATED_APPROVAL_DENIED"
        super().__init__(self.reason_code)


def _need(value):
    if not value:
        raise ApprovalAuthorizationError()


def _canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _text_digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def principal_sha256(principal):
    """Exact verified principal, including roles and JWT expiration, not a JWT."""
    _need(type(principal) is AuthenticatedPrincipal)
    try:
        principal.__post_init__()
    except GatewayAuthenticationError:
        raise ApprovalAuthorizationError() from None
    return _digest({"issuer": principal.issuer, "subject": principal.subject,
                    "tenant_id": principal.tenant_id, "roles": sorted(principal.roles),
                    "expires_at": principal.expires_at})


def proposal_sha256(proposal):
    _need(type(proposal) is ProposedAction)
    return _digest(proposal.model_dump(mode="json"))


def policy_sha256(policy):
    # validated_at is an observation time, not a policy decision or permission.
    return _digest(policy.model_dump(mode="json", exclude={"validated_at"}))


def _roles(value):
    return (type(value) is frozenset and 0 < len(value) <= 16 and all(
        type(part) is str and 0 < len(part) <= 80 and part == part.strip() and part.isprintable()
        for part in value))


class AuthenticatedApprovalService:
    """Server-selected immutable proposal catalogue, roles and safe mode.

    None configuration is disabled. Authentication is issuer/tenant/subject
    based: changing the requester's roles never makes self-approval possible.
    Review only changes local proposal status; it never dispatches an action.
    """

    def __init__(self, repository, *, proposals=None, allow_request_roles=None,
                 allow_review_roles=None, execution_mode=None, issuer=None, tenant_id=None, audit=None, clock=None):
        _need(type(repository) is ApprovalRepository)
        self._repository = repository
        self._clock = clock or repository._clock
        self._audit = audit
        self._lock = threading.RLock()
        self._last_now = None
        self._proposals = {}
        self._request_roles, self._review_roles = frozenset(), frozenset()
        self._mode = None
        self._issuer, self._tenant_id = None, None
        self._configured = False
        if all(value is None for value in (proposals, allow_request_roles, allow_review_roles, execution_mode, issuer, tenant_id)):
            return
        _need(type(repository) is ApprovalRepository and isinstance(proposals, Mapping) and
              0 < len(proposals) <= 128 and _roles(allow_request_roles) and _roles(allow_review_roles) and
              type(execution_mode) is ExecutionMode and
              execution_mode in {ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY} and
              type(issuer) is str and 0 < len(issuer) <= 256 and issuer == issuer.strip() and issuer.isprintable() and
              type(tenant_id) is str and 0 < len(tenant_id) <= 128 and tenant_id == tenant_id.strip() and tenant_id.isprintable() and
              (audit is None or callable(audit)))
        for identity, action in proposals.items():
            _need(type(identity) is str and 0 < len(identity) <= 80 and identity.isprintable() and
                  identity == identity.strip() and type(action) is ProposedAction and identity == action.proposal_id)
            frozen = ProposedAction.model_validate(action.model_dump(mode="json"))
            policy = PolicyValidator.validate_proposal(frozen)
            _need(policy.is_valid and policy.verdict == PolicyVerdict.ALLOWED and policy.target == frozen.target)
            self._proposals[identity] = (frozen, proposal_sha256(frozen), policy_sha256(policy))
        self._request_roles, self._review_roles = allow_request_roles, allow_review_roles
        self._issuer, self._tenant_id = issuer, tenant_id
        self._mode, self._configured = execution_mode, True

    @property
    def available(self):
        return self._configured and self._repository.available

    def _now(self):
        value = self._clock()
        _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() is not None)
        value = value.astimezone(UTC)
        _need(self._last_now is None or value >= self._last_now)
        self._last_now = value
        return value

    def _principal(self, principal, roles, now):
        digest = principal_sha256(principal)
        _need(principal.issuer == self._issuer and principal.tenant_id == self._tenant_id and
              principal.expires_at > now.timestamp() and bool(principal.roles & roles))
        return digest

    def _configured_now(self):
        if not self.available:
            raise ApprovalAuthorizationError("AUTHENTICATED_APPROVAL_UNAVAILABLE")
        return self._now()

    @staticmethod
    def _event(record, decision):
        authorization = record.authorization
        return {"ticket_id": record.approval_id, "decision": decision,
                "proposal_sha256": authorization.proposal_sha256,
                "policy_sha256": authorization.policy_sha256,
                "requester_principal_sha256": authorization.requester_principal_sha256,
                "reviewer_principal_sha256": authorization.reviewer_principal_sha256,
                "nonce_consumed": authorization.nonce_consumed_at is not None}

    def _callback(self, override):
        callback = self._audit if override is None else override
        if not callable(callback):
            raise ApprovalAuthorizationError("AUTHENTICATED_APPROVAL_UNAVAILABLE")
        return callback

    @staticmethod
    def _audit_call(callback, event):
        try:
            result = callback(event)
            return result is None or result is True
        except Exception:  # noqa: BLE001 - Audit exceptions must never expose token/action/private paths.
            return False

    def _run(self, operation):
        try:
            result, error = self._repository._transaction(operation)
        except ApprovalRepositoryError:
            raise ApprovalAuthorizationError("AUTHENTICATED_APPROVAL_UNAVAILABLE") from None
        if error is not None:
            raise ApprovalAuthorizationError(error)
        return result

    def _catalogue_policy(self, action):
        item = self._proposals.get(action.proposal_id)
        _need(item is not None and proposal_sha256(action) == item[1])
        policy = PolicyValidator.validate_proposal(item[0])
        _need(policy.is_valid and policy.verdict == PolicyVerdict.ALLOWED and
              policy.target == item[0].target and policy_sha256(policy) == item[2])
        return item, policy

    def list_proposals(self, principal):
        with self._lock:
            now = self._configured_now()
            self._principal(principal, self._request_roles | self._review_roles, now)
            rows = []
            for action, digest, policy_digest in self._proposals.values():
                self._catalogue_policy(action)
                rows.append({**action.model_dump(mode="json"), "proposal_sha256": digest,
                             "policy_sha256": policy_digest, "execution_mode": self._mode.value})
            return rows

    def create(self, principal, proposal_id, *, audit=None):
        with self._lock:
            now = self._configured_now()
            requester = self._principal(principal, self._request_roles, now)
            _need(type(proposal_id) is str and proposal_id in self._proposals)
            callback = self._callback(audit)
            action, action_hash, policy_hash = self._proposals[proposal_id]
            def create(records, originals, _repository_now):
                try:
                    current = self._now()
                    _need(self._principal(principal, self._request_roles, current) == requester and
                          len(records) < MAX_APPROVAL_RECORDS)
                    _, policy = self._catalogue_policy(action)
                    nonce = secrets.token_hex(32)
                    record = ActionApprovalRecord(approval_id=str(uuid.uuid4()), incident_id=action.incident_id,
                        proposed_action=action.model_copy(deep=True), policy_validation=policy,
                        execution_mode=self._mode, created_at=current,
                        expires_at=min(current + timedelta(seconds=900), datetime.fromtimestamp(principal.expires_at, UTC)),
                        authorization=ApprovalAuthorization(issuer_sha256=_text_digest(principal.issuer),
                            tenant_sha256=_text_digest(principal.tenant_id),
                            requester_subject_sha256=_text_digest(principal.subject),
                            requester_principal_sha256=requester, requester_expires_at=principal.expires_at,
                            proposal_sha256=action_hash, policy_sha256=policy_hash, nonce_sha256=_text_digest(nonce)))
                    if not self._audit_call(callback, self._event(record, ApprovalStatus.PENDING.value)):
                        return (None, "AUTHENTICATED_APPROVAL_UNAVAILABLE"), False
                    current = self._now()
                    _need(self._principal(principal, self._request_roles, current) == requester and
                          approval_lifetime_valid(record.created_at, record.expires_at, now=current))
                    self._catalogue_policy(action)
                    records[record.approval_id] = record
                    originals[record.approval_id] = record.model_dump(mode="json")
                    return ({"record": record.model_copy(deep=True), "nonce": nonce}, None), True
                except ApprovalAuthorizationError:
                    return (None, "AUTHENTICATED_APPROVAL_DENIED"), False
            return self._run(create)

    def _visible(self, principal, record, now):
        digest = self._principal(principal, self._request_roles | self._review_roles, now)
        authorization = record.authorization
        _need(type(authorization) is ApprovalAuthorization and
              hmac.compare_digest(authorization.issuer_sha256, _text_digest(principal.issuer)) and
              hmac.compare_digest(authorization.tenant_sha256, _text_digest(principal.tenant_id)))
        _need(bool(principal.roles & self._review_roles) or
              hmac.compare_digest(authorization.requester_subject_sha256, _text_digest(principal.subject)))
        return digest

    def get(self, principal, approval_id):
        with self._lock:
            self._configured_now()
            _need(type(approval_id) is str and len(approval_id) == 36)
            def selected(records, originals, _repository_now):
                try:
                    record = records.get(approval_id)
                    _need(record is not None)
                    now = self._now()
                    self._visible(principal, record, now)
                    changed = self._repository._expire(record, now)
                    if changed:
                        originals[approval_id] = record.model_dump(mode="json")
                    return (record.model_copy(deep=True), None), changed
                except ApprovalAuthorizationError:
                    return (None, "AUTHENTICATED_APPROVAL_DENIED"), False
            return self._run(selected)

    def review(self, principal, approval_id, *, nonce, decision, proposal_sha256, policy_sha256, audit=None):
        with self._lock:
            now = self._configured_now()
            reviewer = self._principal(principal, self._review_roles, now)
            _need(type(approval_id) is str and len(approval_id) == 36 and
                  type(nonce) is str and _SHA.fullmatch(nonce) is not None and
                  type(proposal_sha256) is str and _SHA.fullmatch(proposal_sha256) is not None and
                  type(policy_sha256) is str and _SHA.fullmatch(policy_sha256) is not None and
                  type(decision) is ApprovalStatus and decision in {ApprovalStatus.APPROVED, ApprovalStatus.REJECTED})
            callback = self._callback(audit)
            def review(records, originals, _repository_now):
                try:
                    record = records.get(approval_id)
                    _need(record is not None)
                    current = self._now()
                    _need(self._visible(principal, record, current) == reviewer and bool(principal.roles & self._review_roles))
                    binding = record.authorization
                    _need(not hmac.compare_digest(binding.requester_subject_sha256, _text_digest(principal.subject)) and
                          hmac.compare_digest(binding.nonce_sha256, _text_digest(nonce)) and
                          hmac.compare_digest(binding.proposal_sha256, proposal_sha256) and
                          hmac.compare_digest(binding.policy_sha256, policy_sha256))
                    item, _ = self._catalogue_policy(record.proposed_action)
                    _need(item[1] == binding.proposal_sha256 and item[2] == binding.policy_sha256 and
                          policy_sha256_of(record.policy_validation) == binding.policy_sha256 and
                          record.execution_mode == self._mode and record.incident_id == record.proposed_action.incident_id and
                          record.expires_at is not None and record.expires_at.timestamp() <= binding.requester_expires_at)
                    if (not approval_lifetime_valid(record.created_at, record.expires_at, now=current) or
                            current.timestamp() >= binding.requester_expires_at):
                        return (None, "AUTHENTICATED_APPROVAL_EXPIRED"), False
                    if record.status != ApprovalStatus.PENDING or binding.nonce_consumed_at is not None:
                        return (None, "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED"), False
                    candidate = record.model_copy(deep=True)
                    candidate.status, candidate.reviewed_at = decision, current
                    candidate.reviewed_by = "principal-sha256:" + reviewer
                    candidate.review_notes = "Verified JWT principal local proposal review; no live execution or human identity attestation"
                    candidate.authorization = ApprovalAuthorization.model_validate({
                        **binding.model_dump(), "nonce_consumed_at": current, "reviewer_principal_sha256": reviewer})
                    if not self._audit_call(callback, self._event(candidate, decision.value)):
                        return (None, "AUTHENTICATED_APPROVAL_UNAVAILABLE"), False
                    current = self._now()
                    _need(self._principal(principal, self._review_roles, current) == reviewer and
                          approval_lifetime_valid(record.created_at, record.expires_at, now=current) and
                          current.timestamp() < binding.requester_expires_at and
                          record.status == ApprovalStatus.PENDING and binding.nonce_consumed_at is None and
                          hmac.compare_digest(binding.nonce_sha256, _text_digest(nonce)))
                    self._catalogue_policy(record.proposed_action)
                    records[approval_id] = candidate
                    originals[approval_id] = candidate.model_dump(mode="json")
                    return (candidate.model_copy(deep=True), None), True
                except ApprovalAuthorizationError:
                    return (None, "AUTHENTICATED_APPROVAL_DENIED"), False
            return self._run(review)


# Avoid shadowing the public review keyword while using the same canonical scope.
policy_sha256_of = policy_sha256
