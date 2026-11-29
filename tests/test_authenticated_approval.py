"""Synthetic principal-bound local approvals; no JWT signature or live action.

The HTTP verifier is tested separately. These explicitly constructed principals
only exercise service authorization, the real JSON repository and nonce state.
"""
import hashlib
import json
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals import repository as repository_module
from analyzer.ai.approvals.authenticated import (
    ApprovalAuthorizationError,
    AuthenticatedApprovalService,
    policy_sha256,
    principal_sha256,
    proposal_sha256,
)
from analyzer.ai.approvals.repository import ApprovalRepository
from analyzer.ai.gateway.auth import AuthenticatedPrincipal
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import (
    ActionType,
    ApprovalStatus,
    ExecutionMode,
    PolicyVerdict,
    ProposedAction,
)

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)
REQUEST_ROLES = frozenset({"AI Requester"})
REVIEW_ROLES = frozenset({"Tier-2 Analyst", "SOC Manager"})


class Clock:
    def __init__(self):
        self.value = NOW

    def __call__(self):
        return self.value


def principal(*, reviewer=False, **changes):
    values = {
        "subject": "synthetic-reviewer" if reviewer else "synthetic-requester",
        "tenant_id": "synthetic-tenant",
        "issuer": "https://synthetic.invalid/issuer",
        "roles": frozenset({"Tier-2 Analyst"}) if reviewer else REQUEST_ROLES,
        "expires_at": int((NOW + timedelta(hours=1)).timestamp()),
    }
    return AuthenticatedPrincipal(**(values | changes))


def proposal():
    return ProposedAction(
        proposal_id="PROP-SYNTHETIC-JWT-001",
        incident_id="INC-SYNTHETIC-JWT-001",
        action_type=ActionType.BLOCK_IP,
        target="10.77.20.20",
        duration_minutes=15,
        rule_syntax_preview="nft add rule inet filter input ip saddr 10.77.20.20 counter drop",
        rationale="SYNTHETIC authorization fixture; no operating action is permitted",
    )


def service(path, clock, *, audit=None, **changes):
    action = proposal()
    settings = {
        "proposals": {action.proposal_id: action},
        "allow_request_roles": REQUEST_ROLES,
        "allow_review_roles": REVIEW_ROLES,
        "issuer": principal().issuer,
        "tenant_id": principal().tenant_id,
        "execution_mode": ExecutionMode.DRY_RUN,
        "audit": (lambda _event: True) if audit is None else audit,
        "clock": clock,
    }
    repository = ApprovalRepository(path, clock=clock)
    return AuthenticatedApprovalService(repository, **(settings | changes)), repository


def review(service_instance, created, *, reviewer=None, **changes):
    row = created["record"]
    arguments = {
        "nonce": created["nonce"],
        "decision": ApprovalStatus.APPROVED,
        "proposal_sha256": row.authorization.proposal_sha256,
        "policy_sha256": row.authorization.policy_sha256,
    }
    return service_instance.review(
        principal(reviewer=True) if reviewer is None else reviewer,
        row.approval_id,
        **(arguments | changes),
    )


def existing_bytes(path):
    return path.read_bytes() if path.exists() else None


def assert_error(call, expected="AUTHENTICATED_APPROVAL_DENIED"):
    with pytest.raises(ApprovalAuthorizationError) as caught:
        call()
    assert caught.value.reason_code == expected and str(caught.value) == expected
    assert caught.value.__context__ is None


@pytest.fixture
def local_service(tmp_path):
    clock = Clock()
    path = tmp_path / "authenticated.private.json"
    selected, repository = service(path, clock)
    assert selected.available and repository.available
    return selected, repository, clock, path


def test_catalog_create_get_and_review_keep_nonce_and_principals_digest_only(local_service):
    selected, repository, _, path = local_service
    catalogue = selected.list_proposals(principal())
    assert len(catalogue) == 1
    assert catalogue[0]["proposal_id"] == proposal().proposal_id
    assert catalogue[0]["proposal_sha256"] == proposal_sha256(proposal())
    assert catalogue[0]["policy_sha256"] == policy_sha256(PolicyValidator.validate_proposal(proposal()))
    assert catalogue[0]["execution_mode"] == "DRY_RUN"
    assert not path.exists()  # Listing never creates a ticket or consumes a nonce.
    created = selected.create(principal(), proposal().proposal_id)
    row, nonce = created["record"], created["nonce"]
    assert re.fullmatch("[a-f0-9]{64}", nonce)
    assert row.expires_at == NOW + timedelta(seconds=900)
    assert row.authorization.nonce_sha256 == hashlib.sha256(nonce.encode()).hexdigest()
    assert row.authorization.requester_principal_sha256 == principal_sha256(principal())
    assert row.authorization.nonce_consumed_at is None and row.status == ApprovalStatus.PENDING
    raw = path.read_bytes()
    assert nonce.encode() not in raw
    for identity in (principal().subject, principal().tenant_id, principal().issuer):
        assert identity.encode() not in raw
    snapshot = selected.get(principal(), row.approval_id)
    snapshot.status = ApprovalStatus.REJECTED
    assert selected.get(principal(reviewer=True), row.approval_id).status == ApprovalStatus.PENDING
    assert path.read_bytes() == raw
    approved = review(selected, created)
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.authorization.nonce_consumed_at == NOW
    assert approved.authorization.reviewer_principal_sha256 == principal_sha256(principal(reviewer=True))
    assert approved.reviewed_by == "principal-sha256:" + principal_sha256(principal(reviewer=True))
    assert approved.executed_at is None and approved.execution_output is None
    assert nonce.encode() not in path.read_bytes()
    assert repository.get(row.approval_id).status == ApprovalStatus.APPROVED


@pytest.mark.parametrize("changes", [
    {"issuer": "https://foreign-synthetic.invalid/issuer"},
    {"tenant_id": "foreign-synthetic-tenant"},
])
@pytest.mark.parametrize("operation", ["catalogue", "create"])
def test_foreign_catalogue_or_create_is_denied_before_ticket_or_nonce_creation(tmp_path, changes, operation):
    clock = Clock()
    path = tmp_path / "catalogue-scope.private.json"
    audit_events = []
    selected, repository = service(path, clock, audit=lambda row: audit_events.append(row))
    own = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    audit_events.clear()
    foreign = principal(**changes)  # Exact permitted requester role; wrong server-selected scope.
    call = (lambda: selected.list_proposals(foreign)) if operation == "catalogue" else (
        lambda: selected.create(foreign, proposal().proposal_id))
    assert_error(call)
    assert path.read_bytes() == prefix and audit_events == []
    assert selected.available and repository.available
    assert len(selected.list_proposals(principal())) == 1
    assert selected.get(principal(), own["record"].approval_id).status == ApprovalStatus.PENDING
    following = selected.create(principal(), proposal().proposal_id)
    assert following["record"].approval_id != own["record"].approval_id
    assert len(json.loads(path.read_bytes())) == 2 and len(audit_events) == 1


@pytest.mark.parametrize("field", ["issuer", "tenant_id"])
@pytest.mark.parametrize("missing", ["omitted", "null"])
def test_active_catalogue_requires_explicit_server_issuer_and_tenant(tmp_path, field, missing):
    path = tmp_path / "missing-catalogue-scope.private.json"
    clock = Clock()
    repository = ApprovalRepository(path, clock=clock)
    settings = {
        "proposals": {proposal().proposal_id: proposal()},
        "allow_request_roles": REQUEST_ROLES,
        "allow_review_roles": REVIEW_ROLES,
        "execution_mode": ExecutionMode.DRY_RUN,
        "issuer": principal().issuer,
        "tenant_id": principal().tenant_id,
        "audit": lambda _row: True,
        "clock": clock,
    }
    if missing == "omitted":
        del settings[field]
    else:
        settings[field] = None
    assert_error(lambda: AuthenticatedApprovalService(repository, **settings))
    assert not path.exists() and repository.available


@pytest.mark.parametrize("jwt_seconds", [30, 899, 900, 3600])
def test_ticket_expires_at_the_earlier_of_900_seconds_and_requester_jwt(local_service, jwt_seconds):
    selected, _, _, _ = local_service
    requester = principal(expires_at=int((NOW + timedelta(seconds=jwt_seconds)).timestamp()))
    created = selected.create(requester, proposal().proposal_id)
    assert created["record"].expires_at == NOW + timedelta(seconds=min(jwt_seconds, 900))
    assert created["record"].authorization.requester_expires_at == requester.expires_at


@pytest.mark.parametrize("jwt_seconds", [30, 900, 3600])
def test_review_at_exact_expiry_never_consumes_nonce_or_rewrites_state(local_service, jwt_seconds):
    selected, _, clock, path = local_service
    requester = principal(expires_at=int((NOW + timedelta(seconds=jwt_seconds)).timestamp()))
    created = selected.create(requester, proposal().proposal_id)
    prefix = path.read_bytes()
    clock.value = created["record"].expires_at
    assert_error(lambda: review(selected, created), "AUTHENTICATED_APPROVAL_EXPIRED")
    assert path.read_bytes() == prefix
    # An explicit read may record expiry; rejection itself did not mutate nonce.
    expired = selected.get(principal(reviewer=True), created["record"].approval_id)
    assert expired.status == ApprovalStatus.EXPIRED
    assert expired.authorization.nonce_consumed_at is None


def test_review_just_before_expiry_is_allowed_without_live_execution(local_service):
    selected, _, clock, _ = local_service
    created = selected.create(principal(), proposal().proposal_id)
    clock.value = NOW + timedelta(seconds=900, microseconds=-1)
    approved = review(selected, created)
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.reviewed_at == clock.value
    assert approved.executed_at is None and approved.execution_output is None


@pytest.mark.parametrize("changes", [
    {"subject": "synthetic-requester", "roles": frozenset({"SOC Manager"})},
    {"tenant_id": "other-synthetic-tenant"},
    {"issuer": "https://other-synthetic.invalid/issuer"},
    {"roles": REQUEST_ROLES},
    {"roles": frozenset({"tier-2 analyst"})},
])
def test_self_approval_and_wrong_tenant_issuer_or_exact_role_are_denied(local_service, changes):
    selected, _, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    assert_error(lambda: review(selected, created, reviewer=principal(reviewer=True, **changes)))
    assert path.read_bytes() == prefix
    assert selected.get(principal(), created["record"].approval_id).authorization.nonce_consumed_at is None


@pytest.mark.parametrize("changes", [
    {"subject": "other-requester"},
    {"tenant_id": "other-synthetic-tenant"},
    {"issuer": "https://other-synthetic.invalid/issuer"},
    {"roles": frozenset({"SOC_MANAGER"})},
])
def test_ticket_visibility_is_not_granted_by_guessing_an_id(local_service, changes):
    selected, _, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    assert_error(lambda: selected.get(principal(**changes), created["record"].approval_id))
    assert path.read_bytes() == prefix


@pytest.mark.parametrize("changes", [
    {"nonce": "0" * 64}, {"nonce": ""}, {"nonce": None},
    {"proposal_sha256": "0" * 64}, {"policy_sha256": "0" * 64},
    {"decision": "APPROVED"}, {"decision": ApprovalStatus.EXECUTED},
])
def test_wrong_nonce_proposal_or_policy_and_invalid_decision_preserve_pending_bytes(local_service, changes):
    selected, _, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    assert_error(lambda: review(selected, created, **changes))
    assert path.read_bytes() == prefix
    assert selected.get(principal(), created["record"].approval_id).status == ApprovalStatus.PENDING


@pytest.mark.parametrize("decision", [ApprovalStatus.APPROVED, ApprovalStatus.REJECTED])
def test_approved_or_rejected_nonce_is_terminal_and_remains_consumed_after_restart(local_service, decision):
    selected, _, clock, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    terminal = review(selected, created, decision=decision)
    prefix = path.read_bytes()
    assert terminal.status == decision and terminal.authorization.nonce_consumed_at == NOW
    reloaded, _ = service(path, clock)
    assert reloaded.get(principal(), terminal.approval_id).model_dump(mode="json") == terminal.model_dump(mode="json")
    assert path.read_bytes() == prefix
    assert_error(lambda: review(reloaded, created), "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED")
    assert_error(lambda: review(selected, created, decision=ApprovalStatus.REJECTED), "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED")
    assert path.read_bytes() == prefix


@pytest.mark.parametrize("policy_change", ["denied", "allowed-but-changed"])
def test_fresh_policy_denial_or_changed_policy_hash_cannot_consume_nonce(local_service, monkeypatch, policy_change):
    selected, _, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    previous = PolicyValidator.validate_proposal

    def changed(action):
        policy = previous(action)
        if policy_change == "denied":
            return policy.model_copy(update={"is_valid": False, "verdict": PolicyVerdict.DENIED_FAIL_CLOSED})
        return policy.model_copy(update={"violations": ["Synthetic current-policy revision"]})

    monkeypatch.setattr(PolicyValidator, "validate_proposal", changed)
    assert_error(lambda: review(selected, created))
    assert path.read_bytes() == prefix


@pytest.mark.parametrize("failure", ["false", "exception"])
@pytest.mark.parametrize("operation", ["create", "review"])
def test_audit_failure_keeps_record_and_nonce_bytes_identical(local_service, failure, operation):
    selected, repository, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    seen = []

    def audit(receipt):
        seen.append(receipt)
        if failure == "exception":
            raise OSError("SYNTHETIC_PRIVATE_CANARY")
        return False

    call = (lambda: selected.create(principal(), proposal().proposal_id, audit=audit)) if operation == "create" else (
        lambda: review(selected, created, audit=audit))
    assert_error(call, "AUTHENTICATED_APPROVAL_UNAVAILABLE")
    assert len(seen) == 1 and path.read_bytes() == prefix and repository.available
    assert created["nonce"] not in json.dumps(seen)
    assert "SYNTHETIC_PRIVATE_CANARY" not in json.dumps(seen)
    saved = repository.get(created["record"].approval_id)
    assert saved.status == ApprovalStatus.PENDING and saved.authorization.nonce_consumed_at is None


@pytest.mark.parametrize("boundary", ["requester-jwt", "reviewer-jwt", "ticket-ttl"])
def test_jwt_or_ticket_expiry_during_audit_is_rechecked_before_commit(local_service, boundary):
    selected, _, clock, path = local_service
    requester = principal(expires_at=int((NOW + timedelta(seconds=30 if boundary == "requester-jwt" else 3600)).timestamp()))
    created = selected.create(requester, proposal().proposal_id)
    reviewer = principal(reviewer=True, expires_at=int((NOW + timedelta(seconds=2 if boundary == "reviewer-jwt" else 3600)).timestamp()))
    prefix = path.read_bytes()
    seen = []

    def audit(receipt):
        seen.append(receipt)
        seconds = {"requester-jwt": 30, "reviewer-jwt": 2, "ticket-ttl": 900}[boundary]
        clock.value = NOW + timedelta(seconds=seconds)
        return True

    assert_error(lambda: review(selected, created, reviewer=reviewer, audit=audit))
    assert len(seen) == 1 and path.read_bytes() == prefix
    persisted = json.loads(prefix)[0]
    assert persisted["status"] == "PENDING" and persisted["authorization"]["nonce_consumed_at"] is None


def test_create_requester_jwt_expiring_during_audit_never_publishes_a_nonce(local_service):
    selected, _, clock, path = local_service
    requester = principal(expires_at=int((NOW + timedelta(seconds=2)).timestamp()))
    prefix = existing_bytes(path)

    def audit(_receipt):
        clock.value = NOW + timedelta(seconds=2)
        return True

    assert_error(lambda: selected.create(requester, proposal().proposal_id, audit=audit))
    assert existing_bytes(path) == prefix


def test_policy_changed_by_audit_callback_is_rechecked_before_nonce_commit(local_service, monkeypatch):
    selected, _, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    previous = PolicyValidator.validate_proposal

    def denied(action):
        return previous(action).model_copy(update={"is_valid": False, "verdict": PolicyVerdict.DENIED_FAIL_CLOSED})

    def audit(_receipt):
        monkeypatch.setattr(PolicyValidator, "validate_proposal", denied)
        return True

    assert_error(lambda: review(selected, created, audit=audit))
    assert path.read_bytes() == prefix


def test_failed_repository_replace_does_not_acknowledge_review_or_consume_nonce(local_service, monkeypatch):
    selected, repository, _, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()

    def failed_replace(*_args, **_kwargs):
        raise OSError("SYNTHETIC_PRIVATE_CANARY")

    monkeypatch.setattr(repository_module.os, "replace", failed_replace)
    with pytest.raises(ApprovalAuthorizationError) as caught:
        review(selected, created)
    assert str(caught.value) == "AUTHENTICATED_APPROVAL_UNAVAILABLE"
    assert path.read_bytes() == prefix and not repository.available
    persisted = json.loads(prefix)[0]
    assert persisted["status"] == "PENDING" and persisted["authorization"]["nonce_consumed_at"] is None


def test_legacy_repository_review_and_execution_cannot_bypass_principal_nonce_boundary(local_service, monkeypatch):
    selected, repository, clock, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    success, reason = repository.review_approval(created["record"].approval_id, ApprovalStatus.APPROVED)
    assert success is False and reason == "APPROVAL_AUTHENTICATED_REVIEW_REQUIRED"
    assert path.read_bytes() == prefix
    approved = review(selected, created)
    prefix = path.read_bytes()
    executor = ActionExecutor(clock=clock)

    def forbidden(*_args, **_kwargs):
        pytest.fail("AUTHENTICATED_REVIEW_IS_NOT_EXECUTION_PERMISSION")

    monkeypatch.setattr(executor, "execute_approved_action", forbidden)
    success, reason = repository.execute_approved(approved.approval_id, executor)
    assert success is False and reason == "APPROVAL_AUTHENTICATED_EXECUTION_REQUIRED"
    assert path.read_bytes() == prefix


def test_standalone_legacy_executor_cannot_promote_authenticated_review_into_execution(local_service):
    selected, _, clock, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    approved = review(selected, created)
    prefix = path.read_bytes()
    success, _reason = ActionExecutor(clock=clock).execute_approved_action(approved)
    assert success is False
    assert approved.status == ApprovalStatus.APPROVED
    assert approved.executed_at is None and approved.execution_output is None
    assert path.read_bytes() == prefix


def test_default_unconfigured_and_missing_audit_remain_unavailable(local_service):
    _, repository, clock, path = local_service
    disabled = AuthenticatedApprovalService(repository, clock=clock)
    assert disabled.available is False
    for call in (
        lambda: disabled.list_proposals(principal()),
        lambda: disabled.create(principal(), proposal().proposal_id),
        lambda: disabled.get(principal(), "53e172e9-36ec-402a-b73f-93fe6e8a691a"),
    ):
        assert_error(call, "AUTHENTICATED_APPROVAL_UNAVAILABLE")
    assert not path.exists()
    no_audit = AuthenticatedApprovalService(repository, proposals={proposal().proposal_id: proposal()},
        allow_request_roles=REQUEST_ROLES, allow_review_roles=REVIEW_ROLES,
        issuer=principal().issuer, tenant_id=principal().tenant_id,
        execution_mode=ExecutionMode.DRY_RUN, clock=clock)
    assert_error(lambda: no_audit.create(principal(), proposal().proposal_id), "AUTHENTICATED_APPROVAL_UNAVAILABLE")
    assert not path.exists()


@pytest.mark.parametrize("mode", [ExecutionMode.LIVE, ExecutionMode.MOCK, "DRY_RUN", None])
def test_only_explicit_typed_safe_modes_can_be_configured(tmp_path, mode):
    path = tmp_path / "mode.private.json"
    with pytest.raises(ApprovalAuthorizationError):
        service(path, Clock(), execution_mode=mode)
    assert not path.exists()


def test_pending_nonce_survives_restart_without_raw_nonce_being_reconstructed(local_service):
    selected, _, clock, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    prefix = path.read_bytes()
    reloaded, _ = service(path, clock)
    restored = reloaded.get(principal(), created["record"].approval_id)
    assert restored.model_dump(mode="json") == created["record"].model_dump(mode="json")
    assert path.read_bytes() == prefix and created["nonce"].encode() not in prefix
    approved = review(reloaded, created)
    assert approved.status == ApprovalStatus.APPROVED
    assert_error(lambda: review(selected, created), "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED")


def test_two_repository_instances_racing_the_same_nonce_have_one_commit(local_service):
    selected, _, clock, path = local_service
    created = selected.create(principal(), proposal().proposal_id)
    other, _ = service(path, clock)
    barrier = threading.Barrier(2)
    audit_events = []
    audit_lock = threading.Lock()

    def audit(receipt):
        with audit_lock:
            audit_events.append(receipt)
        return True

    def attempt(instance):
        barrier.wait(timeout=10)
        try:
            return "COMMITTED", review(instance, created, audit=audit).status
        except ApprovalAuthorizationError as error:
            return "DENIED", error.reason_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(attempt, instance) for instance in (selected, other)]
        results = [future.result(timeout=20) for future in futures]
    assert results.count(("COMMITTED", ApprovalStatus.APPROVED)) == 1
    assert sum(kind == "DENIED" for kind, _ in results) == 1
    assert len(audit_events) == 1
    authoritative = ApprovalRepository(path, clock=clock)
    saved = authoritative.get(created["record"].approval_id)
    assert saved.status == ApprovalStatus.APPROVED and saved.authorization.nonce_consumed_at == NOW
    prefix = path.read_bytes()
    reloaded, _ = service(path, clock)
    assert_error(lambda: review(reloaded, created), "AUTHENTICATED_APPROVAL_ALREADY_REVIEWED")
    assert path.read_bytes() == prefix
