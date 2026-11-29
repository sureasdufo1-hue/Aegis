"""Synthetic local dual-approval lifecycle; no JWT, firewall or host execution.

Approver IDs/roles are local assertions in these fixtures, not authenticated
human approvals. The provided executor is exercised only in DRY_RUN mode.
"""
import json
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals.dual_control import (
    DualApprovalStatus,
    DualControlManager,
    DualControlUnavailable,
    UserRole,
)
from analyzer.ai.schemas.actions import (
    ActionType,
    ApprovalStatus,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)


class Clock:
    def __init__(self):
        self.value = NOW

    def __call__(self):
        return self.value


def proposal():
    action = ProposedAction(proposal_id="PROP-SYNTHETIC-DUAL-001", incident_id="INC-SYNTHETIC-DUAL-001",
        action_type=ActionType.BLOCK_IP, target="10.77.20.20", duration_minutes=15,
        rule_syntax_preview="nft add rule inet filter input ip saddr 10.77.20.20 counter drop",
        rationale="SYNTHETIC lifecycle fixture; no operating approval or network change")
    policy = PolicyValidationResult(is_valid=True, verdict=PolicyVerdict.ALLOWED,
        target=action.target, validated_at=NOW)
    return action, policy


def create(manager):
    action, policy = proposal()
    return manager.create_request(action.incident_id, action, policy)


def approve(manager, request_id):
    first, _ = manager.first_approve(request_id, "synthetic-l2", UserRole.L2_ANALYST,
        "Local fixture first review; not JWT attestation")
    assert first is True
    second, _ = manager.second_approve(request_id, "synthetic-lead", UserRole.L3_LEAD,
        "Local fixture second review; no operating authority")
    assert second is True
    return manager.get(request_id)


def records(manager):
    # Failure injection inspects the in-memory transaction before any public
    # read, which must fail closed after the sink becomes unavailable.
    return {key: value.model_dump(mode="json") for key, value in manager._records.items()}


def existing_bytes(path):
    return path.read_bytes() if path.exists() else None


@pytest.fixture
def local_manager(tmp_path):
    clock = Clock()
    path = tmp_path / "dual.private.json"
    manager = DualControlManager(storage_path=path, clock=clock)
    assert manager.available is True
    return manager, clock, path


def test_default_ttl_is_exactly_900_seconds_and_pending_expiry_is_inclusive(local_manager):
    manager, clock, _ = local_manager
    row = create(manager)
    assert row.created_at == NOW and row.expires_at == NOW + timedelta(seconds=900)
    clock.value = NOW + timedelta(seconds=900, microseconds=-1)
    assert manager.get(row.request_id).status == DualApprovalStatus.PENDING_FIRST
    clock.value = NOW + timedelta(seconds=900)
    assert manager.get(row.request_id).status == DualApprovalStatus.EXPIRED
    ok, _ = manager.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)
    assert ok is False


@pytest.mark.parametrize("approved", [False, True])
def test_legacy_sixty_minute_records_remain_byte_identical_and_never_gain_new_authority(local_manager, approved, monkeypatch):
    manager, clock, path = local_manager
    row = create(manager)
    if approved:
        row = approve(manager, row.request_id)
    legacy = json.loads(path.read_bytes())
    legacy[0]["expires_at"] = (row.created_at + timedelta(minutes=60)).isoformat()
    path.write_text(json.dumps(legacy, indent=2), encoding="utf-8")
    preserved = path.read_bytes()
    reloaded = DualControlManager(path, clock=clock)
    assert reloaded.available
    assert reloaded.get(row.request_id).status == row.status
    assert reloaded.list_all()[0].expires_at == row.created_at + timedelta(minutes=60)
    assert reloaded.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)[0] is False
    executor = ActionExecutor(clock=clock)

    def forbidden(*_args, **_kwargs):
        pytest.fail("LEGACY_OVERLONG_RECORD_MUST_NOT_DISPATCH")

    monkeypatch.setattr(executor, "execute_approved_action", forbidden)
    assert reloaded.execute_approved(row.request_id, executor)[0] is False
    assert path.read_bytes() == preserved and reloaded.available
    # A later *different* local request must not normalize/default old fields.
    legacy_row = json.loads(preserved)[0]
    created = create(reloaded)
    assert created.request_id != row.request_id
    saved_legacy = next(value for value in json.loads(path.read_bytes()) if value["request_id"] == row.request_id)
    assert saved_legacy == legacy_row


@pytest.mark.parametrize("ttl", [0, -1, 16, 60, True, 1.5, "15", None],
    ids=["zero", "negative", "over-fifteen", "old-sixty", "bool", "float", "string", "none"])
def test_ttl_does_not_accept_a_longer_or_untyped_approval_lease(tmp_path, ttl):
    path = tmp_path / "invalid-ttl.json"
    with pytest.raises(ValueError):
        DualControlManager(storage_path=path, ttl_minutes=ttl, clock=Clock())
    assert not path.exists()


@pytest.mark.parametrize("phase", ["pending-first", "pending-second", "approved"])
def test_list_all_refreshes_expiration_before_filtering_and_never_hides_expired_approved(local_manager, phase):
    manager, clock, path = local_manager
    row = create(manager)
    if phase in {"pending-second", "approved"}:
        assert manager.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)[0]
    if phase == "approved":
        assert manager.second_approve(row.request_id, "synthetic-lead", UserRole.L3_LEAD)[0]
    clock.value = row.expires_at
    assert manager.list_all(status=DualApprovalStatus.APPROVED) == []
    expired = manager.list_all(status=DualApprovalStatus.EXPIRED)
    assert len(expired) == 1 and expired[0].request_id == row.request_id
    reopened = DualControlManager(storage_path=path, clock=clock)
    assert reopened.available is True and reopened.get(row.request_id).status == DualApprovalStatus.EXPIRED


def test_approved_request_cannot_execute_at_or_after_expiry(local_manager, monkeypatch):
    manager, clock, _ = local_manager
    row = approve(manager, create(manager).request_id)
    executor = ActionExecutor(mode=ExecutionMode.DRY_RUN, clock=clock)
    calls = []

    def forbidden(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("EXPIRED_APPROVAL_MUST_NOT_CALL_EXECUTOR")

    monkeypatch.setattr(executor, "execute_approved_action", forbidden)
    clock.value = row.expires_at
    ok, _ = manager.execute_approved(row.request_id, executor)
    assert ok is False and calls == []
    assert manager.get(row.request_id).status == DualApprovalStatus.EXPIRED
    clock.value += timedelta(seconds=1)
    assert manager.execute_approved(row.request_id, executor)[0] is False and calls == []


def test_provided_dry_run_executor_is_really_called_with_bound_approval_and_explicit_simulation(local_manager, monkeypatch):
    manager, clock, path = local_manager
    row = approve(manager, create(manager).request_id)
    executor = ActionExecutor(mode=ExecutionMode.DRY_RUN, clock=clock)
    original = executor.execute_approved_action
    calls = []

    def observed(record, **kwargs):
        calls.append(record.model_copy(deep=True))
        return original(record, **kwargs)

    monkeypatch.setattr(executor, "execute_approved_action", observed)
    ok, output = manager.execute_approved(row.request_id, executor)
    assert ok is True and len(calls) == 1
    passed = calls[0]
    assert passed.status == ApprovalStatus.APPROVED and passed.execution_mode == ExecutionMode.DRY_RUN
    assert passed.incident_id == row.incident_id and passed.proposed_action == row.proposed_action
    assert passed.policy_validation.is_valid is True and passed.policy_validation.verdict == PolicyVerdict.ALLOWED
    assert passed.created_at == row.created_at and passed.expires_at == row.expires_at
    assert "SIMULAT" in output.upper() and "zero host modification" in output.lower()
    assert "zero-trust verified" not in output.lower() and "DUAL-CONTROL ACTION EXECUTED" not in output
    stored = manager.get(row.request_id)
    assert stored.status == DualApprovalStatus.EXECUTED and stored.execution_output == output
    assert stored.executed_at == clock.value
    reopened = DualControlManager(storage_path=path, clock=clock)
    assert reopened.get(row.request_id).execution_output == output


def test_executor_success_without_actual_persist_cannot_manufacture_dual_success(local_manager):
    manager, clock, path = local_manager
    row = approve(manager, create(manager).request_id)
    before, raw = records(manager), path.read_bytes()

    class NonPersistingExecutor(ActionExecutor):
        def __init__(self):
            super().__init__(mode=ExecutionMode.DRY_RUN, clock=clock)
            self.calls = 0

        def execute_approved_action(self, record, *, persist=None):
            self.calls += 1
            assert record.status == ApprovalStatus.APPROVED and callable(persist)
            # Deliberately simulate a faulty injected executor: no callback,
            # no committed record and no real action, despite a success return.
            return True, "SYNTHETIC_FAKE_SUCCESS_WITHOUT_PERSIST"

    executor = NonPersistingExecutor()
    ok, error = manager.execute_approved(row.request_id, executor)
    assert ok is False and isinstance(error, str) and executor.calls == 1
    assert records(manager) == before and path.read_bytes() == raw
    stored = manager._records[row.request_id]
    assert stored.status == DualApprovalStatus.APPROVED
    assert stored.executed_at is None and stored.execution_output is None


@pytest.mark.parametrize("terminal", ["rejected", "expired", "executed"])
def test_terminal_records_cannot_be_reapproved_rejected_or_reexecuted(local_manager, monkeypatch, terminal):
    manager, clock, path = local_manager
    row = create(manager)
    executor = ActionExecutor(mode=ExecutionMode.DRY_RUN, clock=clock)
    if terminal == "rejected":
        assert manager.reject(row.request_id, "synthetic-lead", UserRole.SOC_MANAGER, "Synthetic local rejection")[0]
    else:
        approve(manager, row.request_id)
        if terminal == "expired":
            clock.value = row.expires_at
            assert manager.get(row.request_id).status == DualApprovalStatus.EXPIRED
        else:
            assert manager.execute_approved(row.request_id, executor)[0]
    before, raw = records(manager), path.read_bytes()
    calls = []

    def forbidden(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("TERMINAL_APPROVAL_MUST_NOT_REPLAY")

    monkeypatch.setattr(executor, "execute_approved_action", forbidden)
    assert manager.first_approve(row.request_id, "another-l2", UserRole.L2_ANALYST)[0] is False
    assert manager.second_approve(row.request_id, "another-lead", UserRole.L3_LEAD)[0] is False
    assert manager.reject(row.request_id, "another-lead", UserRole.SOC_MANAGER, "Synthetic replay")[0] is False
    assert manager.execute_approved(row.request_id, executor)[0] is False
    assert calls == [] and records(manager) == before and path.read_bytes() == raw


@pytest.mark.parametrize("record_mode,executor_mode", [(ExecutionMode.DRY_RUN, ExecutionMode.LIVE),
    (ExecutionMode.LIVE, ExecutionMode.LIVE), (ExecutionMode.DRY_RUN, ExecutionMode.MOCK),
    (ExecutionMode.DRY_RUN, ExecutionMode.TICKET_ONLY)], ids=["live-mismatch", "matching-live", "mock", "ticket-mismatch"])
def test_live_unsupported_or_mismatched_modes_cannot_invoke_execution(local_manager, monkeypatch, record_mode, executor_mode):
    manager, clock, _ = local_manager
    row = approve(manager, create(manager).request_id)
    # Explicit internal fault fixture: no HTTP policy/source fields are used.
    manager._records[row.request_id].execution_mode = record_mode
    try:
        executor = ActionExecutor(mode=executor_mode, clock=clock)
    except ValueError:
        assert executor_mode in {ExecutionMode.LIVE, ExecutionMode.MOCK}
        assert manager._records[row.request_id].status != DualApprovalStatus.EXECUTED
        return
    calls = []

    def forbidden(*_args, **_kwargs):
        calls.append(True)
        raise AssertionError("INVALID_MODE_MUST_NOT_CALL_EXECUTOR")

    monkeypatch.setattr(executor, "execute_approved_action", forbidden)
    ok, _ = manager.execute_approved(row.request_id, executor)
    assert ok is False and calls == [] and manager._records[row.request_id].status != DualApprovalStatus.EXECUTED


def test_second_approval_rechecks_policy_and_does_not_turn_false_into_authorization(local_manager):
    manager, _, path = local_manager
    row = create(manager)
    assert manager.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)[0]
    manager._records[row.request_id].policy_validation.is_valid = False
    manager._records[row.request_id].policy_validation.verdict = PolicyVerdict.DENIED_FAIL_CLOSED
    raw = path.read_bytes()
    ok, _ = manager.second_approve(row.request_id, "synthetic-lead", UserRole.L3_LEAD)
    assert ok is False
    stored = manager._records[row.request_id]
    assert stored.status == DualApprovalStatus.PENDING_SECOND and stored.second_approval is None
    assert path.read_bytes() == raw


@pytest.mark.parametrize("stage", ["create", "first", "second", "expire", "execute"])
def test_save_failure_never_reports_success_or_keeps_candidate_state(local_manager, monkeypatch, stage):
    manager, clock, path = local_manager
    row = None if stage == "create" else create(manager)
    if stage in {"second", "expire", "execute"}:
        assert manager.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)[0]
    if stage in {"expire", "execute"}:
        assert manager.second_approve(row.request_id, "synthetic-lead", UserRole.L3_LEAD)[0]
    before, raw = records(manager), existing_bytes(path)

    def failed_save():
        raise OSError("SYNTHETIC_PRIVATE_STORAGE_FAILURE")

    monkeypatch.setattr(manager, "_save", failed_save)
    if stage in {"create", "expire"}:
        with pytest.raises(DualControlUnavailable) as caught:
            if stage == "create":
                create(manager)
            else:
                clock.value = row.expires_at
                manager.list_all()
        error = str(caught.value)
    else:
        if stage == "first":
            ok, error = manager.first_approve(row.request_id, "synthetic-l2", UserRole.L2_ANALYST)
        elif stage == "second":
            ok, error = manager.second_approve(row.request_id, "synthetic-lead", UserRole.L3_LEAD)
        else:
            ok, error = manager.execute_approved(row.request_id, ActionExecutor(mode=ExecutionMode.DRY_RUN, clock=clock))
        assert ok is False
        assert error in {"DUAL_CONTROL_UNAVAILABLE", "APPROVAL_EXECUTION_UNAVAILABLE"}
    assert "SYNTHETIC_PRIVATE_STORAGE_FAILURE" not in error
    assert manager.available is False and records(manager) == before and existing_bytes(path) == raw
    with pytest.raises(DualControlUnavailable):
        manager.list_all()
    with pytest.raises(DualControlUnavailable):
        create(manager)


@pytest.mark.parametrize("raw", [b'{"unfinished":', b'{}', b'[{"request_id":"forged"}]'],
    ids=["malformed-json", "wrong-top-shape", "invalid-record"])
def test_bad_storage_is_optional_unavailable_at_startup_and_never_fake_empty_ready(tmp_path, raw):
    path = tmp_path / "corrupt.private.json"
    path.write_bytes(raw)
    manager = DualControlManager(storage_path=path, clock=Clock())
    assert manager.available is False and path.read_bytes() == raw
    for call in (manager.list_all, lambda: manager.get("missing"), lambda: create(manager)):
        with pytest.raises(DualControlUnavailable):
            call()
    assert path.read_bytes() == raw


def test_new_missing_store_is_optional_ready_without_invented_approvals(tmp_path):
    path = tmp_path / "new.private.json"
    manager = DualControlManager(storage_path=path, clock=Clock())
    assert manager.available is True and manager.list_all() == []
    assert manager.get("not-registered") is None


def test_rejected_first_role_and_same_second_actor_never_create_a_second_authorization(local_manager):
    manager, _, path = local_manager
    row = create(manager)
    raw = path.read_bytes()
    assert manager.first_approve(row.request_id, "synthetic-l1", UserRole.L1_ANALYST)[0] is False
    assert path.read_bytes() == raw and manager.get(row.request_id).first_approval is None
    assert manager.first_approve(row.request_id, "same-local-actor", UserRole.L2_ANALYST)[0]
    assert manager.second_approve(row.request_id, "same-local-actor", UserRole.SOC_MANAGER)[0] is False
    assert manager.get(row.request_id).second_approval is None
