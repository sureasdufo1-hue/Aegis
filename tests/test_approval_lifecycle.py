"""Synthetic local HITL lifecycle; no authenticated operator or live action."""
import json
import multiprocessing
import threading
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.ai.actions.executor import ActionExecutor, approval_lifetime_valid
from analyzer.ai.approvals import repository as storage
from analyzer.ai.approvals.repository import ApprovalRepository, ApprovalRepositoryError
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import (
    ActionApprovalRecord,
    ActionType,
    ApprovalStatus,
    ExecutionMode,
    PolicyVerdict,
    ProposedAction,
)

NOW = datetime(2026, 11, 29, 10, tzinfo=UTC)


class Clock:
    def __init__(self):self.value = NOW
    def __call__(self):return self.value


def proposal():
    return ProposedAction(proposal_id=str(uuid.uuid4()), incident_id="INC-SYNTHETIC",
        action_type=ActionType.BLOCK_IP, target="10.77.20.20",
        rule_syntax_preview="nft add rule inet filter input ip saddr 10.77.20.20 drop",
        rationale="Synthetic lifecycle fixture; no host command")


def record(**changes):
    action = proposal()
    return ActionApprovalRecord(approval_id=str(uuid.uuid4()), incident_id=action.incident_id,
        proposed_action=action, policy_validation=PolicyValidator.validate_proposal(action),
        status=ApprovalStatus.APPROVED, created_at=NOW, expires_at=NOW + timedelta(seconds=900),
        reviewed_by="local-self-reported-fixture", reviewed_at=NOW, **changes)


def approved(repo, *, execution_mode=ExecutionMode.DRY_RUN):
    action = proposal()
    created = repo.create_approval_request(action.incident_id, action, PolicyValidator.validate_proposal(action),
        execution_mode=execution_mode)
    success, value = repo.review_approval(created.approval_id, ApprovalStatus.APPROVED)
    assert success
    return value


def _process_execute(path, identity, barrier, queue):
    repo = ApprovalRepository(storage_path=path, clock=lambda: NOW)
    executor = ActionExecutor(clock=lambda: NOW)
    barrier.wait(timeout=10)
    try:queue.put(repo.execute_approved(identity, executor)[0])
    except ApprovalRepositoryError:queue.put(False)


def test_new_uuid_900_second_cap_and_exact_pending_or_approved_expiry(tmp_path):
    clock = Clock();repo = ApprovalRepository(tmp_path / "approvals.json", clock=clock)
    first = approved(repo)
    assert uuid.UUID(first.approval_id).version == 4
    assert (first.expires_at - first.created_at).total_seconds() == 900
    assert repo.get(first.approval_id).status == ApprovalStatus.APPROVED
    clock.value += timedelta(seconds=899)
    assert repo.get(first.approval_id).status == ApprovalStatus.APPROVED
    clock.value += timedelta(seconds=1)
    assert repo.get(first.approval_id).status == ApprovalStatus.EXPIRED
    action = proposal();clock.value = NOW
    pending = repo.create_approval_request(action.incident_id, action, PolicyValidator.validate_proposal(action))
    clock.value += timedelta(seconds=900)
    assert repo.get(pending.approval_id).status == ApprovalStatus.EXPIRED
    assert repo.review_approval(pending.approval_id, ApprovalStatus.APPROVED)[0] is False


@pytest.mark.parametrize("minutes", [0, 16, 60, True, 1.5])
def test_new_requests_refuse_invalid_or_legacy_60_minute_defaults_without_writing(tmp_path, minutes):
    path = tmp_path / "approvals.json";repo = ApprovalRepository(path, clock=Clock());action = proposal()
    with pytest.raises(ApprovalRepositoryError):
        repo.create_approval_request(action.incident_id, action, PolicyValidator.validate_proposal(action), ttl_minutes=minutes)
    assert not path.exists()


def test_legacy_hour_record_and_json_values_are_preserved_but_not_executable(tmp_path):
    path = tmp_path / "approvals.json";old = record().model_dump(mode="json")
    old["expires_at"] = (NOW + timedelta(hours=1)).isoformat()
    raw = (json.dumps([old], indent=2) + "\n").encode();path.write_bytes(raw)
    repo = ApprovalRepository(path, clock=Clock())
    assert repo.available and repo.get(old["approval_id"]).status == ApprovalStatus.APPROVED
    assert repo.execute_approved(old["approval_id"], ActionExecutor(clock=lambda: NOW))[0] is False
    assert path.read_bytes() == raw
    action = proposal();repo.create_approval_request(action.incident_id, action, PolicyValidator.validate_proposal(action))
    assert json.loads(path.read_text())[0] == old  # No historical timestamp/period upgrade.


@pytest.mark.parametrize("change", ["missing", "naive", "future", "changed", "oversize", "expiry"])
def test_missing_naive_future_changed_creation_or_expiry_is_not_an_execution_authority(change):
    value = record();clock = Clock()
    if change == "missing":value._explicit_lifetime = False
    elif change == "naive":value.created_at = value.created_at.replace(tzinfo=None)
    elif change == "future":value = value.model_copy(update={"created_at": NOW + timedelta(seconds=1)})
    elif change == "changed":value.created_at -= timedelta(seconds=1)
    elif change == "oversize":value.expires_at += timedelta(seconds=1)
    else:clock.value += timedelta(seconds=900)
    before = value.model_dump()
    assert ActionExecutor(clock=clock).execute_approved_action(value)[0] is False
    assert value.model_dump() == before
    assert not approval_lifetime_valid(NOW, None, now=NOW)


@pytest.mark.parametrize("change", ["target", "incident", "verdict", "protected", "mode", "review"])
def test_execution_rechecks_exact_policy_target_incident_protected_asset_and_mode(change):
    value = record()
    if change == "target":value.proposed_action.target = "10.77.20.21"
    elif change == "incident":value.incident_id = "OTHER"
    elif change == "verdict":value.policy_validation.verdict = PolicyVerdict.DENIED_FAIL_CLOSED
    elif change == "protected":
        value.proposed_action.target = "10.77.10.1";value.policy_validation.target = "10.77.10.1"
    elif change == "mode":value.execution_mode = ExecutionMode.LIVE
    else:value.reviewed_at = NOW - timedelta(seconds=1)
    assert ActionExecutor(clock=lambda: NOW).execute_approved_action(value)[0] is False


def test_durable_execution_survives_repository_restart_and_replay_is_refused(tmp_path):
    path = tmp_path / "approvals.json";repo = ApprovalRepository(path, clock=Clock());value = approved(repo)
    success, output = repo.execute_approved(value.approval_id, ActionExecutor(clock=lambda: NOW))
    assert success and "SIMULATED_ONLY" in output and "Status: PASS" not in output
    restarted = ApprovalRepository(path, clock=Clock())
    assert restarted.get(value.approval_id).status == ApprovalStatus.EXECUTED
    assert restarted.execute_approved(value.approval_id, ActionExecutor(clock=lambda: NOW))[0] is False
    assert repo.get(value.approval_id).execution_output == output


def test_executor_success_without_the_authoritative_persist_callback_is_not_success(tmp_path, monkeypatch):
    path = tmp_path / "approvals.json";repo = ApprovalRepository(path, clock=Clock());value = approved(repo)
    before = path.read_bytes()
    executor = ActionExecutor(clock=lambda: NOW)
    monkeypatch.setattr(executor, "execute_approved_action", lambda *_args, **_kwargs: (True, "fake"))
    assert repo.execute_approved(value.approval_id, executor) == (False, "APPROVAL_EXECUTION_COMMIT_NOT_VERIFIED")
    assert path.read_bytes() == before and repo.get(value.approval_id).status == ApprovalStatus.APPROVED


def test_ticket_preview_and_live_or_mock_cannot_claim_external_ticket_or_host_execution():
    value = record(execution_mode=ExecutionMode.TICKET_ONLY)
    success, output = ActionExecutor(mode=ExecutionMode.TICKET_ONLY, clock=lambda: NOW).execute_approved_action(value)
    assert success and "LOCAL TICKET PREVIEW ONLY" in output and "No external ticket was issued" in output
    for mode in (ExecutionMode.LIVE, ExecutionMode.MOCK):
        value = record(execution_mode=mode)
        assert ActionExecutor(mode=mode, clock=lambda: NOW).execute_approved_action(value)[0] is False


def test_persistence_failure_does_not_mutate_memory_or_original_file(tmp_path, monkeypatch):
    path = tmp_path / "approvals.json";repo = ApprovalRepository(path, clock=Clock());value = approved(repo)
    before = path.read_bytes();cached = repo._records[value.approval_id].model_dump()
    def failed_replace(*_args):raise OSError("SYNTHETIC_PRIVATE_DIAGNOSTIC")
    monkeypatch.setattr(storage.os, "replace", failed_replace)
    success, output = repo.execute_approved(value.approval_id, ActionExecutor(clock=lambda: NOW))
    assert not success and output == "APPROVAL_EXECUTION_UNAVAILABLE" and not repo.available
    assert path.read_bytes() == before and repo._records[value.approval_id].model_dump() == cached
    assert list(tmp_path.glob(".*.tmp")) == []


def test_persist_callback_failure_and_commit_point_do_not_flip_success_after_commit():
    value = record();before = value.model_dump()
    assert ActionExecutor(clock=lambda: NOW).execute_approved_action(value, persist=lambda _candidate: False)[0] is False
    assert value.model_dump() == before
    clock = Clock();committed = []
    def persist(candidate):
        committed.append(candidate.model_dump());clock.value += timedelta(seconds=901)
        return True  # The caller's authoritative commit completed; do not return false afterward.
    assert ActionExecutor(clock=clock).execute_approved_action(value, persist=persist)[0] is True
    assert value.status == ApprovalStatus.EXECUTED and committed[0]["status"] == ApprovalStatus.EXECUTED


@pytest.mark.parametrize("bad", [b'{', b'[NaN]', b'[{"approval_id":"x","approval_id":"y"}]'])
def test_corrupt_optional_store_disables_only_approval_feature_and_preserves_bytes(tmp_path, bad):
    path = tmp_path / "approvals.json";path.write_bytes(bad)
    repo = ApprovalRepository(path, clock=Clock())
    assert repo.available is False
    with pytest.raises(ApprovalRepositoryError, match="^APPROVAL_STORE_UNAVAILABLE$"):repo.list_all()
    assert path.read_bytes() == bad


def test_changed_creation_time_on_disk_is_refused_in_existing_repository_without_overwrite(tmp_path):
    path = tmp_path / "approvals.json";repo = ApprovalRepository(path, clock=Clock());value = approved(repo)
    rows = json.loads(path.read_text());rows[0]["created_at"] = (NOW - timedelta(seconds=1)).isoformat()
    path.write_text(json.dumps(rows));before = path.read_bytes()
    with pytest.raises(ApprovalRepositoryError):repo.execute_approved(value.approval_id, ActionExecutor(clock=lambda: NOW))
    assert path.read_bytes() == before and not repo.available


def test_same_id_concurrent_execution_has_one_local_consumer():
    value = record();other = value.model_copy(deep=True);barrier = threading.Barrier(2);results = []
    def work(selected):
        barrier.wait(timeout=5)
        results.append(ActionExecutor(clock=lambda: NOW).execute_approved_action(selected)[0])
    workers = [threading.Thread(target=work, args=(selected,)) for selected in (value, other)]
    for worker in workers:worker.start()
    for worker in workers:worker.join(timeout=5);assert not worker.is_alive()
    assert sorted(results) == [False, True]


def test_cooperative_processes_do_not_durably_consume_the_same_stored_approval_twice(tmp_path):
    path = tmp_path / "approvals.json";value = approved(ApprovalRepository(path, clock=Clock()))
    context = multiprocessing.get_context("spawn");barrier = context.Barrier(2);queue = context.Queue()
    workers = [context.Process(target=_process_execute, args=(path, value.approval_id, barrier, queue)) for _ in range(2)]
    for worker in workers:worker.start()
    results = [queue.get(timeout=25) for _ in workers]
    for worker in workers:worker.join(timeout=20);assert worker.exitcode == 0
    assert sorted(results) == [False, True]
    assert ApprovalRepository(path, clock=Clock()).get(value.approval_id).status == ApprovalStatus.EXECUTED
