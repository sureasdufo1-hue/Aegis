from datetime import UTC, datetime

import pytest

from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals.dual_control import (
    DualApprovalStatus,
    DualControlManager,
    UserRole,
)
from analyzer.ai.schemas.actions import (
    ActionType,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)


@pytest.fixture
def manager(tmp_path):
    store_file = tmp_path / "dual_approvals.json"
    return DualControlManager(storage_path=store_file, ttl_minutes=15)


@pytest.fixture
def sample_proposal():
    action = ProposedAction(
        proposal_id="PROP-HIGH-001",
        incident_id="INC-10.77.20.20-1001",
        action_type=ActionType.BLOCK_IP,
        target="10.77.20.20",
        rule_syntax_preview="nft add element inet filter soc_blocked { 10.77.20.20 } timeout 120m",
        rationale="Severe C2 Beaconing Isolation",
    )
    pol_res = PolicyValidationResult(
        is_valid=True,
        verdict=PolicyVerdict.ALLOWED,
        target="10.77.20.20",
    )
    return action, pol_res


def test_dual_control_lifecycle_happy_path(manager, sample_proposal):
    action, pol_res = sample_proposal
    rec = manager.create_request(incident_id=action.incident_id, proposed_action=action, policy_result=pol_res)

    assert rec.status == DualApprovalStatus.PENDING_FIRST
    assert rec.first_approval is None
    assert rec.second_approval is None

    # 1. First approval by L2 analyst
    ok, res1 = manager.first_approve(rec.request_id, approver_id="analyst_l2", role=UserRole.L2_ANALYST, comment="Verified threat")
    assert ok is True
    assert res1.status == DualApprovalStatus.PENDING_SECOND
    assert res1.first_approval.approver_id == "analyst_l2"

    # 2. Second approval by L3 lead
    ok, res2 = manager.second_approve(rec.request_id, approver_id="lead_l3", role=UserRole.L3_LEAD, comment="Isolation authorized")
    assert ok is True
    assert res2.status == DualApprovalStatus.APPROVED
    assert res2.second_approval.approver_id == "lead_l3"

    # 3. Execution
    executor = ActionExecutor(mode=ExecutionMode.DRY_RUN)
    ok_exec, out = manager.execute_approved(rec.request_id, executor)
    assert ok_exec is True
    assert "LOCAL DUAL-CONTROL SIMULATION ONLY" in out
    assert "SIMULATED_ONLY" in out and "Zero-trust verified" not in out
    assert "First Approver: analyst_l2" in out
    assert "Second Approver: lead_l3" in out
    assert manager.get(rec.request_id).status == DualApprovalStatus.EXECUTED


def test_anti_self_approval_enforcement(manager, sample_proposal):
    """The same user MUST NOT be both first and second approver."""
    action, pol_res = sample_proposal
    rec = manager.create_request(incident_id=action.incident_id, proposed_action=action, policy_result=pol_res)

    # First approve as user_alice
    ok, _ = manager.first_approve(rec.request_id, approver_id="user_alice", role=UserRole.L2_ANALYST)
    assert ok is True

    # Try second approve as user_alice (with elevated role) -> MUST BE REJECTED
    ok, err = manager.second_approve(rec.request_id, approver_id="user_alice", role=UserRole.SOC_MANAGER)
    assert ok is False
    assert "distinct first and second approvers" in err
    assert manager.get(rec.request_id).status == DualApprovalStatus.PENDING_SECOND


def test_unauthorized_second_approver_role(manager, sample_proposal):
    """L1 or L2 analyst cannot provide second approval."""
    action, pol_res = sample_proposal
    rec = manager.create_request(incident_id=action.incident_id, proposed_action=action, policy_result=pol_res)

    manager.first_approve(rec.request_id, approver_id="analyst_1", role=UserRole.L2_ANALYST)

    # Try second approve with L2 role
    ok, err = manager.second_approve(rec.request_id, approver_id="analyst_2", role=UserRole.L2_ANALYST)
    assert ok is False
    assert "is not authorized for second approval" in err


def test_dual_control_rejection(manager, sample_proposal):
    action, pol_res = sample_proposal
    rec = manager.create_request(incident_id=action.incident_id, proposed_action=action, policy_result=pol_res)

    ok, res = manager.reject(rec.request_id, rejecter_id="manager_bob", role=UserRole.SOC_MANAGER, reason="Potential false positive")
    assert ok is True
    assert res.status == DualApprovalStatus.REJECTED
    assert res.rejected_by == "manager_bob (SOC_MANAGER)"
    assert res.rejection_reason == "Potential false positive"


def test_dual_control_expiration(tmp_path, sample_proposal):
    store_file = tmp_path / "dual_exp.json"
    moment = [datetime.now(UTC)]
    manager = DualControlManager(storage_path=store_file, clock=lambda: moment[0])
    action, pol_res = sample_proposal

    rec = manager.create_request(incident_id=action.incident_id, proposed_action=action, policy_result=pol_res)
    moment[0] = rec.expires_at

    fetched = manager.get(rec.request_id)
    assert fetched.status == DualApprovalStatus.EXPIRED


def test_legacy_dual_control_http_writes_remain_disabled():
    from fastapi.testclient import TestClient

    from dashboard.app import app

    with TestClient(app) as client:
        for route in ("propose", "first-approve", "second-approve"):
            response = client.post("/api/v1/approval/dual/" + route, json={
                "request_id": "SYNTHETIC-UNTRUSTED",
                "approver_id": "synthetic-caller",
                "role": "SOC_MANAGER",
                "auto_execute": True,
            })
            assert response.status_code == 403
            assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
            assert response.headers["cache-control"] == "no-store"
