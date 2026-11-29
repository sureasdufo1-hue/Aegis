"""Synthetic signed JWTs and ASGI HTTPS; no human, model or live action."""
import hashlib
import hmac
import importlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_gateway_auth import TEST_ONLY_KEY, token

from analyzer.ai.approvals.authenticated import AuthenticatedApprovalService
from analyzer.ai.approvals.repository import ApprovalRepository
from analyzer.ai.gateway.api import create_gateway
from analyzer.ai.gateway.audit import GatewayAuditLog
from analyzer.ai.gateway.auth import JwtTrust
from analyzer.ai.schemas.actions import ActionType, ApprovalStatus, ExecutionMode, ProposedAction

NOW = datetime(2026, 11, 29, 12, tzinfo=UTC)
ISSUER, AUDIENCE = "https://synthetic.invalid/hitl", "synthetic-hitl"
BASE = "/v1/hitl"


def bearer(subject="synthetic-requester", *, role="request", tenant="synthetic-tenant", expires=None):
    epoch = int(NOW.timestamp())
    return token({"iss": ISSUER, "aud": AUDIENCE, "sub": subject, "tenant_id": tenant,
        "roles": [role], "iat": epoch - 1, "nbf": epoch - 1, "exp": epoch + 1800 if expires is None else expires})


def headers(value):
    return {"Authorization": "Bearer " + value}


@pytest.fixture
def prepared(tmp_path):
    moment = [NOW]
    clock = lambda: moment[0]
    path = tmp_path / "approval.private.json"
    repo = ApprovalRepository(path, clock=clock)
    proposal = ProposedAction(proposal_id="SYNTHETIC-PROP-1", incident_id="SYNTHETIC-INC-1",
        action_type=ActionType.BLOCK_IP, target="10.77.20.20", duration_minutes=60,
        rule_syntax_preview="nft add rule inet filter input ip saddr 10.77.20.20 counter drop",
        rationale="Synthetic registered proposal. No host operation is requested by this test.")
    service = AuthenticatedApprovalService(repo, proposals={proposal.proposal_id: proposal},
        allow_request_roles=frozenset({"request"}), allow_review_roles=frozenset({"review"}),
        execution_mode=ExecutionMode.DRY_RUN, clock=clock, issuer=ISSUER, tenant_id="synthetic-tenant")
    audit_path = tmp_path / "audit.private.jsonl"
    audit = GatewayAuditLog(audit_path)
    trust = JwtTrust(ISSUER, AUDIENCE, TEST_ONLY_KEY, frozenset({"request", "review", "other"}))
    app = create_gateway(trust=trust, audit=audit, hitl=service, clock=clock, allowed_hosts=("testserver",))
    client = TestClient(app, base_url="https://testserver", raise_server_exceptions=False)
    yield SimpleNamespace(client=client, service=service, repo=repo, path=path, audit=audit,
        audit_path=audit_path, moment=moment, trust=trust, app=app, proposal=proposal)
    client.close()
    audit.close()


def create(ctx):
    response = ctx.client.post(BASE + "/requests", json={"proposal_id": ctx.proposal.proposal_id},
                               headers=headers(bearer()))
    assert response.status_code == 200, response.text
    return response.json()


def review_body(ticket, signed_token, decision="APPROVE"):
    unsigned = {"decision": decision, "nonce": ticket["nonce"], "policy_sha256": ticket["policy_sha256"],
        "proposal_sha256": ticket["proposal_sha256"], "ticket_id": ticket["ticket_id"]}
    signature = hmac.new(signed_token.encode(), json.dumps(unsigned, sort_keys=True,
        separators=(",", ":")).encode(), hashlib.sha256).hexdigest()
    return {key: value for key, value in unsigned.items() if key != "ticket_id"} | {"signature": signature}


def review(ctx, ticket, *, signed_token=None, body=None):
    selected = signed_token or bearer("synthetic-reviewer", role="review")
    return ctx.client.post(BASE + "/requests/" + ticket["ticket_id"] + "/review",
        json=review_body(ticket, selected) if body is None else body, headers=headers(selected))


@pytest.mark.parametrize("decision,status", [("APPROVE", "APPROVED"), ("REJECT", "REJECTED")])
def test_signed_distinct_principal_reviews_one_ticket_once_without_execution(prepared, decision, status):
    ctx = prepared
    catalogue = ctx.client.get(BASE + "/proposals", headers=headers(bearer()))
    assert catalogue.status_code == 200 and len(catalogue.json()["proposals"]) == 1
    ticket = create(ctx)
    assert uuid.UUID(ticket["ticket_id"]).version == 4 and len(ticket["nonce"]) == 64
    selected = bearer("synthetic-reviewer", role="review")
    read = ctx.client.get(BASE + "/requests/" + ticket["ticket_id"], headers=headers(selected))
    assert read.status_code == 200 and "nonce" not in read.json()
    assert read.json()["action"]["target"] == "10.77.20.20"
    assert read.json()["action"]["proposal_sha256"] == ticket["proposal_sha256"]
    response = review(ctx, ticket, signed_token=selected, body=review_body(ticket, selected, decision))
    assert response.status_code == 200 and response.json()["status"] == status
    assert response.json()["nonce_consumed"] is True
    assert response.json()["real_actions_executed"] == 0 and response.json()["human_identity_proof"] is False
    assert response.headers["cache-control"] == "no-store"
    assert review(ctx, ticket, signed_token=selected).status_code == 409
    for raw in (ctx.path.read_bytes(), ctx.audit_path.read_bytes()):
        assert ticket["nonce"].encode() not in raw and selected.encode() not in raw
    assert ctx.repo.get(ticket["ticket_id"]).status == ApprovalStatus(status)


@pytest.mark.parametrize("subject,role,tenant", [
    ("synthetic-requester", "review", "synthetic-tenant"),
    ("synthetic-reviewer", "request", "synthetic-tenant"),
    ("synthetic-reviewer", "other", "synthetic-tenant"),
    ("synthetic-reviewer", "review", "another-tenant"),
])
def test_self_approval_role_and_tenant_denials_leave_nonce_and_state_intact(prepared, subject, role, tenant):
    ticket = create(prepared)
    before = prepared.path.read_bytes()
    response = review(prepared, ticket, signed_token=bearer(subject, role=role, tenant=tenant))
    assert response.status_code == 403 and prepared.path.read_bytes() == before
    assert review(prepared, ticket).status_code == 200


@pytest.mark.parametrize("field,value", [("decision", "REJECT"), ("nonce", "f" * 64),
    ("proposal_sha256", "f" * 64), ("policy_sha256", "f" * 64), ("signature", "0" * 64)])
def test_mac_binds_exact_decision_nonce_and_hashes(prepared, field, value):
    ticket = create(prepared)
    selected = bearer("synthetic-reviewer", role="review")
    body = review_body(ticket, selected)
    body[field] = value
    before = prepared.path.read_bytes()
    assert review(prepared, ticket, signed_token=selected, body=body).status_code == 403
    assert prepared.path.read_bytes() == before


def test_mac_cannot_move_to_another_signed_session_or_ticket(prepared):
    ticket = create(prepared)
    selected = bearer("synthetic-reviewer", role="review")
    body = review_body(ticket, selected)
    assert review(prepared, ticket, signed_token=bearer("other-reviewer", role="review"), body=body).status_code == 403
    moved = {**ticket, "ticket_id": str(uuid.uuid4())}
    assert review(prepared, moved, signed_token=selected, body=body).status_code == 403
    assert prepared.repo.get(ticket["ticket_id"]).status == ApprovalStatus.PENDING


@pytest.mark.parametrize("method,path", [("GET", "/proposals"), ("POST", "/requests")])
def test_foreign_tenant_cannot_read_catalogue_or_clone_a_registered_proposal(prepared, method, path):
    response = prepared.client.request(method, BASE + path,
        headers=headers(bearer(tenant="another-tenant")),
        **({"json": {"proposal_id": prepared.proposal.proposal_id}} if method == "POST" else {}))
    assert response.status_code == 403 and not prepared.path.exists()
    assert prepared.proposal.proposal_id not in response.text
    assert create(prepared)["status"] == "PENDING"


@pytest.mark.parametrize("extra", [{"reviewer": "caller-choice"}, {"execution_mode": "LIVE"},
    {"ttl_seconds": 3600}, {"target": "10.77.10.1"}])
def test_http_cannot_choose_reviewer_action_mode_or_ttl(prepared, extra):
    ticket = create(prepared)
    selected = bearer("synthetic-reviewer", role="review")
    before = prepared.path.read_bytes()
    response = review(prepared, ticket, signed_token=selected, body=review_body(ticket, selected) | extra)
    assert response.status_code == 400 and prepared.path.read_bytes() == before


def test_correctly_resigned_wrong_nonce_is_not_consumed(prepared):
    ticket = create(prepared)
    wrong = {**ticket, "nonce": "f" * 64}
    before = prepared.path.read_bytes()
    assert review(prepared, wrong).status_code == 403 and prepared.path.read_bytes() == before
    assert review(prepared, ticket).status_code == 200


@pytest.mark.parametrize("method,route", [("GET", "/proposals"), ("POST", "/requests"),
    ("GET", "/requests/" + str(uuid.uuid4())), ("POST", "/requests/" + str(uuid.uuid4()) + "/review")])
def test_all_approval_operations_require_https(prepared, method, route):
    response = prepared.client.request(method, "http://testserver" + BASE + route,
        headers=headers(bearer()), **({"json": {}} if method == "POST" else {}))
    assert response.status_code == 403
    assert not prepared.path.exists()


def test_validly_signed_expired_ticket_returns_410_without_execution(prepared):
    ticket = create(prepared)
    prepared.moment[0] = NOW + timedelta(seconds=900)
    response = review(prepared, ticket)
    assert response.status_code == 410
    assert prepared.repo.get(ticket["ticket_id"]).authorization.nonce_consumed_at is None


@pytest.mark.parametrize("operation", ["create", "review"])
def test_audit_failure_prevents_state_commit_and_never_echoes_errors(prepared, monkeypatch, operation):
    ticket = create(prepared) if operation == "review" else None
    before = prepared.path.read_bytes() if prepared.path.exists() else None
    original = prepared.audit.append

    def failing(event):
        if event["reason_code"].startswith("GATEWAY_HITL_") and event["reason_code"].endswith("_COMMIT_PREPARED"):
            raise OSError("SYNTHETIC_PRIVATE_EXCEPTION_DO_NOT_REFLECT")
        return original(event)

    monkeypatch.setattr(prepared.audit, "append", failing)
    response = review(prepared, ticket) if ticket else prepared.client.post(BASE + "/requests",
        json={"proposal_id": prepared.proposal.proposal_id}, headers=headers(bearer()))
    assert response.status_code == 503 and "SYNTHETIC_PRIVATE_EXCEPTION" not in response.text
    assert (prepared.path.read_bytes() if prepared.path.exists() else None) == before


def test_unconfigured_feature_and_url_credentials_fail_closed(prepared):
    off = TestClient(create_gateway(trust=prepared.trust, audit=prepared.audit,
        clock=lambda: NOW, allowed_hosts=("testserver",)), base_url="https://testserver")
    assert off.get(BASE + "/proposals", headers=headers(bearer())).status_code == 503
    assert prepared.client.get(BASE + "/proposals?token=SYNTHETIC-NOT-A-TOKEN", headers=headers(bearer())).status_code == 400
    assert not prepared.path.exists()


def test_legacy_unauthenticated_reads_cannot_expose_authenticated_tickets(prepared, monkeypatch):
    ticket = create(prepared)
    module = importlib.import_module("dashboard.app")
    monkeypatch.setattr(module, "approval_repo", prepared.repo)
    client = TestClient(module.app)
    assert client.get("/api/action-proposals").json() == []
    hidden = client.get("/api/action-proposals/" + ticket["ticket_id"])
    assert hidden.status_code == 404 and "authorization" not in hidden.text
    health = client.get("/api/ai/health").json()
    assert health["approval_stats"]["total"] == 0
    assert health["approval_stats_scope"] == "LOCAL_SELF_REPORTED_LEGACY_TICKETS_ONLY"
