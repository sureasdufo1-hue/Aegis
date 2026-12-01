"""Regression tests for security-audit run-1 remediations."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from analyzer.ai.policy.protected_assets import is_protected_asset
from analyzer.ai.policy.validator import PolicyValidator
from analyzer.ai.schemas.actions import ActionType, Direction, PolicyVerdict, ProposedAction
from dashboard.app import app
from dashboard.websocket_manager import ALLOWED_CHANNELS, ws_manager


@pytest.mark.parametrize(
    "target",
    [
        "10.77.30.1/32",
        "10.77.20.1/32",
        "192.168.111.1/32",
        "192.168.111.140/32",
        "8.8.8.8/32",
        "1.1.1.1/32",
        "10.77.30.0/24",
        "10.77.20.0/24",
        "::1/128",
        "0::1",
        "0:0:0:0:0:0:0:1",
    ],
)
def test_protected_assets_blocks_cidr_and_non_canonical_ipv6(target: str):
    protected, detail = is_protected_asset(target)
    assert protected is True, f"Expected {target} to be protected"
    assert detail

    proposal = ProposedAction(
        proposal_id="PROP-AUDIT-001",
        incident_id="INC-AUDIT-001",
        action_type=ActionType.BLOCK_IP,
        target=target,
        direction=Direction.INBOUND,
        duration_minutes=30,
        rule_syntax_preview=f"nft add rule inet filter input ip saddr {target} drop",
        rationale="Regression test for P0 protected asset CIDR/IPv6 bypass",
    )
    verdict = PolicyValidator.validate_proposal(proposal)
    assert verdict.is_valid is False
    assert verdict.verdict == PolicyVerdict.DENIED_PROTECTED_ASSET


def test_protected_assets_still_allows_unprotected_attacker_ip_and_cidr():
    assert is_protected_asset("10.77.20.20") == (False, None)
    assert is_protected_asset("10.77.20.20/32") == (False, None)
    assert is_protected_asset("198.51.100.0/24") == (False, None)


def test_trusted_host_middleware_blocks_dns_rebinding_host_and_disables_openapi():
    client = TestClient(app)

    # Untrusted Host header must be rejected with 400 Invalid host header
    resp_evil = client.get("/api/console/overview", headers={"Host": "evil.example:8878"})
    assert resp_evil.status_code == 400

    # OpenAPI / Swagger UI must be disabled
    assert client.get("/openapi.json").status_code == 404
    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404

    # Localhost / testserver Host remains allowed
    resp_local = client.get("/api/health", headers={"Host": "127.0.0.1:8878"})
    assert resp_local.status_code == 200


def test_websocket_blocks_cross_origin_and_arbitrary_channels():
    client = TestClient(app)

    # Cross-origin CSWSH attempt must be rejected before accept
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect(
            "/ws/stream",
            headers={"Origin": "https://evil.example"},
        ):
            pass

    # Arbitrary unknown channel must be rejected and never retained in active_connections
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/attacker-arbitrary-channel-999"):
            pass
    assert "attacker-arbitrary-channel-999" not in ws_manager.active_connections
    assert set(ws_manager.active_connections.keys()) == set(ALLOWED_CHANNELS)

    # Valid loopback same-origin handshake succeeds
    with client.websocket_connect(
        "/ws/stream",
        headers={"Host": "127.0.0.1:8878", "Origin": "http://127.0.0.1:8878"},
    ) as ws:
        ws.send_text("ping")
        payload = ws.receive_json()
        assert payload["type"] == "PONG"
