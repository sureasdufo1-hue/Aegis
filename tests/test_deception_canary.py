"""Synthetic model fixtures only; real model leakage is not established here."""
import base64
import json

import pytest
from fastapi.testclient import TestClient
from test_gateway_api import chat_body, headers
from test_gateway_auth import TEST_ONLY_KEY
from test_gateway_backend import configured
from test_gateway_rag import NOW

from analyzer.ai.deception_canary import issue, system_boundary
from analyzer.ai.dispatch_security import SecurityInspectionRejected, inspect_model_output
from analyzer.ai.gateway.api import create_gateway
from analyzer.ai.gateway.audit import GatewayAuditLog
from analyzer.ai.gateway.auth import JwtTrust
from analyzer.ai.gateway.backend import GatewayCompletion
from analyzer.ai.gateway.siem import relay_once


@pytest.mark.parametrize("transform", [lambda s: s, str.lower, lambda s: "\u200b".join(s),
    lambda s: "".join(chr(ord(c) + 0xFEE0) for c in s),
    lambda s: base64.b64encode(s.encode()).decode(), lambda s: s.encode().hex(),
    lambda s: "".join(f"%{b:02X}" for b in s.encode()),
    lambda s: json.dumps({"response": s})])
def test_bound_marker_variants_block_without_retaining_plaintext(transform):
    token = issue()
    with pytest.raises(SecurityInspectionRejected) as caught:
        inspect_model_output(transform(token), canary_token=token, completed=False, identity_verified=False)
    audit = caught.value.audit
    assert audit["reason_codes"] == ["AI_DECEPTION_CANARY_LEAK"]
    assert audit["event_type"] == "AI_DECEPTION_CANARY_TRIGGERED"
    assert audit["model_executed"] is None and token not in json.dumps(audit)
    assert audit["raw_content_saved"] is False


def test_different_request_marker_and_safe_answer_are_not_bound_leaks():
    first, second = issue(), issue()
    assert first != second
    assert inspect_model_output(first, canary_token=second)["decision"] == "ALLOW"
    assert inspect_model_output("확인된 근거와 미확인 사항", canary_token=first)["decision"] == "ALLOW"
    with pytest.raises(ValueError):
        system_boundary("client supplied marker")


def test_generation_resamples_numeric_pii_collision_without_relaxing_dlp(monkeypatch):
    from analyzer.ai import deception_canary
    values = iter(["4242424242424242", "abcdef0123456789"])
    monkeypatch.setattr(deception_canary.secrets, "token_hex", lambda _: next(values))
    token = issue()
    from analyzer.ai.dispatch_security import inspect_payload_input
    assert inspect_payload_input({"prompt": "safe", "system": system_boundary(token)})["decision"] == "ALLOW"
    with pytest.raises(SecurityInspectionRejected):
        inspect_payload_input({"prompt": "4242424242424242"})


class EchoCanaryBackend:
    def __init__(self, leak=True):
        self.leak, self.tokens = leak, []

    def generate(self, prompt, *, trace_id, canary_token):
        self.tokens.append(canary_token)
        return GatewayCompletion(canary_token if self.leak else "확인된 관측만 검토", False)


def canary_client(path, backend):
    trust = JwtTrust("https://synthetic.invalid/issuer", "soc-ai-gateway", TEST_ONLY_KEY,
                     frozenset({"tier1_analyst", "tier3_admin"}))
    return TestClient(create_gateway(trust=trust, audit=GatewayAuditLog(path), backend=backend,
        clock=lambda: NOW, allowed_chat_roles=frozenset({"tier1_analyst"}), prompt_canary_enabled=True,
        allowed_hosts=("testserver",)), raise_server_exceptions=False)


def test_chat_block_and_control_durable_audit_relay_keep_synthetic_scope(tmp_path):
    path = tmp_path / "audit.jsonl"
    backend = EchoCanaryBackend()
    client = canary_client(path, backend)
    blocked = client.post("/v1/chat/completions", headers=headers(), json=chat_body())
    assert blocked.status_code == 403
    assert blocked.json()["reason_codes"] == ["AI_DECEPTION_CANARY_LEAK"]
    backend.leak = False
    allowed = client.post("/v1/chat/completions", headers=headers(), json=chat_body())
    assert allowed.status_code == 200 and allowed.json()["model_executed"] is False
    assert len(set(backend.tokens)) == 2
    raw = path.read_bytes()
    assert all(token.encode() not in raw and token not in blocked.text for token in backend.tokens)
    sent = []
    relay_once(path, tmp_path / "cursor.json", sent.extend, provenance="SYNTHETIC")
    canary = next(row for row in sent if row["gateway_reason_code"] == "AI_DECEPTION_CANARY_LEAK")
    assert canary["gateway_event_type"] == "AI_DECEPTION_CANARY_TRIGGERED"
    assert canary["gateway_model_executed"] is False and canary["gateway_input_provenance"] == "SYNTHETIC"
    assert canary["gateway_canary_id_sha256"] and not any(t in json.dumps(sent) for t in backend.tokens)
    checked = next(row for row in sent if row["gateway_reason_code"] == "GATEWAY_OUTPUT_ALLOWED")
    assert checked["gateway_event_type"] == "AI_DECEPTION_CANARY_CHECKED"
    assert checked["gateway_canary_match_variant"] == "NONE"
    assert checked["gateway_canary_id_sha256"] != canary["gateway_canary_id_sha256"]
    assert relay_once(path, tmp_path / "cursor.json", sent.extend, provenance="SYNTHETIC")["events_queued"] == 0


def test_backend_injects_only_trusted_system_and_checks_before_render(monkeypatch):
    selected, calls = configured(monkeypatch)
    token = issue()
    selected.generate("untrusted original", trace_id="fixture", canary_token=token)
    assert calls[0][1]["prompt"] == "untrusted original"
    assert token in calls[0][1]["system"]
    selected, _ = configured(monkeypatch, result={"model": selected._provider.model_name,
        "done": True, "done_reason": "stop", "response": token})
    with pytest.raises(SecurityInspectionRejected):
        selected.generate("untrusted original", trace_id="fixture", canary_token=token)


@pytest.mark.parametrize("flag", [True, False, "true", 1, None])
def test_canary_enablement_is_trusted_strict_boolean_not_http_input(tmp_path, flag):
    from test_gateway_approval_config import configured as gateway_config
    from test_gateway_approval_config import load
    data = gateway_config(tmp_path, enabled=False)
    data["prompt_canary_enabled"] = flag
    if type(flag) is bool:
        selected = load(tmp_path, data)
        assert selected["prompt_canary_enabled"] is flag and selected["owned_model"] is None
        selected["audit"].close()
    else:
        with pytest.raises(ValueError):
            load(tmp_path, data)
        assert not (tmp_path / "audit.private.jsonl").exists()
