"""Synthetic ASGI HTTPS scopes and fixture backend; no native model or identity."""
import json
import uuid
from datetime import timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from test_gateway_api import FixtureBackend, MemoryAudit, chat_body, headers
from test_gateway_auth import TEST_ONLY_KEY, token
from test_gateway_rag import NOW

from analyzer.ai.gateway.api import create_gateway
from analyzer.ai.gateway.audit import GatewayAuditLog
from analyzer.ai.gateway.auth import JwtTrust
from analyzer.ai.gateway.restoration import RestorationStore

SYNTHETIC_EMAIL = "fixture" + "@example.invalid"


@pytest.fixture
def prepared(tmp_path, request):
    moment = [NOW]
    store = RestorationStore(ttl_seconds=getattr(request, "param", 120), max_sessions=4,
        allowed_roles=frozenset({"tier1_analyst"}), clock=lambda: moment[0])
    audit = GatewayAuditLog(tmp_path / "gateway.private.jsonl")
    backend = FixtureBackend("관측 사용자: [PII_EMAIL_1]")
    trust = JwtTrust("https://synthetic.invalid/issuer", "soc-ai-gateway", TEST_ONLY_KEY,
                    frozenset({"tier1_analyst", "tier3_admin"}))
    app = create_gateway(trust=trust, audit=audit, backend=backend, restoration=store,
        allowed_chat_roles=frozenset({"tier1_analyst"}), clock=lambda: moment[0], allowed_hosts=("testserver",))
    with TestClient(app, base_url="https://testserver", raise_server_exceptions=False) as client:
        yield SimpleNamespace(client=client, app=app, store=store, audit=audit, backend=backend,
                              moment=moment, audit_path=tmp_path / "gateway.private.jsonl")
    store.close()
    audit.close()


def generate(ctx):
    response = ctx.client.post("/v1/chat/completions", json=chat_body(SYNTHETIC_EMAIL), headers=headers())
    assert response.status_code == 200, response.text
    body = response.json()
    assert SYNTHETIC_EMAIL not in response.text and body["model_executed"] is False
    assert body["inspection"]["restoration_permitted"] is True
    descriptor = body["inspection"]["restoration"]
    assert descriptor["request_id"] == body["id"]
    assert descriptor["expires_at"].endswith("Z")
    return descriptor


def restore(ctx, descriptor, *, auth=None, close=False):
    path = "/v1/chat/completions/" + descriptor["request_id"] + "/restore" + ("/close" if close else "")
    return ctx.client.post(path, json={"input_sha256": descriptor["input_sha256"],
        "output_sha256": descriptor["output_sha256"]}, headers=headers() if auth is None else auth)


def test_plaintext_is_authorized_once_no_store_and_source_trace_is_audited(prepared):
    selected = generate(prepared)
    response = restore(prepared, selected)
    assert response.status_code == 200 and response.json()["content"] == "관측 사용자: " + SYNTHETIC_EMAIL
    assert response.json()["one_time"] is True and response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"
    repeated = restore(prepared, selected)
    assert repeated.status_code == 403 and SYNTHETIC_EMAIL not in repeated.text
    raw = prepared.audit_path.read_bytes()
    assert SYNTHETIC_EMAIL.encode() not in raw
    records = [json.loads(json.loads(line)["detail"]) for line in raw.splitlines()]
    linked = [r for r in records if r["route"] == "RESTORE"]
    assert linked and all(r["schema_version"] == 2 and r["related_request_id"] == selected["request_id"] for r in linked)
    assert all(r["model_executed"] is False and r["backend_attempted"] is False for r in linked)
    assert len(prepared.backend.calls) == 1


@pytest.mark.parametrize("kind", ["user", "tenant", "role"])
def test_foreign_claims_cannot_read_or_delete_another_owners_session(prepared, kind):
    selected = generate(prepared)
    if kind == "tenant":
        auth = headers(tenant="other-tenant")
    elif kind == "role":
        auth = headers(roles=["tier3_admin"])
    else:
        epoch = int(NOW.timestamp())
        auth = {"Authorization": "Bearer " + token({"iss": "https://synthetic.invalid/issuer", "aud": "soc-ai-gateway",
            "sub": "other-fixture-user", "tenant_id": "tenant-a", "roles": ["tier1_analyst"],
            "iat": epoch - 60, "nbf": epoch - 60, "exp": epoch + 60})}
    assert restore(prepared, selected, auth=auth).status_code == 403
    assert restore(prepared, selected, auth=auth, close=True).status_code == 403
    assert restore(prepared, selected).status_code == 200


def test_expired_auth_does_not_return_plaintext_and_expired_crypto_is_cleaned(prepared):
    selected = generate(prepared)
    prepared.moment[0] = NOW + timedelta(minutes=2)
    response = restore(prepared, selected)
    assert response.status_code == 403 and SYNTHETIC_EMAIL not in response.text
    assert prepared.store._sessions == {}


def test_explicit_close_drops_keys_without_decrypt_or_new_generation(prepared):
    selected = generate(prepared)
    assert restore(prepared, selected, close=True).status_code == 200
    assert prepared.store._sessions == {} and restore(prepared, selected).status_code == 403
    assert len(prepared.backend.calls) == 1


def test_changed_hash_denies_and_cannot_return_plaintext(prepared):
    selected = generate(prepared)
    invalid = dict(selected, output_sha256="0" * 64)
    assert restore(prepared, invalid).status_code == 403
    assert restore(prepared, selected).status_code == 403


def test_plain_http_restore_is_denied_without_consuming_https_capability(prepared):
    selected = generate(prepared)
    with TestClient(prepared.app, base_url="http://testserver", raise_server_exceptions=False) as http:
        response = http.post("/v1/chat/completions/" + selected["request_id"] + "/restore",
            json={"input_sha256": selected["input_sha256"], "output_sha256": selected["output_sha256"]}, headers=headers())
    assert response.status_code == 403 and response.json()["error"] == "GATEWAY_RESTORATION_TLS_REQUIRED"
    assert restore(prepared, selected).status_code == 200


def test_audit_failure_after_model_result_destroys_uncommitted_map(prepared, monkeypatch):
    original = prepared.audit.append_many
    failed_batches = []

    def failing(events):
        if any(event["reason_code"] == "GATEWAY_OUTPUT_ALLOWED" for event in events):
            failed_batches.append(True)
            raise OSError("SYNTHETIC_PRIVATE_ERROR")
        return original(events)

    monkeypatch.setattr(prepared.audit, "append_many", failing)
    response = prepared.client.post("/v1/chat/completions", json=chat_body(SYNTHETIC_EMAIL), headers=headers())
    assert response.status_code == 503 and prepared.store._sessions == {}
    assert SYNTHETIC_EMAIL not in response.text and len(prepared.backend.calls) == 1
    assert failed_batches  # Failure injection reached the active batch boundary.


def test_audit_failure_withholds_already_consumed_plaintext(prepared, monkeypatch):
    selected = generate(prepared)
    original = prepared.audit.append

    def failing(event):
        if event["reason_code"] == "GATEWAY_RESTORATION_RELEASE_PREPARED":
            raise OSError("SYNTHETIC_PRIVATE_ERROR")
        return original(event)

    monkeypatch.setattr(prepared.audit, "append", failing)
    response = restore(prepared, selected)
    assert response.status_code == 503 and SYNTHETIC_EMAIL not in response.text
    monkeypatch.setattr(prepared.audit, "append", original)
    assert restore(prepared, selected).status_code == 403


@pytest.mark.parametrize("prepared", [1], indirect=True)
def test_session_expiry_during_final_audit_withholds_plaintext_even_when_jwt_is_valid(prepared, monkeypatch):
    selected = generate(prepared)
    original = prepared.audit.append
    # The configured session lasts 1s; the JWT remains valid for 60s.

    def delayed(event):
        original(event)
        if event["reason_code"] == "GATEWAY_RESTORATION_RELEASE_PREPARED":
            prepared.moment[0] = NOW + timedelta(seconds=2)

    monkeypatch.setattr(prepared.audit, "append", delayed)
    response = restore(prepared, selected)
    assert response.status_code == 403 and SYNTHETIC_EMAIL not in response.text
    assert restore(prepared, selected).status_code == 403 and len(prepared.backend.calls) == 1


def test_review_assets_use_self_only_csp_without_arbitrary_file_access(prepared):
    for path, mime in [("/review", "text/html"), ("/static/review.js", "application/javascript"),
                       ("/static/review.css", "text/css")]:
        response = prepared.client.get(path)
        assert response.status_code == 200 and response.headers["content-type"].startswith(mime)
        assert "connect-src 'self'" in response.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]
        assert response.headers["cache-control"] == "no-store"
    assert prepared.client.get("/static/../../config/ai-gateway.example.json").status_code == 404


def test_bad_resource_or_extra_body_cannot_consume_a_session(prepared):
    selected = generate(prepared)
    bad = prepared.client.post("/v1/chat/completions/not-a-uuid/restore", json={}, headers=headers())
    assert bad.status_code == 400 and "not-a-uuid" not in bad.text
    invalid = prepared.client.post("/v1/chat/completions/" + selected["request_id"] + "/restore",
        json={"input_sha256": selected["input_sha256"], "output_sha256": selected["output_sha256"],
              "content": "arbitrary caller text"}, headers=headers())
    assert invalid.status_code == 400 and restore(prepared, selected).status_code == 200


def test_restoration_absent_is_a_uniform_denial_without_session_probe():
    app = create_gateway(audit=MemoryAudit(), trust=JwtTrust("https://synthetic.invalid/issuer", "soc-ai-gateway",
        TEST_ONLY_KEY, frozenset({"tier1_analyst"})), clock=lambda: NOW, allowed_hosts=("testserver",))
    with TestClient(app, base_url="https://testserver", raise_server_exceptions=False) as client:
        response = client.post("/v1/chat/completions/" + str(uuid.uuid4()) + "/restore",
            json={"input_sha256": "1" * 64, "output_sha256": "2" * 64}, headers=headers())
    assert response.status_code == 403
