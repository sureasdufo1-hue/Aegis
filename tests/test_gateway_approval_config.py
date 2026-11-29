"""Trusted-config parsing only; fixture TLS files are never served."""
import hashlib
import json

import pytest

from scripts.run_ai_gateway import load_gateway


def configured(tmp_path, *, enabled=True):
    key = tmp_path / "synthetic-jwt.key"
    key.write_bytes(b"synthetic-test-key-not-for-deployment-01")
    certificate, tls_key = tmp_path / "synthetic.crt", tmp_path / "synthetic-tls.key"
    certificate.write_bytes(b"SYNTHETIC_CONFIG_FIXTURE_NOT_A_CERTIFICATE")
    tls_key.write_bytes(b"SYNTHETIC_CONFIG_FIXTURE_NOT_A_PRIVATE_KEY")
    data = {"schema_version": 1, "jwt": {"issuer": "https://synthetic.invalid/hitl", "audience": "synthetic-hitl",
        "key_file": str(key), "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
        "allowed_roles": ["request", "review"], "max_token_lifetime_seconds": 3600},
        "audit_log": str(tmp_path / "audit.private.jsonl"), "tls": {"certificate_file": str(certificate),
        "private_key_file": str(tls_key)}, "rag": None, "allowed_chat_roles": [], "owned_model": None}
    if enabled:
        data["hitl"] = {"approval_store": str(tmp_path / "approval.private.json"),
            "tenant_id": "synthetic-tenant",
            "allow_request_roles": ["request"], "allow_review_roles": ["review"], "execution_mode": "DRY_RUN",
            "proposals": [{"proposal_id": "SYNTHETIC-PROP", "incident_id": "SYNTHETIC-INC",
                "action_type": "BLOCK_IP", "target": "10.77.20.20", "direction": "INBOUND", "duration_minutes": 60,
                "rule_syntax_preview": "nft add rule inet filter input ip saddr 10.77.20.20 counter drop",
                "rationale": "Synthetic registered proposal; no live operation"}]}
    return data


def load(tmp_path, data):
    path = tmp_path / "gateway.private.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_gateway(path)


@pytest.mark.parametrize("off", ["omitted", "null"])
def test_legacy_config_stays_model_and_hitl_disabled_without_creating_approval_file(tmp_path, off):
    data = configured(tmp_path, enabled=False)
    if off == "null":
        data["hitl"] = None
    selected = load(tmp_path, data)
    assert selected["hitl"] is None and selected["owned_model"] is None
    assert not (tmp_path / "approval.private.json").exists()
    selected["audit"].close()


def test_explicit_pinned_catalogue_enables_only_local_review_not_model_or_execution(tmp_path):
    selected = load(tmp_path, configured(tmp_path))
    assert selected["hitl"].available and selected["owned_model"] is None
    assert not (tmp_path / "approval.private.json").exists()
    selected["audit"].close()


@pytest.mark.parametrize("mutation", ["broader-role", "duplicate-role", "duplicate-proposal", "live", "mock",
    "unregistered-field", "protected-target", "noninteger-duration"])
def test_invalid_trust_catalogue_and_modes_fail_before_audit_creation(tmp_path, mutation):
    data = configured(tmp_path)
    hitl = data["hitl"]
    if mutation == "broader-role":
        hitl["allow_review_roles"] = ["not-in-jwt-trust"]
    elif mutation == "duplicate-role":
        hitl["allow_request_roles"] = ["request", "request"]
    elif mutation == "duplicate-proposal":
        hitl["proposals"].append(dict(hitl["proposals"][0]))
    elif mutation in {"live", "mock"}:
        hitl["execution_mode"] = mutation.upper()
    elif mutation == "unregistered-field":
        hitl["proposals"][0]["reviewer"] = "caller-selected"
    elif mutation == "protected-target":
        hitl["proposals"][0]["target"] = "10.77.10.1"
    else:
        hitl["proposals"][0]["duration_minutes"] = True
    with pytest.raises((ValueError, TypeError)):
        load(tmp_path, data)
    assert not (tmp_path / "audit.private.jsonl").exists()
    assert not (tmp_path / "approval.private.json").exists()
