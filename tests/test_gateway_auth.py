"""Synthetic JWT verifier tests; no issuer, model, network or service runs.

The deterministic key below is test-only and not a deployable JWT credential.
"""
import base64
import hashlib
import hmac
import json
from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.ai.gateway.auth import (
    AuthenticatedPrincipal,
    GatewayAuthenticationError,
    JwtTrust,
    verify_bearer,
)

NOW = datetime(2026, 11, 29, tzinfo=UTC)
EPOCH = int(NOW.timestamp())
TEST_ONLY_KEY = b"synthetic-test-only-hs256-key-0000"


def trust(**changes):
    values = {"issuer": "https://synthetic.invalid/issuer", "audience": "soc-ai-gateway",
              "key": TEST_ONLY_KEY, "allowed_roles": frozenset({"SOC_ANALYST", "SOC_LEAD"})}
    return JwtTrust(**(values | changes))


def claims(**changes):
    return {"iss": "https://synthetic.invalid/issuer", "aud": "soc-ai-gateway",
            "sub": "fixture-analyst", "tenant_id": "tenant-fixture", "roles": ["SOC_ANALYST"],
            "iat": EPOCH - 60, "nbf": EPOCH - 60, "exp": EPOCH + 60} | changes


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def token(payload=None, *, header=None, key=TEST_ONLY_KEY, raw_claims=None, raw_header=None):
    head = b64(raw_header if raw_header is not None else json.dumps(
        {"alg": "HS256", "typ": "JWT"} if header is None else header).encode())
    body = b64(raw_claims if raw_claims is not None else json.dumps(claims() if payload is None else payload).encode())
    signature = b64(hmac.new(key, (head + "." + body).encode(), hashlib.sha256).digest())
    return head + "." + body + "." + signature


def denied(value, selected_trust=None, *, now=NOW):
    with pytest.raises(GatewayAuthenticationError) as caught:
        verify_bearer(value, trust() if selected_trust is None else selected_trust, now=now)
    error = caught.value
    assert str(error) == "GATEWAY_AUTHENTICATION_FAILED"
    assert error.__context__ is None and error.__cause__ is None and vars(error) == {}


def test_exact_signature_and_claims_return_immutable_tenant_principal():
    principal = verify_bearer("Bearer " + token(), trust(), now=NOW)
    assert principal == AuthenticatedPrincipal("fixture-analyst", "tenant-fixture",
        frozenset({"SOC_ANALYST"}), "https://synthetic.invalid/issuer", EPOCH + 60)
    with pytest.raises(FrozenInstanceError):
        principal.tenant_id = "other"
    assert "synthetic-test-only" not in repr(trust()) and "key=" not in repr(trust())
    assert verify_bearer("bearer " + token(), trust(), now=NOW) == principal


@pytest.mark.parametrize("authorization", [None, 1, "", "Basic abc", "Bearer", "Bearer ",
    " Bearer a.b.c", "Bearer  a.b.c", "Bearer\ta.b.c", "Bearer a.b.c ", "Bearer a.b.c\n",
    "Bearer a.b.c,d.e.f", "Bearer " + "a" * 8192])
def test_missing_ambiguous_or_oversized_authorization_has_fixed_failure(authorization):
    denied(authorization)


@pytest.mark.parametrize("header", [{"alg": "none", "typ": "JWT"}, {"alg": "RS256", "typ": "JWT"},
    {"alg": "hs256", "typ": "JWT"}, {"alg": "HS256"}, {"alg": "HS256", "typ": "at+jwt"},
    {"alg": "HS256", "typ": "JWT", "kid": "outside"},
    {"alg": "HS256", "typ": "JWT", "jku": "https://synthetic.invalid/key"},
    {"alg": "HS256", "typ": "JWT", "x5u": "https://synthetic.invalid/cert"},
    {"alg": "HS256", "typ": "JWT", "crit": []}])
def test_fixed_algorithm_and_exact_header_reject_confusion_and_external_key_selection(header):
    denied("Bearer " + token(header=header))


def test_duplicate_json_and_nonfinite_are_rejected_even_when_signed_with_trusted_key():
    raw = json.dumps(claims()).encode()
    for bad in [raw[:-1] + b',"sub":"other"}', raw.replace(b'"roles": ["SOC_ANALYST"]', b'"roles": [NaN]'),
                raw.replace(str(EPOCH + 60).encode(), b'Infinity'), b'[]', b'null', b'\xff']:
        denied("Bearer " + token(raw_claims=bad))
    denied("Bearer " + token(raw_header=b'{"alg":"none","alg":"HS256","typ":"JWT"}'))


def test_wrong_signature_tampering_truncation_and_noncanonical_base64_are_rejected():
    signed = token()
    denied("Bearer " + token(key=b"different-synthetic-test-key-00000"))
    head, body, sig = signed.split(".")
    denied("Bearer " + head + "." + b64(json.dumps(claims(sub="other")).encode()) + "." + sig)
    for bad in [signed + "=", head + "=." + body + "." + sig, head + "." + body + "=." + sig,
                head + "." + body + ".", head + "." + body + "." + sig[:-1], signed + ".x"]:
        denied("Bearer " + bad)
    # A 32-byte signature has two pad bits; alternate last characters may decode
    # to the same bytes but are outside the one canonical compact representation.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    changed = sig[:-1] + alphabet[alphabet.index(sig[-1]) | 1]
    assert changed != sig
    denied("Bearer " + head + "." + body + "." + changed)


@pytest.mark.parametrize("changes", [{"iss": "other"}, {"aud": "other"}, {"aud": ["soc-ai-gateway"]},
    {"sub": ""}, {"sub": " actor"}, {"sub": "a\nactor"}, {"sub": "s" * 129},
    {"tenant_id": ""}, {"tenant_id": None}, {"tenant_id": "tenant\u200b"},
    {"roles": []}, {"roles": "SOC_ANALYST"}, {"roles": ["SOC_ANALYST", "SOC_ANALYST"]},
    {"roles": ["SOC_ANALYST", "ADMIN"]}, {"roles": ["soc_analyst"]},
    {"roles": ["SOC_ANALYST", True]}, {"admin": True}])
def test_exact_issuer_audience_identity_and_roles_have_no_alias_or_extra_claim_authority(changes):
    denied("Bearer " + token(claims(**changes)))


@pytest.mark.parametrize("field", ["iss", "aud", "sub", "tenant_id", "roles", "iat", "nbf", "exp"])
def test_all_profile_claims_are_required(field):
    data = claims();data.pop(field)
    denied("Bearer " + token(data))


@pytest.mark.parametrize("changes", [{"exp": EPOCH}, {"exp": EPOCH - 1}, {"iat": EPOCH + 1},
    {"nbf": EPOCH + 1}, {"nbf": EPOCH - 61}, {"iat": EPOCH - 3601},
    {"exp": True}, {"iat": False}, {"nbf": True}, {"exp": float(EPOCH + 60)},
    {"iat": str(EPOCH - 60)}, {"nbf": None}, {"iat": -1}, {"exp": 2**63}])
def test_numeric_dates_expiry_future_and_maximum_lifetime_fail_closed_without_skew(changes):
    denied("Bearer " + token(claims(**changes)))


def test_time_edges_and_explicit_shorter_server_lifetime():
    data = claims(iat=EPOCH, nbf=EPOCH, exp=EPOCH + 3600)
    assert verify_bearer("Bearer " + token(data), trust(), now=NOW).expires_at == EPOCH + 3600
    denied("Bearer " + token(data), trust(max_token_lifetime_seconds=3599))
    denied("Bearer " + token(), now=NOW.replace(tzinfo=None))
    denied("Bearer " + token(), now=NOW + timedelta(seconds=60))


@pytest.mark.parametrize("changes", [{"issuer": ""}, {"audience": " "}, {"key": b"short"},
    {"key": bytearray(TEST_ONLY_KEY)}, {"allowed_roles": {"SOC_ANALYST"}},
    {"allowed_roles": frozenset()}, {"max_token_lifetime_seconds": True},
    {"max_token_lifetime_seconds": 0}, {"max_token_lifetime_seconds": 3601}])
def test_invalid_server_trust_is_not_replaced_with_defaults(changes):
    with pytest.raises(GatewayAuthenticationError, match="^GATEWAY_AUTHENTICATION_FAILED$"):
        trust(**changes)


def test_decoding_bounds_deep_json_and_foreign_trust_refuse_without_external_calls():
    denied("Bearer " + token(raw_header=b'{"alg":"HS256","typ":"JWT","x":"' + b'a' * 300 + b'"}'))
    denied("Bearer " + token(raw_claims=b'{"x":' + b'[' * 1100 + b'0' + b']' * 1100 + b'}'))
    denied("Bearer " + token(raw_claims=b'{"x":"' + b'a' * 5000 + b'"}'))
    with pytest.raises(GatewayAuthenticationError):
        verify_bearer("Bearer " + token(), object(), now=NOW)
