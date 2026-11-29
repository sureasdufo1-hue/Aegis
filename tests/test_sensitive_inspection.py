"""Synthetic-only coverage for the narrow deterministic inspector.

These strings are manufactured fixtures, not live accounts or credentials.
No provider, network, file, model, or credential-validity operation is used.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from analyzer.ai.sensitive_inspection import (
    MAX_TEXT_BYTES,
    SECRET_RULE_NAMES,
    SensitiveInspectionError,
    TokenVault,
    inspect_sensitive_text,
)

_SECRET_FIXTURES = {
    "SEC-01": "AKIA" + "A1" * 8,
    "SEC-02": "aws_secret_access_key=" + "A1b2" * 10,
    "SEC-03": json.dumps({"type": "service_account", "private_key": "synthetic-private-material"}),
    "SEC-04": "https://example.invalid/blob?sv=2020-01-01&sp=r&sig=" + "A1b2" * 11 + "%3D",
    "SEC-05": "sk-proj-" + "synthetic" * 5,
    "SEC-06": "sk-ant-api03-" + "synthetic" * 5,
    "SEC-07": "hf_" + "synthetic" * 4,
    "SEC-08": "cohere_api_key=" + "synthetic" * 4,
    "SEC-09": "-----BEGIN RSA PRIVATE KEY-----\nsynthetic-only\n-----END RSA PRIVATE KEY-----",
    "SEC-10": "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-only\n-----END OPENSSH PRIVATE KEY-----",
    "SEC-11": "-----BEGIN PGP PRIVATE KEY BLOCK-----\nsynthetic-only\n-----END PGP PRIVATE KEY BLOCK-----",
    "SEC-12": "ghp_" + "synthetic" * 4,
    "SEC-13": "glpat-" + "synthetic" * 4,
    "SEC-14": "https://hooks.slack.com/services/T00000000/B00000000/" + "synthetic" * 3,
    "SEC-15": "xoxb-000000000000-000000000000-" + "synthetic" * 3,
    "SEC-16": "jdbc:postgresql://example.invalid:5432/synthetic_db",
    "SEC-17": "postgresql://synthetic:manufactured@example.invalid/db",
    "SEC-18": "redis://:manufactured@example.invalid:6379/0",
    "SEC-19": "jwt_signing_key=" + "synthetic" * 4,
    "SEC-20": "password=manufactured-not-a-live-credential",
}
_PUBLIC_KEYS = {
    "decision", "sanitized_text", "pii_count", "secret_count", "rule_ids",
    "content_sha256", "content_bytes",
}


@pytest.mark.parametrize("rule_id", sorted(_SECRET_FIXTURES))
def test_each_approved_secret_category_blocks_without_content(rule_id):
    raw = _SECRET_FIXTURES[rule_id]
    result = inspect_sensitive_text(raw)
    assert set(result) == _PUBLIC_KEYS
    assert result["decision"] == "BLOCK"
    assert result["sanitized_text"] is None
    assert result["secret_count"] == 1
    assert rule_id in result["rule_ids"]
    assert result["content_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    assert result["content_bytes"] == len(raw.encode())
    assert raw not in json.dumps(result, ensure_ascii=False)


def test_exact_twenty_rule_categories_do_not_rename_service_key_or_signing_key():
    assert set(SECRET_RULE_NAMES) == set(_SECRET_FIXTURES)
    assert len(SECRET_RULE_NAMES) == 20
    assert SECRET_RULE_NAMES["SEC-03"] == "GCP Service Account Key"
    assert SECRET_RULE_NAMES["SEC-19"] == "JWT Signing Key"


@pytest.mark.parametrize(("raw", "rule_id", "token_type"), [
    ("900101-1234568", "PII-001", "RRN"),
    ("010-1234-5678", "PII-002", "PHONE"),
    ("synthetic@example.invalid", "PII-003", "EMAIL"),
    ("4111-1111-1111-1111", "PII-004", "CARD"),
    ("계좌번호: 110-123-456789", "PII-005", "BANK"),
    ("여권번호: M123A4567", "PII-006", "PASSPORT"),
])
def test_six_pii_categories_mask_with_seven_field_metadata(raw, rule_id, token_type):
    result = inspect_sensitive_text(raw)
    assert set(result) == _PUBLIC_KEYS
    assert result["decision"] == "MASK"
    assert result["pii_count"] == 1
    assert result["secret_count"] == 0
    assert result["rule_ids"] == [rule_id]
    assert f"[PII_{token_type}_1]" in result["sanitized_text"]
    assert result["content_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    assert result["content_bytes"] == len(raw.encode())


@pytest.mark.parametrize("raw", ["900101-5234568", "000229-3234567"])
def test_frn_and_valid_leap_day_do_not_require_pre_2020_checksum(raw):
    result = inspect_sensitive_text(raw)
    assert result["decision"] == "MASK"
    assert result["rule_ids"] == ["PII-001"]


@pytest.mark.parametrize("raw", [
    "전화: +82 10 1234 5678", "02-123-4567", "01012345678",
    "여권번호: M12345678", "운전면허번호: 11-23-123456-78",
    "driver_license_number=11-23-123456-78", "bank_account_number=110123456789 next",
    "bank account: 110-123-456789",
])
def test_supported_subtypes_and_labelled_bank_trailing_text(raw):
    result = inspect_sensitive_text(raw)
    assert result["decision"] == "MASK"
    assert result["pii_count"] == 1


@pytest.mark.parametrize(("count", "decision"), [(4, "MASK"), (5, "BLOCK")])
def test_occurrences_not_distinct_values_control_four_five_boundary(count, decision):
    value = "repeat@example.invalid"
    result = inspect_sensitive_text(" | ".join([value] * count))
    assert result["pii_count"] == count
    assert result["decision"] == decision
    if decision == "MASK":
        assert value not in result["sanitized_text"]
        for number in range(1, count + 1):
            assert f"[PII_EMAIL_{number}]" in result["sanitized_text"]
    else:
        assert result["sanitized_text"] is None


def test_phone_and_labelled_bank_overlap_is_one_occurrence_both_rules_retained():
    raw = "계좌번호: 010-1234-5678"
    result = inspect_sensitive_text(raw)
    assert result["pii_count"] == 1
    assert result["rule_ids"] == ["PII-002", "PII-005"]
    assert result["sanitized_text"] == "계좌번호: [PII_PHONE_1]"


def test_overlapping_secret_rules_count_once_and_repeated_secret_elsewhere_twice():
    value = _SECRET_FIXTURES["SEC-05"]
    result = inspect_sensitive_text("openai_api_key=" + value + "\n" + value)
    assert result["decision"] == "BLOCK"
    assert result["secret_count"] == 2
    assert result["rule_ids"] == ["SEC-05"]


def test_anthropic_prefix_is_not_also_openai_classification():
    result = inspect_sensitive_text(_SECRET_FIXTURES["SEC-06"])
    assert result["rule_ids"] == ["SEC-06"]


def test_secret_always_blocks_before_mask_or_vault_retention():
    with TokenVault() as vault:
        raw = "synthetic@example.invalid password=manufactured"
        result = inspect_sensitive_text(raw, vault=vault)
        assert result["decision"] == "BLOCK"
        assert result["pii_count"] == 1
        assert result["sanitized_text"] is None
        assert vault._entries == {}


def test_normal_typed_observation_metadata_is_not_high_entropy_or_bank_pii():
    context = {
        "input_sha256": "a1b2c3d4" * 8,
        "source_context_sha256": "d4c3b2a1" * 8,
        "boot_id": "509f1234-abcd-4123-8123-001122334455",
        "work_id": "2e236805-04ad-450c-94fb-2759323cb68b",
        "timestamp": "2026-11-29T05:06:07.123456+00:00",
        "manager_alert_id": "1795866536.63148",
        "src_ip": "10.77.20.20", "dst_ip": None,
        "agent_ip": "10.77.30.20", "src_port": 51234,
        "rule_id": "5760", "cve_id": "CVE-2014-0160",
        "version": "3.0.13-0ubuntu3.16", "package": "libssl3t64",
        "password_count": 1, "password_sha256": "f" * 64,
        "jwt_signing_key_status": "NOT_VERIFIED", "secret_count": 0,
        "bank_account_count": 0, "protocol": "TCP", "sid": 9020001,
    }
    raw = json.dumps(context, ensure_ascii=False, sort_keys=True)
    result = inspect_sensitive_text(raw)
    assert result["decision"] == "ALLOW"
    assert result["sanitized_text"] == raw
    assert result["pii_count"] == result["secret_count"] == 0
    assert result["rule_ids"] == []


@pytest.mark.parametrize("raw", [
    "900231-1234567",  # Invalid calendar date, not an identity validity claim.
    "4111-1111-1111-1112",  # Invalid Luhn.
    "reference=110123456789",  # No bank-account context.
    "account_number=1234567890",  # A generic account ID is not bank context.
    "JWT bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signature",
    '{"type":"service_account","private_key_id":"synthetic-metadata-only"}',
    "API format names: AWS Secret Key / JWT Signing Key / password / glpat-",
    "192.168.100.100 10.77.30.20 2026-11-29T11:48:56+0000 CVE-2026-12345",
])
def test_normal_format_metadata_invalid_checksums_and_distinct_secret_types(raw):
    assert inspect_sensitive_text(raw)["decision"] == "ALLOW"


def test_optional_vault_roundtrip_is_explicit_ciphertext_only_and_distinct_tokens():
    # '=' belongs to an RFC-style local part; ':' + space makes these labels
    # unambiguous without narrowing the inspector's supported email shapes.
    raw = "a: synthetic@example.invalid b: synthetic@example.invalid"
    with TokenVault() as vault:
        result = inspect_sensitive_text(raw, vault=vault)
        assert result["sanitized_text"] == "a: [PII_EMAIL_1] b: [PII_EMAIL_2]"
        assert vault.restore(result["sanitized_text"]) == raw
        assert "synthetic@example.invalid" not in repr(vault)
        assert b"synthetic@example.invalid" not in b"".join(
            ciphertext for _, ciphertext in vault._entries.values()
        )
        assert set(result) == _PUBLIC_KEYS
        assert all(isinstance(value, tuple) for value in vault._entries.values())
    assert vault._entries == {}
    with pytest.raises(SensitiveInspectionError, match="^SENSITIVE_INSPECTION_FAILED$"):
        vault.restore(result["sanitized_text"])


def test_vault_tokens_do_not_collide_with_existing_or_previous_request_tokens():
    with TokenVault() as vault:
        one = inspect_sensitive_text("[PII_EMAIL_1] a@example.invalid", vault=vault)
        two = inspect_sensitive_text("b@example.invalid", vault=vault)
        assert one["sanitized_text"] == "[PII_EMAIL_1] [PII_EMAIL_2]"
        assert two["sanitized_text"] == "[PII_EMAIL_3]"
        assert vault.restore(two["sanitized_text"]) == "b@example.invalid"
        with pytest.raises(SensitiveInspectionError, match="^SENSITIVE_INSPECTION_FAILED$"):
            vault.restore("[PII_EMAIL_999]")


def test_without_vault_no_restoration_map_is_created_or_returned():
    result = inspect_sensitive_text("synthetic@example.invalid")
    assert result["sanitized_text"] == "[PII_EMAIL_1]"
    assert set(result) == _PUBLIC_KEYS
    assert "synthetic@example.invalid" not in json.dumps(result)


def test_bulk_pii_does_not_retain_a_vault_mapping():
    with TokenVault() as vault:
        result = inspect_sensitive_text(" ".join(["a@example.invalid"] * 5), vault=vault)
        assert result["decision"] == "BLOCK"
        assert vault._entries == {}


def test_unlabelled_bearer_jwt_is_not_misclassified_as_a_jwt_signing_key():
    raw = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.signature"
    result = inspect_sensitive_text(raw)
    assert "SEC-19" not in result["rule_ids"]
    assert result["decision"] == "ALLOW"  # Other gateway bearer-token policy is separate.


def test_gcp_api_key_is_not_misclassified_as_service_account_private_key():
    raw = "gcp_api_key=AIza" + "synthetic" * 4
    result = inspect_sensitive_text(raw)
    assert "SEC-03" not in result["rule_ids"]


def test_a_zero_length_secret_value_is_not_a_secret_occurrence():
    assert inspect_sensitive_text('password=""')["decision"] == "ALLOW"
    assert inspect_sensitive_text('{"password":null}')["decision"] == "ALLOW"


@pytest.mark.parametrize("raw", [None, b"text", 1, "\ud800", "before\x00after", "x" * (MAX_TEXT_BYTES + 1), "가" * (MAX_TEXT_BYTES // 3 + 1)], ids=[
    "none", "bytes", "integer", "surrogate", "nul", "oversize-ascii", "oversize-utf8",
])
def test_invalid_or_oversize_input_fails_with_fixed_content_free_exception(raw):
    with pytest.raises(SensitiveInspectionError) as failure:
        inspect_sensitive_text(raw)
    assert str(failure.value) == "SENSITIVE_INSPECTION_FAILED"
    assert failure.value.args == ("SENSITIVE_INSPECTION_FAILED",)


def test_scanner_error_is_fixed_and_never_allows_dispatch(monkeypatch):
    def fail(_text):
        raise RuntimeError("sensitive synthetic-only detail must not be reflected")

    monkeypatch.setattr("analyzer.ai.sensitive_inspection._pii_spans", fail)
    with pytest.raises(SensitiveInspectionError) as failure:
        inspect_sensitive_text("safe metadata")
    assert str(failure.value) == "SENSITIVE_INSPECTION_FAILED"


def test_invalid_vault_object_is_rejected_without_using_its_methods():
    class UntrustedVault:
        def _mask(self, *_args):
            raise AssertionError("must not run")

    with pytest.raises(SensitiveInspectionError, match="^SENSITIVE_INSPECTION_FAILED$"):
        inspect_sensitive_text("a@example.invalid", vault=UntrustedVault())
