"""Manufactured-only MASK preparation fixtures; no model, network or runtime."""
from __future__ import annotations

import hashlib
import json
from copy import deepcopy

import pytest

from analyzer.ai import masked_preparation as masking
from analyzer.ai.dispatch_security import SecurityInspectionRejected

EMAIL = "synthetic@example.invalid"


def payload(context, _references):
    return {"model": "PREPARATION_ONLY", "system": "근거를 구분하는 한국어 조사 초안입니다.",
            "prompt": json.dumps({"facts": context.get("facts", [])}, ensure_ascii=False),
            "format": {"type": "object"}, "options": {"num_ctx": 8192}}


def metadata(context):
    return context["ai_input_masking"]


def no_dispatch(error):
    assert error.details == {"generate_request_dispatched": False, "generate_response_received": False,
        "model_executed": False, "execution_outcome": "NOT_DISPATCHED", "fallback_used": False}
    assert error.audit["raw_content_saved"] is False
    assert EMAIL not in str(error) + json.dumps(error.audit)


def test_no_pii_preserves_exact_objects_bytes_and_never_creates_a_vault(monkeypatch):
    context = {"facts": ["관측 시각과 현재 신원은 별도입니다."], "asset_id": "soc-victim",
               "src_ip": "10.77.20.20", "timestamp": "2026-11-29T01:02:03Z", "sha256": "a" * 64}
    references = [{"id": "O1", "text": "원천 metadata", "sha256": "b" * 64}]
    original = json.dumps([context, references], ensure_ascii=False)
    monkeypatch.setattr(masking, "TokenVault", lambda: pytest.fail("No PII must not instantiate a vault"))
    clean, refs = masking.mask_briefing_input(context, references, payload_builder=payload)
    assert clean is context and refs is references
    assert json.dumps([clean, refs], ensure_ascii=False) == original
    assert masking.validate_masking_metadata(clean) is None and masking.issued_mask_tokens(clean) == ()


@pytest.mark.parametrize("text,kind", [
    ("900101-1234568", "RRN"), ("010-1234-5678", "PHONE"), (EMAIL, "EMAIL"),
    ("4111-1111-1111-1111", "CARD"), ("계좌번호: 110-123-456789", "BANK"),
    ("여권번호: M123A4567", "PASSPORT"), ("운전면허번호: 11-23-123456-78", "LICENCE"),
])
def test_supported_pii_is_replaced_before_fingerprinting_without_source_identity_changes(text, kind):
    context = {"facts": [text], "asset_id": "soc-victim", "reference_id": "O1", "sha256": "a" * 64,
               "src_ip": "10.77.20.20", "timestamp": "2026-11-29T01:02:03Z", "sid": 9020001}
    references = [{"id": "O1", "sha256": "b" * 64, "text": text}]
    before = deepcopy((context, references))
    clean, refs = masking.mask_briefing_input(context, references, payload_builder=payload)
    token = f"[PII_{kind}_1]"
    assert token in clean["facts"][0] and token in refs[0]["text"]
    assert context == before[0] and references == before[1]
    assert {key: value for key, value in clean.items() if key not in {"facts", "ai_input_masking"}} == {
        key: value for key, value in context.items() if key != "facts"}
    assert refs[0]["id"] == "O1" and refs[0]["sha256"] == "b" * 64
    row = metadata(clean)
    assert row["request_pii_count"] == row["token_count"] == 1
    assert row["issued_tokens"] == [token] and row["restoration_permitted"] is False
    assert row["hash_scope"] == "LOGICAL_SYSTEM_PROMPT_FORMAT_BEFORE_MASKING_ANNOTATION"
    assert text not in json.dumps([clean, refs], ensure_ascii=False)


def test_display_reference_occurrences_are_sanitized_without_entering_request_denominator():
    context = {"facts": [EMAIL]}
    references = [{"id": "O1", "sha256": "a" * 64, "text": " ".join([EMAIL] * 7), "label": EMAIL}]
    clean, refs = masking.mask_briefing_input(context, references, payload_builder=payload)
    assert metadata(clean)["request_pii_count"] == 1
    assert metadata(clean)["token_count"] == 1
    assert refs[0]["text"].count("[PII_EMAIL_1]") == 7
    assert EMAIL not in json.dumps(refs)


def test_display_only_pii_can_be_sanitized_when_request_has_zero_occurrences():
    context = {"facts": ["관측 범위를 구분합니다."]}
    refs = [{"text": " ".join(f"person{position}@example.invalid" for position in range(6))}]
    clean, clean_refs = masking.mask_briefing_input(context, refs, payload_builder=payload)
    assert metadata(clean)["request_pii_count"] == 0 and metadata(clean)["token_count"] == 6
    assert "@" not in clean_refs[0]["text"]


def test_actual_repeated_prompt_and_schema_positions_count_before_tokenization(monkeypatch):
    context = {"facts": [EMAIL]}
    def repeated(value, refs):
        result = payload(value, refs)
        result["format"]["enum"] = value["facts"] * 4
        return result
    monkeypatch.setattr(masking, "TokenVault", lambda: pytest.fail("Bulk PII must block before a vault"))
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input(context, [], payload_builder=repeated)
    no_dispatch(caught.value)
    assert caught.value.audit["reason_codes"] == ["DLP_BULK_PII_BLOCKED"]
    assert context == {"facts": [EMAIL]}


@pytest.mark.parametrize("secret", ["password=manufactured-only", "jwt_signing_key=synthetic-only",
                                     "-----BEGIN RSA PRIVATE KEY-----"])
def test_secret_in_display_only_reference_blocks_without_vault_or_plaintext_error(monkeypatch, secret):
    monkeypatch.setattr(masking, "TokenVault", lambda: pytest.fail("Secrets must never enter a vault"))
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input({"facts": ["관측 범위"]}, [{"text": secret}], payload_builder=payload)
    no_dispatch(caught.value)
    assert caught.value.audit["reason_codes"] == ["DLP_SECRET_BLOCKED"]
    assert secret not in str(caught.value) + json.dumps(caught.value.audit)


@pytest.mark.parametrize("context", [
    {"facts": ["참고"], "asset_id": EMAIL},
    {"facts": [{"asset_id": EMAIL}]},
    {"facts": ["[PII_EMAIL_1]"]},
    {"notes": {"untyped_value": EMAIL}},
])
def test_protected_fields_structured_descendants_and_reserved_tokens_fail_before_vault(monkeypatch, context):
    before = deepcopy(context)
    monkeypatch.setattr(masking, "TokenVault", lambda: pytest.fail("Source refusal must precede a vault"))
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input(context, [], payload_builder=payload)
    no_dispatch(caught.value)
    assert context == before


def test_notes_list_and_dictionary_text_have_explicit_narrative_scope():
    source = {"facts": [EMAIL], "notes": [EMAIL, {"text": EMAIL}], "reference_aliases": [{"id": "O1", "label": EMAIL}]}
    clean, _ = masking.mask_briefing_input(source, [], payload_builder=payload)
    assert clean["notes"] == ["[PII_EMAIL_1]", {"text": "[PII_EMAIL_1]"}]
    assert clean["reference_aliases"] == [{"id": "O1", "label": "[PII_EMAIL_1]"}]


def test_rebuild_uses_same_tokens_for_payload_and_exact_enum_and_hash_excludes_annotation():
    source = {"facts": [EMAIL], "asset_id": "soc-victim"}
    def with_choices(value, refs):
        result = payload(value, refs)
        result["format"]["enum"] = value["facts"]
        return result
    def rebuild(value, _refs):
        value["derived"] = {"summary_choices": list(value["facts"])}
    clean, refs = masking.mask_briefing_input(source, [], payload_builder=with_choices, rebuild_context=rebuild)
    assert clean["derived"]["summary_choices"] == clean["facts"] == ["[PII_EMAIL_1]"]
    assert metadata(clean)["request_pii_count"] == 2
    without = {key: value for key, value in clean.items() if key != "ai_input_masking"}
    raw = with_choices(without, refs)
    logical = {"system": raw["system"], "prompt": json.loads(raw["prompt"]), "format": raw["format"]}
    encoded = json.dumps(logical, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    assert metadata(clean)["masked_projection_sha256"] == hashlib.sha256(encoded).hexdigest()


@pytest.mark.parametrize("change", ["identity", "new-pii", "bad-return", "unknown-token"])
def test_rebuild_cannot_change_identity_reintroduce_pii_or_add_unknown_tokens(change):
    source = {"facts": [EMAIL], "asset_id": "soc-victim"}
    def rebuild(value, _refs):
        if change == "identity": value["asset_id"] = "other-victim"
        elif change == "new-pii": value["notes"] = "second@example.invalid"
        elif change == "unknown-token": value["notes"] = "[PII_EMAIL_999]"
        else: return []
        return None
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input(source, [], payload_builder=payload, rebuild_context=rebuild)
    no_dispatch(caught.value)
    assert source == {"facts": [EMAIL], "asset_id": "soc-victim"}


def test_token_assignment_is_deterministic_and_vault_always_closes(monkeypatch):
    created = []
    factory = masking.TokenVault
    def record_vault():
        value = factory()
        created.append(value)
        return value
    monkeypatch.setattr(masking, "TokenVault", record_vault)
    first, _ = masking.mask_briefing_input({"notes": "010-1234-5678", "facts": [EMAIL]}, [], payload_builder=payload)
    second, _ = masking.mask_briefing_input({"facts": [EMAIL], "notes": "010-1234-5678"}, [], payload_builder=payload)
    assert first == second
    assert masking.issued_mask_tokens(first) == ("[PII_EMAIL_1]", "[PII_PHONE_2]")
    def broken(_value, _refs): raise RuntimeError(EMAIL)
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input({"facts": [EMAIL]}, [], payload_builder=payload, rebuild_context=broken)
    no_dispatch(caught.value)
    assert len(created) == 3 and all(value._cipher is None and value._entries == {} for value in created)


@pytest.mark.parametrize("source", [{"facts": ["x"] * 4097}, {"facts": ["x" * (256 * 1024)]},
                                    {"x" * 129: "value"}])
def test_bounds_refuse_without_returning_partial_preparation(source):
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input(source, [], payload_builder=payload)
    no_dispatch(caught.value)


def test_sixty_fifth_distinct_display_token_is_refused_and_vault_is_closed(monkeypatch):
    created = []
    factory = masking.TokenVault
    def record_vault():
        value = factory()
        created.append(value)
        return value
    monkeypatch.setattr(masking, "TokenVault", record_vault)
    refs = [{"text": f"person{position}@example.invalid"} for position in range(65)]
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.mask_briefing_input({"facts": ["원천 범위"]}, refs, payload_builder=payload)
    no_dispatch(caught.value)
    assert created[0]._cipher is None and created[0]._entries == {}


@pytest.mark.parametrize("field,value", [("request_pii_count", True), ("request_pii_count", 5),
    ("token_count", 2), ("issued_tokens", ["[PII_EMAIL_99]"]), ("restoration_permitted", True),
    ("masked_projection_sha256", "not-a-sha"), ("hash_scope", "HTTP_BODY"), ("unexpected", "value")])
def test_metadata_validation_is_strict_and_issued_tokens_are_derived_only_from_valid_metadata(field, value):
    clean, _ = masking.mask_briefing_input({"facts": [EMAIL]}, [], payload_builder=payload)
    clean["ai_input_masking"][field] = value
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.issued_mask_tokens(clean)
    no_dispatch(caught.value)


def test_unused_but_valid_looking_token_cannot_be_added_to_the_admitted_set():
    clean, refs = masking.mask_briefing_input({"facts": [EMAIL]}, [], payload_builder=payload)
    clean["ai_input_masking"]["issued_tokens"].append("[PII_EMAIL_2]")
    clean["ai_input_masking"]["token_count"] = 2
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.validate_masking_metadata(clean, refs)
    no_dispatch(caught.value)
    with pytest.raises(SecurityInspectionRejected):
        masking.issued_mask_tokens(clean, refs)


@pytest.mark.parametrize("token", ["[PII_EMAIL_99]", "[PII_UNKNOWN_1]", "[PII_EMAIL_"])
def test_unissued_or_malformed_tokens_in_source_copies_cannot_match_metadata(token):
    clean, refs = masking.mask_briefing_input({"facts": [EMAIL]}, [], payload_builder=payload)
    clean["notes"] = token
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.validate_masking_metadata(clean, refs)
    no_dispatch(caught.value)


def test_tokens_without_any_masking_metadata_are_not_implicitly_admitted():
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.validate_masking_metadata({"facts": ["[PII_EMAIL_1]"]}, [])
    no_dispatch(caught.value)


def test_valid_looking_forged_masked_digest_is_rejected_against_actual_projection():
    clean, refs = masking.mask_briefing_input({"facts": [EMAIL]}, [], payload_builder=payload)
    assert masking.validate_masked_projection(clean, refs, payload_builder=payload) == metadata(clean)
    clean["ai_input_masking"]["masked_projection_sha256"] = "0" * 64
    assert masking.validate_masking_metadata(clean, refs)["masked_projection_sha256"] == "0" * 64
    with pytest.raises(SecurityInspectionRejected) as caught:
        masking.validate_masked_projection(clean, refs, payload_builder=payload)
    no_dispatch(caught.value)
    assert caught.value.audit["reason_codes"] == ["DLP_MASK_METADATA_INVALID"]


def test_projection_validation_without_annotation_does_not_build_a_payload():
    def forbidden(_context, _references):
        pytest.fail("Unannotated legacy preparation must not acquire a new projection contract")
    assert masking.validate_masked_projection({"facts": ["원천 참고"]}, [], payload_builder=forbidden) is None
