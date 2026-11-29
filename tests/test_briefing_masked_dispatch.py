"""Synthetic prepare/payload/transport checks; no model, VM, daemon or network.

Existing sources carry simulated provenance labels only. Email strings are
manufactured fixtures. Provider responses and identity metadata below are
constructed and cannot establish native model execution or source admission.
"""

from __future__ import annotations

import json
import re
import socket
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest
import test_asset_briefing as asset_fixture
import test_auth_observation_briefing as auth_fixture
import test_briefing_dispatch_security as dispatch_fixture
import test_investigation_briefing as case_fixture
import test_observation_briefing as observation_fixture
from test_observation_intelligence import build, work

import analyzer.ai.asset_briefing as asset
import analyzer.ai.dispatch_security as security
import analyzer.ai.investigation_briefing as investigation
import analyzer.ai.observation_briefing as observation
import dashboard.observation_briefing as observation_service
from analyzer.ai.providers.activation import MODEL
from analyzer.ai.sensitive_inspection import SensitiveInspectionError, TokenVault

case_sources = case_fixture.sources
KINDS = ("investigation", "observation", "asset")
EMAIL = "mask-fixture@example.invalid"
TOKEN = re.compile(r"\[PII_[A-Z]+_[1-9][0-9]{0,8}\]")
POLICY = "ADR-020-MASK-PREPARATION-1"
HASH_SCOPE = "LOGICAL_SYSTEM_PROMPT_FORMAT_BEFORE_MASKING_ANNOTATION"
METADATA_KEYS = {
    "policy_version", "request_pii_count", "token_count", "issued_tokens",
    "unmasked_projection_sha256", "masked_projection_sha256", "hash_scope",
    "restoration_permitted",
}
PREFLIGHT = {
    "investigation": "preflight_briefing_input",
    "observation": "preflight_observation_briefing_input",
    "asset": "preflight_asset_briefing_input",
}
GENERATOR = {
    "investigation": investigation.generate_briefing,
    "observation": observation.generate_observation_briefing,
    "asset": asset.generate_asset_briefing,
}
ERRORS = (
    security.SecurityInspectionRejected, investigation.BriefingUnavailable,
    SensitiveInspectionError,
)


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Masked dispatch fixtures may not connect sockets")

    monkeypatch.setattr(socket.socket, "connect", forbidden)


def source_for(kind, sources, text=EMAIL):
    if kind == "investigation":
        value = deepcopy(sources)
        value[0]["alerts"][0]["signature"] = "SYNTHETIC detector " + text
        return value
    if kind == "asset":
        value = asset_fixture.source_detail()
        value["vulnerability_findings"][0]["location"] = text
        # This reference text is display-only, not an extra model occurrence.
        value["references"][1]["text"] = "합성 표시용 연락처: " + text
        return value
    selected = work()
    selected["context"]["native_facts"]["observation"]["signature"] = "SYNTHETIC detector " + text
    return build(selected)


def prepare(kind, source):
    if kind == "investigation":
        return investigation, case_fixture.prepared(source)
    if kind == "asset":
        return asset, asset.prepare_asset_briefing(source)
    return observation, observation.prepare_observation_briefing(source, reviewed_knowledge=[])


def native_output(kind, prepared):
    if kind == "investigation":
        return case_fixture.native_output()
    if kind == "asset":
        return asset_fixture.native(asset_fixture.dto(prepared), prepared)
    output = observation_fixture.output(prepared)
    return {
        "summary": {"text": output["summary"], "evidence_refs": output["summary_refs"]},
        "context_question": output["questions"][0],
        "evidence_question": output["questions"][1], "unknowns": output["unknowns"],
    }


def masking(prepared):
    metadata = prepared["context"]["ai_input_masking"]
    assert set(metadata) == METADATA_KEYS
    assert metadata["policy_version"] == POLICY
    assert metadata["hash_scope"] == HASH_SCOPE
    assert metadata["restoration_permitted"] is False
    assert type(metadata["request_pii_count"]) is int
    assert 1 <= metadata["request_pii_count"] <= 4
    assert type(metadata["token_count"]) is int and metadata["token_count"] > 0
    tokens = metadata["issued_tokens"]
    assert type(tokens) is list and len(tokens) == metadata["token_count"]
    assert len(set(tokens)) == len(tokens) and all(TOKEN.fullmatch(token) for token in tokens)
    for field in ("unmasked_projection_sha256", "masked_projection_sha256"):
        assert re.fullmatch(r"[a-f0-9]{64}", metadata[field])
    assert metadata["unmasked_projection_sha256"] != metadata["masked_projection_sha256"]
    return metadata


def rehash(module, prepared):
    if module is observation:
        prepared["input_sha256"] = module._prepared_sha256(prepared)
    else:
        prepared["input_sha256"] = module._fingerprint(prepared["context"], prepared["references"])


@pytest.mark.parametrize("kind", KINDS)
def test_prepare_masks_actual_narrative_and_display_copies_before_hash_or_payload(case_sources, kind):
    source = source_for(kind, case_sources)
    before = deepcopy(source)
    module, prepared = prepare(kind, source)
    metadata = masking(prepared)
    assert source == before
    serialized = json.dumps(prepared, ensure_ascii=False, sort_keys=True)
    assert EMAIL not in serialized
    assert "_vault" not in prepared and "vault" not in metadata
    payload = module._generation_payload(prepared, MODEL)
    assert EMAIL not in json.dumps(payload, ensure_ascii=False)
    assert set(TOKEN.findall(json.dumps(payload, ensure_ascii=False))) <= set(metadata["issued_tokens"])
    assert metadata["request_pii_count"] == 1
    assert getattr(module, PREFLIGHT[kind])(prepared)["decision"] == "ALLOW"
    module._validate_prepared(prepared)
    _, baseline = prepare(kind, source_for(kind, case_sources, "safe detector label"))
    assert prepared["input_sha256"] != baseline["input_sha256"]
    if kind == "investigation":
        selected = prepared["context"]["selected_case"]
        alert = source[0]["alerts"][0]
        assert selected["id"] == source[0]["case"]["id"]
        assert selected["observations"][0]["source"] == alert["src_ip"]
        assert selected["observations"][0]["destination"] == alert["dst_ip"]
        assert selected["observed_at"] == source[0]["case"]["observed_at"]
        assert selected["case_review_sha256"] == investigation._sha({
            key: source[0]["case"].get(key)
            for key in ("verdict", "classification_verdict", "reasoning", "analyst", "decision_basis")
        })
        assert prepared["references"][0]["evidence_refs"] == [
            "EV-E2E-999", "synthetic-alert-1", "synthetic-pcap",
        ]
    elif kind == "observation":
        assert prepared["source_context_sha256"] == source["observation_context_sha256"]
        assert prepared["intelligence_context_sha256"] == source["context_sha256"]
        assert [(row["id"], row["sha256"], row["hash_scope"]) for row in prepared["references"]] == [
            (row["id"], row["sha256"], row["hash_scope"]) for row in source["references"]
        ]
        assert prepared["context"]["selected_observation"]["source_review"] == "NOT_VERIFIED"
        assert prepared["context"]["selected_observation"]["counts_as_accepted_alert"] is False
    else:
        assert prepared["asset_id"] == source["asset"]["id"]
        assert prepared["context_sha256"] == source["context_sha256"]
        source_hashes = {row["id"]: row["sha256"] for row in source["references"]}
        assert all(row["sha256"] == source_hashes[row["source_reference_id"]]
                   for row in prepared["references"])


@pytest.mark.parametrize("kind", KINDS)
def test_no_pii_default_preparation_has_no_masking_metadata_and_still_valid_fingerprint(case_sources, kind):
    source = source_for(kind, case_sources, "safe detector label")
    before = deepcopy(source)
    module, prepared = prepare(kind, source)
    assert "ai_input_masking" not in prepared["context"]
    assert not TOKEN.search(json.dumps(prepared))
    assert prepare(kind, source)[1] == prepared
    module._validate_prepared(prepared)
    assert getattr(module, PREFLIGHT[kind])(prepared)["decision"] == "ALLOW"
    assert source == before


@pytest.mark.parametrize("kind", KINDS)
def test_mask_preparation_closes_all_vaults_and_never_implicitly_restores(monkeypatch, case_sources, kind):
    instances = []
    original = TokenVault.__init__

    def initialize(self):
        original(self)
        instances.append(self)

    def forbidden_restore(*_args, **_kwargs):
        raise AssertionError("Preparation may not restore PII")

    monkeypatch.setattr(TokenVault, "__init__", initialize)
    monkeypatch.setattr(TokenVault, "restore", forbidden_restore)
    _, prepared = prepare(kind, source_for(kind, case_sources))
    masking(prepared)
    assert instances
    assert all(instance._cipher is None and instance._entries == {} for instance in instances)


@pytest.mark.parametrize("kind", KINDS)
def test_grounded_fake_response_retains_only_issued_masked_tokens(monkeypatch, case_sources, kind):
    _, prepared = prepare(kind, source_for(kind, case_sources))
    token = masking(prepared)["issued_tokens"][0]
    native = native_output(kind, prepared)
    first = "context_question" if kind == "observation" else "comparison_question"
    # Asset reasons are exact source-scope enum selections; only the question
    # is model-written. Keep its enum reason intact while exercising a token.
    field = "question" if kind == "asset" else "reason"
    native[first][field] = (
        f"보존 가명 {token} 자료의 연결 범위는 어떤 기록으로 확인하나요?" if kind == "asset" else
        f"가명 {token} 자료는 원천과 별도 범위로 확인해야 하기 위한 조사입니다."
    )
    raw = json.dumps(native, ensure_ascii=False)
    provider, calls, checks, _ = dispatch_fixture.provider(monkeypatch, raw)
    before = deepcopy(prepared)
    result = GENERATOR[kind](provider, prepared)
    assert len(calls) == 1 and len(checks) == 2
    assert calls[0]["path"] == "/api/generate"
    assert EMAIL not in json.dumps(calls[0]["payload"], ensure_ascii=False)
    assert result["briefing"]["questions"][0][field] == native[first][field]
    assert token in result["raw_output"] and EMAIL not in json.dumps(result, ensure_ascii=False)
    assert result["model_info"]["input_sha256"] == prepared["input_sha256"]
    assert prepared == before


@pytest.mark.parametrize("kind", KINDS)
def test_unissued_output_token_is_rejected_after_one_fake_completed_dispatch(monkeypatch, case_sources, kind):
    _, prepared = prepare(kind, source_for(kind, case_sources))
    assert "[PII_EMAIL_999]" not in masking(prepared)["issued_tokens"]
    native = native_output(kind, prepared)
    first = "context_question" if kind == "observation" else "comparison_question"
    native[first]["reason"] = "발급되지 않은 가명 [PII_EMAIL_999] 자료는 근거로 사용할 수 없습니다."
    provider, calls, checks, _ = dispatch_fixture.provider(monkeypatch, json.dumps(native, ensure_ascii=False))
    with pytest.raises(security.SecurityInspectionRejected) as caught:
        GENERATOR[kind](provider, prepared)
    assert len(calls) == 1 and len(checks) == 2
    assert caught.value.audit["reason_codes"] == ["DLP_TOKEN_SCOPE_INVALID"]
    assert caught.value.details["generate_request_dispatched"] is True
    assert caught.value.details["model_executed"] is True
    assert caught.value.details["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


@pytest.mark.parametrize("tamper", ["policy", "tokens", "count", "restore"])
def test_rehashed_mask_metadata_tampering_cannot_authorize_dispatch(monkeypatch, case_sources, tamper):
    module, prepared = prepare("observation", source_for("observation", case_sources))
    metadata = prepared["context"]["ai_input_masking"]
    if tamper == "policy":
        metadata["policy_version"] = "unapproved-policy"
    elif tamper == "tokens":
        # A well-formed but unused token must not gain authority by rehashing.
        metadata["issued_tokens"].append("[PII_EMAIL_2]")
        metadata["token_count"] += 1
    elif tamper == "count":
        metadata["request_pii_count"] = 5
    else:
        metadata["restoration_permitted"] = True
    provider, calls, checks, _ = dispatch_fixture.provider(monkeypatch, "must not be called")
    with pytest.raises(ERRORS):
        # A rejected mutation is not merely an old input hash mismatch.
        rehash(module, prepared)
        GENERATOR["observation"](provider, prepared)
    assert not calls and not checks


def test_auth_unknowns_enum_is_rebuilt_from_same_masked_context_without_role_changes():
    intelligence = auth_fixture.intelligence(host=False)
    intelligence["unknowns"][0]["text"] = "원천 연결은 미확인입니다. 합성 연락처: " + EMAIL
    before = deepcopy(intelligence)
    prepared = observation.prepare_observation_briefing(intelligence, reviewed_knowledge=[])
    metadata = masking(prepared)
    # One prompt occurrence and its actual format.enum copy are both sent.
    assert metadata["request_pii_count"] == 2
    system, schema = observation._generation_contract(prepared)
    assert system == observation.AUTH_SYSTEM
    assert schema["properties"]["unknowns"]["items"]["enum"] == prepared["context"]["unknowns"]
    grounding = prepared["context"]["auth_grounding"]
    assert schema["properties"]["summary"]["properties"]["text"]["enum"] == grounding["summary_choices"]
    assert schema["properties"]["context_question"]["enum"] == grounding["context_question_choices"]
    selected = prepared["context"]["selected_observation"]
    assert selected["timestamp"] is selected["dst_ip"] is selected["signature"] is None
    assert selected["agent_ip"] == intelligence["observation"]["agent_ip"]
    assert selected["user_ref"] == intelligence["observation"]["user_ref"]
    assert observation.preflight_observation_briefing_input(prepared)["decision"] == "ALLOW"
    assert intelligence == before


def test_four_actual_signature_occurrences_mask_but_five_block_before_any_provider(case_sources):
    four = source_for("observation", case_sources, " | ".join([EMAIL] * 4))
    _, prepared = prepare("observation", four)
    assert masking(prepared)["request_pii_count"] == 4
    assert observation.preflight_observation_briefing_input(prepared)["decision"] == "ALLOW"
    five = source_for("observation", case_sources, " | ".join([EMAIL] * 5))
    before = deepcopy(five)
    with pytest.raises(security.SecurityInspectionRejected) as caught:
        prepare("observation", five)
    dispatch_fixture.assert_no_dispatch(caught.value)
    assert "DLP_BULK_PII_BLOCKED" in caught.value.audit["reason_codes"]
    assert five == before


def test_bulk_pii_refusal_preserves_existing_accepted_cache_and_never_opens_provider(tmp_path, monkeypatch):
    selected = work()
    intelligence = build(selected)
    calls = {"sessions": 0, "closed": 0, "generate": 0}

    @contextmanager
    def provider_session():
        calls["sessions"] += 1
        try:
            yield object()
        finally:
            calls["closed"] += 1

    def generate(_self, _provider, prepared):
        calls["generate"] += 1
        return observation_fixture.synthetic_result(prepared)

    monkeypatch.setattr(observation_service, "prepare_observation_briefing",
                        lambda value, **options: observation.prepare_observation_briefing(value, reviewed_knowledge=[], **options))
    monkeypatch.setattr(observation_service.ObservationBriefingService, "_generate_prepared", generate)
    controller = observation_service.ObservationBriefingController(
        work_loader=lambda _id: selected, intelligence_loader=lambda _id: intelligence,
        review_directory=tmp_path, provider_session=provider_session,
    )
    work_id = selected["work_id"]
    draft = controller.generate(work_id)["briefing_draft"]
    controller.review(work_id, SimpleNamespace(
        draft_sha256=draft["draft_sha256"], decision="ACCEPT", reviewer="Synthetic local reviewer",
        reason="합성 cache 보존 시험용 검토입니다.", corrected_summary=None, previous_review_id=None,
    ))
    service, _ = controller._service(work_id)
    cache_before = {path.name: path.read_bytes() for path in tmp_path.iterdir() if path.is_file()}
    drafts_before = deepcopy(service._drafts)
    calls_before = deepcopy(calls)
    intelligence["observation"]["signature"] = " | ".join([EMAIL] * 5)
    with pytest.raises(security.SecurityInspectionRejected) as caught:
        controller.generate(work_id)
    dispatch_fixture.assert_no_dispatch(caught.value)
    assert calls == calls_before == {"sessions": 1, "closed": 1, "generate": 1}
    assert service._drafts == drafts_before and not service._inflight
    assert cache_before == {path.name: path.read_bytes() for path in tmp_path.iterdir() if path.is_file()}


@pytest.mark.parametrize("unsafe", ["new-output@example.invalid", "password=manufactured-fixture-value"])
def test_raw_pii_or_secret_output_is_not_restored_or_recorded(monkeypatch, case_sources, unsafe):
    _, prepared = prepare("observation", source_for("observation", case_sources))
    native = native_output("observation", prepared)
    native["context_question"]["reason"] = "원문을 새로 포함한 출력은 차단해야 합니다: " + unsafe
    provider, calls, checks, _ = dispatch_fixture.provider(monkeypatch, json.dumps(native, ensure_ascii=False))
    with pytest.raises(security.SecurityInspectionRejected) as caught:
        observation.generate_observation_briefing(provider, prepared)
    assert len(calls) == 1 and len(checks) == 2
    assert caught.value.details["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"
    assert unsafe not in str(caught.value)
    assert unsafe not in json.dumps(caught.value.audit, ensure_ascii=False)
