"""Synthetic source/proof fixtures; no model, service or runtime acceptance."""
import hashlib
import json
import re
from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pytest

import analyzer.ai.asset_briefing as engine
import dashboard.asset_briefing as service_module
from analyzer.ai.asset_briefing import (
    AssetBriefingUnavailable,
    generate_asset_briefing,
    prepare_asset_briefing,
    validate_asset_briefing,
)
from analyzer.ai.providers.ollama_provider import OllamaProvider
from analyzer.investigation import _md
from dashboard.asset_briefing import AssetBriefingChanged, AssetBriefingError, AssetBriefingService
from dashboard.case_ai_review import CaseAIReviewStore, ReviewConflict, canonical_draft_sha256

ASSET = "registered-fixture-asset"
ORIGIN = "HISTORICAL_MEASURED"


def source_detail(*, producers=("soc", "assessment", "patch")):
    """Measured labels simulate adapter contracts; they are not runtime proof."""
    kinds = {"soc": "SOC_CASE_CONTEXT", "assessment": "NATIVE_ASSESSMENT_SNAPSHOT",
             "patch": "NATIVE_PATCH_CASE_SNAPSHOT"}
    refs = [{"id": f"fixture-{producer}", "producer": producer, "kind": kinds[producer],
             "sha256": hashlib.sha256(producer.encode()).hexdigest(),
             "text": "합성 시험용 원천 식별 자료입니다.", "origin": ORIGIN} for producer in producers]
    return {"asset": {"id": ASSET, "label": "합성 테스트 자산"}, "references": refs,
        "soc_cases": ([{"case_id": "fixture-case", "title": "합성 제목",
            "incident_verdict": "BENIGN", "classification_verdict": "FALSE_POSITIVE",
            "observed_at": "2026-11-27T01:00:00Z", "source_ips": ["10.77.20.20"],
            "destination_ips": ["10.77.30.20"], "behavior_ids": ["Suricata:9010001"], "alert_count": 1,
            "origin": ORIGIN, "reference_ids": ["fixture-soc"]}] if "soc" in producers else []),
        "vulnerability_findings": ([{"finding_id": "fixture-finding", "producer": "assessment",
            "source_asset_id": "fixture-native-asset", "vulnerability_id": "U-01",
            "location": "SSH 설정 상태", "severity": "HIGH", "vulnerability_verdict": "VULNERABLE",
            "manual_verdict": "NEEDS_REVIEW", "reason": "독립적인 합성 취약점 판정 사유입니다.",
            "rule_version": "fixture-1", "origin": ORIGIN, "reference_ids": ["fixture-assessment"]}]
            if "assessment" in producers else []),
        "response_cases": ([{"case_id": "fixture-response", "source_asset_id": "fixture-native-asset",
            "vulnerability_ids": ["U-01"], "package": "fixture-package", "installed_version": "1.0",
            "response_phase": "DRAFT", "vulnerability_verdict": "VULNERABLE",
            "approval_status": "NOT_APPROVED", "origin": ORIGIN, "reference_ids": ["fixture-patch"]}]
            if "patch" in producers else []),
        "product_assessments": [],
        "source_status": [], "origin": ORIGIN, "context_sha256": "a" * 64,
        "report_markdown": "# 합성 원천 보고서\n", "actions_created": 0,
        "approval_requests": [], "model_executed": False}


def dto(prepared):
    aliases = [row["id"] for row in prepared["references"]]
    comparison = engine._comparison_choices(prepared["references"])[0]
    choices = engine._source_choices(prepared["context"], prepared["references"])
    return {"summary": choices["summaries"][0]["text"],
        "summary_refs": aliases, "questions": [
            {"question": "관측 시점과 자료 범위의 차이는 어떤 기록으로 확인하나요?",
             "reason": choices["comparison_reasons"][0]["text"], "evidence_refs": comparison},
            {"question": "현재 실행 중인 제품과 관측 수집시각을 확인할 읽기 전용 기록은 무엇인가요?",
             "reason": choices["evidence_reasons"][0]["text"], "evidence_refs": aliases[:1]}],
        "unknowns": list(dict.fromkeys([choices["unknowns"][0]["text"], choices["unknowns"][-1]["text"]]))}


def native(value, prepared):
    return {"summary": {"text": value["summary"], "evidence_refs": value["summary_refs"]},
            "comparison_question": value["questions"][0], "evidence_question": value["questions"][1],
            "unknowns": value["unknowns"]}


def provider_fixture(monkeypatch, raw, *, changed_epoch=False):
    provider = OllamaProvider(model="qwen2.5:7b-instruct-q4_K_M", timeout_seconds=300)
    calls, checks = [], []

    def identity(_provider):
        checks.append(1)
        return {"model_identity_verified": True, "proof_sha256":
                ("b" if changed_epoch and len(checks) > 1 else "c") * 64,
                "activation_scope": "SYNTHETIC_FIXTURE_NOT_RUNTIME_PROOF"}

    def request(_provider, path, *, payload, timeout):
        calls.append({"path": path, "payload": payload, "timeout": timeout})
        return {"model": provider.model_name, "done": True, "done_reason": "stop", "response": raw,
                "eval_count": 100, "prompt_eval_count": 200}

    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", identity)
    monkeypatch.setattr(OllamaProvider, "_request_json", request)
    return provider, calls


def test_projection_separates_all_authority_and_drops_raw_private_and_synthetic_data():
    detail = source_detail()
    detail["raw_json"] = {"password": "PRIVATE_FIXTURE"}
    detail["source_path"] = "C:/private/PRIVATE_FIXTURE"
    detail["soc_cases"].append({"origin": "SYNTHETIC", "title": "SYNTHETIC_ROW_MUST_NOT_LEAK"})
    detail["references"].append({"origin": "NOT_VERIFIED", "text": "UNKNOWN_REFERENCE_MUST_NOT_LEAK"})
    before = deepcopy(detail)
    prepared = prepare_asset_briefing(detail)
    text = json.dumps(prepared, ensure_ascii=False)
    projected = json.dumps(engine._model_context(prepared["context"], prepared["references"]), ensure_ascii=False)
    assert "BENIGN" in text and "VULNERABLE" in text and "NOT_APPROVED" in text
    assert all(value not in projected for value in (
        "BENIGN", "FALSE_POSITIVE", "VULNERABLE", "NOT_APPROVED", "manual_verdict", "incident_verdict",
        "approval_status", "response_phase", "reason", "합성 제목"))
    assert all(value not in text for value in ("PRIVATE_FIXTURE", "SYNTHETIC_ROW_MUST_NOT_LEAK",
                                              "UNKNOWN_REFERENCE_MUST_NOT_LEAK", "source_path", "raw_json"))
    assert [row["source_reference_id"] for row in prepared["references"]] == [
        "fixture-soc", "fixture-assessment", "fixture-patch"]
    assert detail == before


@pytest.mark.parametrize("origin", ["SYNTHETIC", "NOT_VERIFIED", None])
def test_no_explicit_measured_result_blocks_without_admitting_other_origins(origin):
    detail = source_detail(producers=("assessment",))
    detail["vulnerability_findings"][0]["origin"] = origin
    detail["references"][0]["origin"] = origin
    with pytest.raises(AssetBriefingUnavailable, match="NO_MEASURED_RESULTS"):
        prepare_asset_briefing(detail)


def test_measured_row_cannot_cite_a_synthetic_or_missing_reference():
    detail = source_detail(producers=("soc",))
    detail["references"][0]["origin"] = "SYNTHETIC"
    with pytest.raises(AssetBriefingUnavailable):
        prepare_asset_briefing(detail)


def test_single_producer_uses_real_source_only_and_preserves_gaps():
    prepared = prepare_asset_briefing(source_detail(producers=("assessment",)))
    assert len(prepared["references"]) == 1
    assert len(prepared["context"]["source_gaps"]) == 3
    assert engine._comparison_choices(prepared["references"]) == [["A1"]]
    assert validate_asset_briefing(dto(prepared), prepared) == dto(prepared)


@pytest.mark.parametrize("group,field,value", [
    ("soc_cases", "incident_verdict", "UNRESOLVED"),
    ("vulnerability_findings", "manual_verdict", "MANUALLY_REVIEWED"),
    ("response_cases", "approval_status", "APPROVED_BY_SEPARATE_OPERATOR"),
])
def test_authority_changes_invalidate_hash_but_do_not_change_model_projection(group, field, value):
    detail = source_detail()
    baseline = prepare_asset_briefing(detail)
    detail[group][0][field] = value
    changed = prepare_asset_briefing(detail)
    assert changed["input_sha256"] != baseline["input_sha256"]
    assert engine._model_context(changed["context"], changed["references"]) == engine._model_context(
        baseline["context"], baseline["references"])


def test_native_generation_is_one_locked_call_and_preserves_exact_raw_dto_and_proof(monkeypatch):
    prepared = prepare_asset_briefing(source_detail())
    value = dto(prepared)
    raw = json.dumps(native(value, prepared), ensure_ascii=False, indent=2)
    provider, calls = provider_fixture(monkeypatch, raw)
    result = generate_asset_briefing(provider, prepared)
    assert len(calls) == 1 and calls[0]["path"] == "/api/generate"
    assert result["briefing"] == value and result["raw_output"] == raw
    assert result["native_response"]["response"] == raw
    assert result["model_info"]["raw_output_sha256"] == hashlib.sha256(raw.encode()).hexdigest()
    assert result["model_info"]["runtime_identity"]["proof_sha256"] == "c" * 64
    assert result["model_info"]["fallback_used"] is False
    assert result["model_info"]["coverage_contract"] == engine._coverage_contract(prepared["context"], prepared["references"])
    assert result["model_info"]["semantic_review_required"] is True
    assert result["model_info"]["summary_mode"] == "SOURCE_FACT_SELECTION"
    assert result["model_info"]["reason_mode"] == "SOURCE_SCOPE_SELECTION"
    assert result["model_info"]["questions_mode"] == "GENERATED_READ_ONLY_QUESTIONS"
    assert result["model_info"]["selected_choice_ids"]["summary"] == "S1"
    payload = calls[0]["payload"]
    assert payload["options"]["num_ctx"] == 8192 and payload["keep_alive"] == 0
    assert payload["model"] == "qwen2.5:7b-instruct-q4_K_M"
    assert "BENIGN" not in payload["prompt"] and "NOT_APPROVED" not in payload["prompt"]
    assert "fixture-assessment" not in payload["prompt"]  # model sees aliases and observations, not source text


def test_openvex_product_observations_do_not_project_its_verdict_or_running_asset_status():
    detail = source_detail(producers=("patch",))
    detail["product_assessments"] = [{"vulnerability_id": "CVE-2026-0001",
        "product_sha256": "d" * 64, "vulnerability_verdict": "fixed", "origin": ORIGIN,
        "reference_ids": ["fixture-patch"]}]
    prepared = prepare_asset_briefing(detail)
    assert prepared["context"]["product_assessments"][0]["vulnerability_verdict"] == "fixed"
    projected = engine._model_context(prepared["context"], prepared["references"])
    assert projected["product_assessments"] == [{"vulnerability_id": "CVE-2026-0001",
        "product_sha256": "d" * 64, "evidence_refs": ["A1"]}]
    assert "fixed" not in json.dumps(projected)
    detail["product_assessments"][0]["vulnerability_verdict"] = "under_investigation"
    assert prepare_asset_briefing(detail)["input_sha256"] != prepared["input_sha256"]


def test_large_source_selection_counts_only_measured_and_never_labels_selected_rows_total():
    detail = source_detail(producers=("assessment",))
    template = detail["vulnerability_findings"][0]
    detail["vulnerability_findings"] = [{**deepcopy(template), "finding_id": f"fixture-{index}"}
                                        for index in range(332)]
    detail["vulnerability_findings"].extend([
        {"origin": "SYNTHETIC", "finding_id": "synthetic-excluded"},
        {"origin": "NOT_VERIFIED", "finding_id": "unknown-excluded"},
        {"finding_id": "no-origin-excluded"}])
    prepared = prepare_asset_briefing(detail)
    counts = prepared["context"]["result_counts"]["vulnerability_findings"]
    assert counts["measured_total"] == 332
    assert 1 <= counts["selected_context_rows"] <= 64
    assert counts["selected_context_rows"] == len(prepared["context"]["vulnerability_findings"])
    assert counts["omitted_context_rows"] == 332 - counts["selected_context_rows"]
    projection = engine._model_context(prepared["context"], prepared["references"])
    model_counts = projection["result_counts"]["vulnerability_findings"]
    assert model_counts["provided_model_rows"] == 3
    assert model_counts["omitted_model_rows"] == 329
    assert projection["selection"] == engine.SELECTION
    assert prepared["context_sha256"] == detail["context_sha256"]
    assert "excluded" not in json.dumps(prepared)
    # A changed omitted source row still invalidates the input when the
    # original registry updates its commitment over the complete safe detail.
    detail["context_sha256"] = "b" * 64
    assert prepare_asset_briefing(detail)["input_sha256"] != prepared["input_sha256"]


def patch_products_source():
    """One native state reference and one document with two product rows."""
    detail = source_detail(producers=("patch",))
    detail["references"].append({"id": "fixture-vex", "producer": "patch", "kind": "OPENVEX_SNAPSHOT",
        "sha256": "e" * 64, "text": "합성 시험의 제품 식별 문서입니다.", "origin": ORIGIN})
    detail["product_assessments"] = [{"vulnerability_id": "CVE-2099-1111",
        "product_sha256": digest * 64, "vulnerability_verdict": verdict, "origin": ORIGIN,
        "reference_ids": ["fixture-vex"]} for digest, verdict in (("b", "fixed"), ("c", "affected"))]
    detail["response_cases"][0]["recorded_active_product_sha256"] = "b" * 64
    return detail


def test_typed_inventory_keeps_reference_units_distinct_from_product_rows_and_raw_files():
    prepared = prepare_asset_briefing(patch_products_source())
    projected = engine._model_context(prepared["context"], prepared["references"])
    inventory = projected["source_inventory"]
    assert projected["source_count_scope"] == "PROVIDED_REFERENCE_IDENTITIES_ONLY"
    assert inventory[0]["source_unit"] == "PATCH_STATE_DOCUMENT" and inventory[0]["source_units"] == 1
    assert inventory[1]["source_unit"] == "OPENVEX_DOCUMENT" and inventory[1]["source_units"] == 1
    assert inventory[1]["contents"] == [{"group": "product_assessments", "result_unit": "PRODUCT_STATEMENT",
        "provided_rows": 2, "observed_fields": ["product_sha256", "vulnerability_id"]}]
    assert "installed_version" in inventory[0]["contents"][0]["observed_fields"]
    assert "recorded_active_product_sha256" in inventory[0]["contents"][0]["observed_fields"]
    assert "installed_version" not in inventory[1]["contents"][0]["observed_fields"]
    assert projected["coverage_contract"] == {
        "source_units": ["A1:PATCH_STATE_DOCUMENT=1", "A2:OPENVEX_DOCUMENT=1"],
        "result_rows": ["A1:response_cases=1", "A2:product_assessments=2"],
        "missing_groups": ["soc_cases", "vulnerability_findings"]}
    assert engine._comparison_choices(prepared["references"]) == [["A1", "A2"]]
    soc = prepare_asset_briefing(source_detail(producers=("soc",)))
    assert engine._model_context(soc["context"], soc["references"])["source_inventory"][0]["source_unit"] == "CASE_CONTEXT"


@pytest.mark.parametrize("producers", [("soc",), ("assessment", "patch"), ("soc", "assessment", "patch")])
def test_partial_or_multiple_producer_native_output_stays_free_text_without_coverage_echo(producers):
    prepared = prepare_asset_briefing(source_detail(producers=producers))
    value = native(dto(prepared), prepared)
    assert engine._normalize_native(value, prepared) == dto(prepared)
    before = deepcopy(value)
    value["coverage"] = engine._coverage_contract(prepared["context"], prepared["references"])
    with pytest.raises(AssetBriefingUnavailable, match="NATIVE_ROLE_INVALID"):
        engine._normalize_native(value, prepared)
    assert "coverage" not in before


@pytest.mark.parametrize("change,code", [
    ("document-count", "SOURCE_UNIT_COUNT_CONTRADICTION"),
    ("wrong-source-basis", "NAMED_SOURCE_NOT_CITED"),
    ("only-one-source", "AVAILABLE_SOURCE_OMITTED"),
    ("summary-omits-type", "SUMMARY_RESULT_COVERAGE_REQUIRED"),
    ("unexpected-coverage", "NATIVE_ROLE_INVALID"),
])
def test_prior_failure_classes_are_rejected_by_unit_or_citation_guards_without_text_repair(change, code):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    if change == "document-count":
        value["summary"]["text"] = "A2에는 두 개의 OpenVEX 스냅샷이 제공됩니다. 각 자료에 제품 관측이 기록되어 있습니다."
    elif change == "wrong-source-basis":
        value["comparison_question"].update(
            reason="OpenVEX 스냅샷은 패키지 버전과 패치 상태를 기반으로 합니다.", evidence_refs=["A1"])
    elif change == "only-one-source":
        value["evidence_question"].update(reason="현재는 OpenVEX 스냅샷만 제공되어 다른 자료가 없습니다.", evidence_refs=["A2"])
    elif change == "summary-omits-type":
        value["summary"]["evidence_refs"] = ["A2"]
    else:
        value["coverage"] = {"result_rows": ["A2:product_assessments=3"]}
    before = deepcopy(value)
    with pytest.raises(AssetBriefingUnavailable, match=code):
        engine._normalize_native(value, prepared)
    assert value == before


def test_narrow_only_source_guard_allows_evidence_limit_without_claiming_it_is_the_only_input():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["evidence_question"].update(reason="OpenVEX만으로는 실행 상태를 확인할 수 없어 다른 기록이 필요합니다.", evidence_refs=["A2"])
    assert engine._validate_grounding_text(value["evidence_question"]["reason"], ["A2"], prepared) is None


def test_narrow_only_source_guard_does_not_treat_explicit_negation_as_positive_exclusivity():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["evidence_question"].update(reason="OpenVEX 문서만 제공된 것은 아닙니다. 다른 관측과 범위를 구분해야 합니다.",
                                       evidence_refs=["A1", "A2"])
    assert engine._validate_grounding_text(value["evidence_question"]["reason"], ["A1", "A2"], prepared) is None


def test_explicit_single_document_claim_is_valid_when_it_is_the_only_provided_source():
    detail = patch_products_source()
    detail["response_cases"] = []
    prepared = prepare_asset_briefing(detail)
    value = native(dto(prepared), prepared)
    value["summary"]["text"] = "A1의 한 개의 OpenVEX 문서에 CVE-2099-1111과 두 제품의 관계가 기록되어 있습니다. 실행 상태는 별도 확인이 필요합니다."
    value["evidence_question"].update(reason="OpenVEX 문서만 제공되어 실행 상태의 다른 기록은 미확인입니다.", evidence_refs=["A1"])
    assert engine._validate_grounding_text(value["summary"]["text"], ["A1"], prepared) is None


@pytest.mark.parametrize("count,rejected", [("한", False), ("두", True)])
def test_document_count_uses_explicit_alias_scope_instead_of_all_same_kind_references(count, rejected):
    detail = patch_products_source()
    detail["response_cases"] = []
    detail["references"].append({"id": "fixture-vex-second", "producer": "patch", "kind": "OPENVEX_SNAPSHOT",
        "sha256": "f" * 64, "text": "두 번째 합성 문서 식별 자료입니다.", "origin": ORIGIN})
    detail["product_assessments"].append({"vulnerability_id": "CVE-2099-2222", "product_sha256": "d" * 64,
        "vulnerability_verdict": "under_investigation", "origin": ORIGIN, "reference_ids": ["fixture-vex-second"]})
    prepared = prepare_asset_briefing(detail)
    assert [row["kind"] for row in prepared["references"]] == ["OPENVEX_SNAPSHOT", "OPENVEX_SNAPSHOT"]
    value = native(dto(prepared), prepared)
    value["summary"]["text"] = f"A1의 {count} 개의 OpenVEX 문서에 CVE-2099-1111 제품 식별 관측이 있습니다. A2의 자료와 함께 관측 범위를 비교해야 합니다."
    if rejected:
        with pytest.raises(AssetBriefingUnavailable, match="SOURCE_UNIT_COUNT_CONTRADICTION"):
            engine._validate_grounding_text(value["summary"]["text"], ["A1", "A2"], prepared)
    else:
        assert engine._validate_grounding_text(value["summary"]["text"], ["A1", "A2"], prepared) is None


def test_v3_native_ledger_is_compact_korean_labeled_actual_data_without_source_authority():
    prepared = prepare_asset_briefing(patch_products_source())
    ledger = engine._fact_ledger(prepared["context"], prepared["references"])
    assert ledger["제공사실"][0]["자료종류"] == "보존 패치 상태 자료"
    observed = ledger["제공사실"][0]["결과"][0]["관측"][0]["제공발췌값"]
    assert observed["패키지"] == "fixture-package" and observed["보존 자료의 기록 설치 버전"] == "1.0"
    assert "보존 자료의 기록 제품 SHA256" not in observed and "원천 자산 식별자" not in observed
    assert all((digest * 64) not in json.dumps(ledger) for digest in ("b", "c"))
    assert prepared["context"]["response_cases"][0]["recorded_active_product_sha256"] == "b" * 64
    assert "모델에만 생략" in ledger["모델생략범위"]
    assert ledger["제공사실"][1]["제공참조단위수"] == 1
    assert ledger["제공사실"][1]["결과"][0]["이참조제공행수"] == 2
    assert ledger["미제공자료"] == ["SOC 사례", "취약점 평가 결과"]
    assert all(text not in json.dumps(ledger) for text in ("fixed", "affected", "VULNERABLE", "NOT_APPROVED"))


def test_v3_schema_patterns_constrain_all_free_text_but_keep_ascii_identifiers_and_korean():
    prepared = prepare_asset_briefing(patch_products_source())
    properties = engine._schema(prepared["references"], engine._source_choices(prepared["context"], prepared["references"]))["properties"]
    texts = [properties["summary"]["properties"]["text"], properties["unknowns"]["items"]]
    texts += [properties[role]["properties"][field] for role in ("comparison_question", "evidence_question")
              for field in ("question", "reason")]
    assert all(item["pattern"].startswith("^") and item["pattern"].endswith("$") and
               "{" in item["pattern"] and "+" not in item["pattern"] and "*" not in item["pattern"] for item in texts)
    assert properties["summary"]["properties"]["text"]["pattern"].endswith("{12,400}$")
    assert properties["comparison_question"]["properties"]["question"]["pattern"] == engine.QUESTION_PATTERN
    assert properties["comparison_question"]["properties"]["reason"]["pattern"].endswith("{6,100}$")
    assert properties["evidence_question"]["properties"]["question"]["pattern"] == engine.CURRENT_EVIDENCE_PATTERN
    assert "coverage" not in properties
    assert engine._asset_korean("A1의 패키지 fixture-package 1.0과 CVE-2099-1111 관측입니다.", 6, 160)
    assert not engine._asset_korean("한국어 문장에 中文 문자가 섞여 있습니다.", 6, 160)
    assert not engine._asset_korean('한국어 문장에 "따옴표"가 있습니다.', 6, 160)
    assert not engine._asset_korean("한국어 문장에 \\ 역슬래시가 있습니다.", 6, 160)


def test_v5_native_patterns_enforce_decoded_length_without_relying_only_on_max_length():
    prepared = prepare_asset_briefing(patch_products_source())
    properties = engine._schema(prepared["references"], engine._source_choices(prepared["context"], prepared["references"]))["properties"]
    for spec, maximum in ((properties["summary"]["properties"]["text"], 400),
                          (properties["comparison_question"]["properties"]["question"], 120),
                          (properties["comparison_question"]["properties"]["reason"], 100)):
        ending = "나요?" if spec is properties["comparison_question"]["properties"]["question"] else ""
        assert re.fullmatch(spec["pattern"], "가" * (maximum - len(ending)) + ending)
        assert re.fullmatch(spec["pattern"], "가" * (maximum + 1 - len(ending)) + ending) is None
    evidence = properties["evidence_question"]["properties"]["question"]["pattern"]
    assert re.fullmatch(evidence, "가" * 50 + "실행" + "나" * 47 + "나요?")
    assert re.fullmatch(evidence, "가" * 51 + "실행" + "나" * 47 + "나요?") is None


def test_v5_native_input_omits_opaque_values_while_trusted_original_identity_stays_bound():
    detail = patch_products_source()
    detail["response_cases"][0]["source_asset_id"] = "87c6f1b8-cdb2-4828-b7ff-1d2e0d352213"
    prepared = prepare_asset_briefing(detail)
    native_input = json.dumps(engine._native_context(prepared["context"], prepared["references"]), ensure_ascii=False)
    assert re.search(r"[a-f0-9]{64}", native_input) is None
    assert "87c6f1b8-cdb2-4828-b7ff-1d2e0d352213" not in native_input
    assert "fixture-package" in native_input and "CVE-2099-1111" in native_input
    assert prepared["context"]["response_cases"][0]["source_asset_id"] == detail["response_cases"][0]["source_asset_id"]
    assert prepared["context"]["product_assessments"][0]["product_sha256"] == "b" * 64


def test_v6_product_rows_do_not_become_two_unique_identifiers_in_the_native_excerpt():
    detail = patch_products_source()
    before = deepcopy(detail)
    prepared = prepare_asset_briefing(detail)
    ledger = engine._fact_ledger(prepared["context"], prepared["references"])
    vex = ledger["제공사실"][1]
    assert vex["제공고유식별자"] == ["CVE-2099-1111"] and vex["제공고유식별자수"] == 1
    assert vex["제공고유CVE"] == ["CVE-2099-1111"] and vex["제공고유CVE수"] == 1
    result = vex["결과"][0]
    assert result["이참조제공행수"] == 2 and len(result["관측"]) == 1
    assert result["관측"][0]["같은발췌값의제공행수"] == 2
    assert result["관측"][0]["제공발췌값"] == {"취약점 식별자": "CVE-2099-1111"}
    assert "발췌" in ledger["식별자집계범위"] and "원 자료" in ledger["모델생략범위"]
    assert len(prepared["context"]["product_assessments"]) == 2 and detail == before


@pytest.mark.parametrize("role,text", [
    ("comparison_question", "보존 대응 사례와 OpenVEX 문서의 관측을 비교하라."),
    ("evidence_question", "현재 배포 버전을 확인하라."),
    ("evidence_question", "현재 배포 버전은 어떻게 확인할 수 있나?"),
])
def test_v6_questions_require_polite_interrogatives_instead_of_imperatives(role, text):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value[role]["question"] = text
    before = deepcopy(value)
    with pytest.raises(AssetBriefingUnavailable, match="QUESTION_FORM_REQUIRED"):
        engine._normalize_native(value, prepared)
    assert value == before


def test_v7_source_derived_summary_choices_cover_present_facts_without_duplicate_id_claims():
    detail = patch_products_source()
    prepared = prepare_asset_briefing(detail)
    choices = engine._source_choices(prepared["context"], prepared["references"])
    assert len({row["text"] for row in choices["summaries"]}) >= 2
    for row in choices["summaries"]:
        assert "fixture-package" in row["text"] and "1.0" in row["text"] and "CVE-2099-1111" in row["text"]
        assert "발췌 2건" in row["text"] and "고유 식별자는 1개" in row["text"]
    detail["response_cases"][0].update(package="other-package", installed_version="2.5")
    changed = prepare_asset_briefing(detail)
    changed_choices = engine._source_choices(changed["context"], changed["references"])
    assert choices != changed_choices and changed["input_sha256"] != prepared["input_sha256"]
    assert all("other-package" in row["text"] and "2.5" in row["text"] for row in changed_choices["summaries"])


@pytest.mark.parametrize("field", ["summary", "comparison_reason", "evidence_reason", "unknowns"])
def test_v7_fact_and_scope_text_must_be_selected_verbatim_and_is_never_repaired(field):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    if field == "summary":
        value["summary"]["text"] += " 원 문서에는 식별자만 있습니다."
    elif field == "unknowns":
        value["unknowns"] = ["원 문서에는 전체 해시가 없습니다."]
    else:
        role = "comparison_question" if field == "comparison_reason" else "evidence_question"
        value[role]["reason"] = "현재 배포를 확인하려면 원문과 PCAP가 필수입니다."
    before = deepcopy(value)
    with pytest.raises(AssetBriefingUnavailable, match="SOURCE_SELECTION_REQUIRED"):
        engine._normalize_native(value, prepared)
    assert value == before


def test_v7_native_schema_has_text_enums_for_selected_fields_but_free_bounded_questions():
    prepared = prepare_asset_briefing(patch_products_source())
    choices = engine._source_choices(prepared["context"], prepared["references"])
    properties = engine._schema(prepared["references"], choices)["properties"]
    assert properties["summary"]["properties"]["text"]["enum"] == [row["text"] for row in choices["summaries"]]
    assert "enum" in properties["comparison_question"]["properties"]["reason"]
    assert "enum" in properties["evidence_question"]["properties"]["reason"]
    assert "enum" in properties["unknowns"]["items"]
    assert "enum" not in properties["comparison_question"]["properties"]["question"]
    assert "enum" not in properties["evidence_question"]["properties"]["question"]


@pytest.mark.parametrize("punctuation", [".", "!", "?"])
def test_v7_generated_question_is_one_polite_interrogative_without_internal_sentences(punctuation):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["comparison_question"]["question"] = f"보존 기록을 확인합니다{punctuation} 어떤 연결 기록이 필요한가요?"
    with pytest.raises(AssetBriefingUnavailable, match="QUESTION_FORM_REQUIRED"):
        engine._normalize_native(value, prepared)


def test_v8_scope_choice_prose_is_absent_from_question_prompt_but_native_enums_are_unchanged():
    prepared = prepare_asset_briefing(patch_products_source())
    choices = engine._source_choices(prepared["context"], prepared["references"])
    context = engine._native_context(prepared["context"], prepared["references"])
    prompt = json.dumps(context, ensure_ascii=False)
    assert all(row["text"] not in prompt for group in ("comparison_reasons", "evidence_reasons", "unknowns")
               for row in choices[group])
    assert "비교이유선택" not in context and "현재증거이유선택" not in context and "미확인선택" not in context
    assert "fixture-package" in prompt and "1.0" in prompt and "CVE-2099-1111" in prompt
    assert context["범위"] == "과거 보존 실측 발췌"
    schema = engine._schema(prepared["references"], choices)["properties"]
    assert schema["comparison_question"]["properties"]["reason"]["enum"] == [row["text"] for row in choices["comparison_reasons"]]
    assert schema["evidence_question"]["properties"]["reason"]["enum"] == [row["text"] for row in choices["evidence_reasons"]]
    assert schema["unknowns"]["items"]["enum"] == [row["text"] for row in choices["unknowns"]]


def test_v9_question_preserves_supplied_technical_version_dots_verbatim():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    question = "보존 기록의 fixture-package 1.0을 제품 관측과 연결하려면 어떤 필드를 대조해야 하나요?"
    value["comparison_question"]["question"] = question
    assert re.fullmatch(engine.QUESTION_PATTERN, question)
    assert engine._normalize_native(value, prepared)["questions"][0]["question"] == question


def test_v9_technical_dot_permission_does_not_allow_a_sentence_period_after_a_version():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["comparison_question"]["question"] = "보존 버전은 1.0. 어떤 연결 기록이 필요한가요?"
    with pytest.raises(AssetBriefingUnavailable, match="QUESTION_FORM_REQUIRED"):
        engine._normalize_native(value, prepared)


@pytest.mark.parametrize("field", ["summary", "question", "reason", "unknowns"])
def test_v3_language_drift_is_rejected_without_rewriting_any_native_sentence(field):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    text = "한국어 문장에서 提供的证据 문자가 섞인 합성 출력입니다."
    if field == "summary":
        value["summary"]["text"] = text
    elif field == "unknowns":
        value["unknowns"] = [text]
    else:
        value["evidence_question"][field] = text
    before = deepcopy(value)
    with pytest.raises(AssetBriefingUnavailable):
        engine._normalize_native(value, prepared)
    assert value == before


@pytest.mark.parametrize("field", ["summary", "comparison"])
def test_v3_present_patch_observation_cannot_be_replaced_by_missing_source_discussion(field):
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    if field == "summary":
        value["summary"]["text"] = "CVE-2099-1111에 연결된 두 제품의 관측이 기록되어 있습니다. SOC 사례와 취약점 평가 자료는 미제공입니다."
    else:
        value["comparison_question"].update(question="제공되지 않은 SOC와 취약점 평가 자료의 차이는 무엇인가요?",
                                             reason="두 자료가 없는 상태에서 관측 범위를 확인해야 하기 때문입니다.")
    expected = "PRESENT_OBSERVATION_OMITTED" if field == "summary" else "COMPARISON_ROLE_REQUIRED"
    with pytest.raises(AssetBriefingUnavailable, match=expected):
        engine._normalize_native(value, prepared)


def test_v4_comparison_can_use_cited_summary_context_without_repeating_every_observed_identifier():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["comparison_question"] = {
        "question": "보존 대응 사례와 OpenVEX 문서의 제품 연결 관계를 확인할 기록은 무엇인가요?",
        "reason": engine._source_choices(prepared["context"], prepared["references"])["comparison_reasons"][0]["text"],
        "evidence_refs": ["A1", "A2"]}
    assert engine._normalize_native(value, prepared)["questions"][0] == value["comparison_question"]


def test_v4_evidence_question_must_ask_for_unobserved_current_state_instead_of_repeating_comparison():
    prepared = prepare_asset_briefing(patch_products_source())
    value = native(dto(prepared), prepared)
    value["evidence_question"]["evidence_refs"] = ["A1", "A2"]
    value["evidence_question"]["question"] = "보존 대응 사례와 OpenVEX 문서의 관측 차이를 구별할 기록은 무엇인가요?"
    with pytest.raises(AssetBriefingUnavailable, match="CURRENT_EVIDENCE_ROLE_REQUIRED"):
        engine._normalize_native(value, prepared)
    value["evidence_question"]["question"] = "현재 두 자료의 차이를 구별할 기록은 무엇인가요?"
    with pytest.raises(AssetBriefingUnavailable, match="CURRENT_EVIDENCE_ROLE_REQUIRED"):
        engine._normalize_native(value, prepared)
    value["evidence_question"]["question"] = "현재 실행 중인 제품과 과거 기록을 대조하려면 어떤 수집시각 기록이 필요한가요?"
    assert engine._normalize_native(value, prepared)["questions"][1] == value["evidence_question"]


@pytest.mark.parametrize("mode", ["invalid-json", "verdict", "foreign-ref", "changed-epoch", "mutated-context"])
def test_rejected_generation_is_never_repaired_retried_or_replaced(monkeypatch, mode):
    prepared = prepare_asset_briefing(source_detail())
    value = dto(prepared)
    if mode == "verdict":
        value["summary"] = "이 자산은 악성 트래픽으로 판정했다는 합성 설명입니다."
    if mode == "foreign-ref":
        value["summary_refs"] = ["FAKE1"]
    raw = "invalid JSON" if mode == "invalid-json" else json.dumps(native(value, prepared), ensure_ascii=False)
    provider, calls = provider_fixture(monkeypatch, raw, changed_epoch=mode == "changed-epoch")
    if mode == "mutated-context":
        prepared["context"]["response_cases"][0]["approval_status"] = "CHANGED"
    with pytest.raises(AssetBriefingUnavailable) as failure:
        generate_asset_briefing(provider, prepared)
    assert len(calls) == (0 if mode == "mutated-context" else 1)
    assert failure.value.failure_metadata["fallback_used"] is False
    assert failure.value.failure_metadata["generate_request_dispatched"] is (mode != "mutated-context")


def test_post_identity_failure_preserves_known_complete_response_and_stage_without_retry(monkeypatch):
    prepared = prepare_asset_briefing(patch_products_source())
    raw = json.dumps(native(dto(prepared), prepared), ensure_ascii=False)
    provider, calls = provider_fixture(monkeypatch, raw)
    checks = []

    def identity(_provider):
        checks.append(1)
        if len(checks) > 1:
            raise RuntimeError("C:/private/postcheck diagnostic must not be echoed")
        return {"model_identity_verified": True, "proof_sha256": "c" * 64}

    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", identity)
    with pytest.raises(AssetBriefingUnavailable) as failed:
        generate_asset_briefing(provider, prepared)
    metadata = failed.value.failure_metadata
    assert len(checks) == 2 and len(calls) == 1
    assert metadata["generation_stage"] == "POST_REQUEST_IDENTITY"
    assert metadata["reason_code"] == "AI_ASSET_BRIEFING_POST_REQUEST_IDENTITY_FAILED"
    assert metadata["native_completion_received"] is True and metadata["model_executed"] is None
    assert metadata["post_request_identity_verified"] is False
    assert metadata["execution_outcome"] == "COMPLETED_IDENTITY_UNVERIFIED"
    assert metadata["input_sha256"] == prepared["input_sha256"]
    assert metadata["source_context_sha256"] == prepared["context_sha256"]
    assert metadata["automatic_retries"] == 0 and metadata["fallback_used"] is False
    assert "private" not in json.dumps(metadata) and provider._runtime_identity is None


def test_fixed_activation_failure_category_is_retained_separately_from_generation_stage(monkeypatch):
    from analyzer.ai.providers.activation import RuntimeActivationUnavailable

    prepared = prepare_asset_briefing(source_detail())
    provider, calls = provider_fixture(monkeypatch, json.dumps(native(dto(prepared), prepared), ensure_ascii=False))
    checks = []

    def identity(_provider):
        checks.append(1)
        if len(checks) == 2:
            raise RuntimeActivationUnavailable("HTTP_TAGS_REQUEST_FAILED", stage="HTTP_TAGS",
                                               checks_completed=("OWNER_BEFORE", "HTTP_VERSION"))
        return {"model_identity_verified": True, "proof_sha256": "c" * 64}

    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", identity)
    with pytest.raises(AssetBriefingUnavailable) as failed:
        generate_asset_briefing(provider, prepared)
    metadata = failed.value.failure_metadata
    assert len(checks) == 2 and len(calls) == 1
    assert metadata["generation_stage"] == "POST_REQUEST_IDENTITY"
    assert metadata["activation_failure"]["stage"] == "HTTP_TAGS"
    assert metadata["activation_failure"]["reason_code"] == "HTTP_TAGS_REQUEST_FAILED"
    assert metadata["native_completion_received"] is True and metadata["post_request_identity_verified"] is False


def test_incomplete_response_remains_distinct_from_completed_identity_or_output_failure(monkeypatch):
    prepared = prepare_asset_briefing(source_detail())
    provider, calls = provider_fixture(monkeypatch, "")
    with pytest.raises(AssetBriefingUnavailable) as failed:
        generate_asset_briefing(provider, prepared)
    metadata = failed.value.failure_metadata
    assert len(calls) == 1 and metadata["generation_stage"] == "RESPONSE_STRUCTURE"
    assert metadata["generate_response_received"] is True and metadata["native_completion_received"] is False
    assert metadata["model_executed"] is None and metadata["execution_outcome"] == "RESPONSE_RECEIVED_NOT_COMPLETE"


def test_completed_invalid_json_is_output_failure_after_verified_identity_not_unknown_execution(monkeypatch):
    prepared = prepare_asset_briefing(source_detail())
    provider, calls = provider_fixture(monkeypatch, "invalid JSON")
    with pytest.raises(AssetBriefingUnavailable) as failed:
        generate_asset_briefing(provider, prepared)
    metadata = failed.value.failure_metadata
    assert len(calls) == 1 and metadata["generation_stage"] == "OUTPUT_JSON"
    assert metadata["native_completion_received"] is True and metadata["post_request_identity_verified"] is True
    assert metadata["model_executed"] is True and metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


@pytest.fixture
def service_setup(tmp_path, monkeypatch):
    detail, calls = source_detail(), {"session": 0, "closed": 0, "generate": 0}

    @contextmanager
    def session():
        calls["session"] += 1
        try:
            yield object()
        finally:
            calls["closed"] += 1

    def generate(_provider, prepared):
        calls["generate"] += 1
        return {"briefing": dto(prepared), "model_info": {"model_executed": True, "is_mock": False,
            "input_sha256": prepared["input_sha256"], "runtime_identity": {"proof_sha256": "c" * 64}}}

    monkeypatch.setattr(service_module, "generate_asset_briefing", generate)
    store = CaseAIReviewStore(tmp_path / "separate-asset-reviews.json", allowed_case_ids={ASSET})
    service = AssetBriefingService(source_loader=lambda _id: deepcopy(detail), allowed_asset_ids={ASSET},
                                  review_store=store, provider_session=session)
    return SimpleNamespace(service=service, store=store, detail=detail, calls=calls)


def body(draft, **changes):
    return SimpleNamespace(**{"draft_sha256": draft["draft_sha256"], "decision": "ACCEPT",
        "reviewer": "합성 검토자", "reason": "원천 근거와 문장을 대조한 합성 검토입니다.",
        "corrected_summary": None, "previous_review_id": None, **changes})


def test_get_has_no_generation_and_explicit_scope_cannot_be_expanded(service_setup):
    setup = service_setup
    state = setup.service.get(ASSET)
    assert state["status"] == "ready" and state["asset_id"] == ASSET
    assert setup.calls == {"session": 0, "closed": 0, "generate": 0} and not setup.store.path.exists()
    with pytest.raises(AssetBriefingError):
        setup.service.get("unregistered-asset")


def test_review_report_and_model_never_change_independent_verdict_or_patch_approval(service_setup):
    setup = service_setup
    before = deepcopy(setup.detail)
    draft = setup.service.generate(ASSET)["briefing_draft"]
    assert draft["kind"] == "AI_ASSET_INVESTIGATION_BRIEFING" and draft["case_id"] == ASSET
    assert draft["context_sha256"] == setup.detail["context_sha256"]
    assert draft["draft_sha256"] == canonical_draft_sha256(draft, allowed_case_ids={ASSET})
    reviewed = setup.service.review(ASSET, body(draft))["briefing_draft"]
    assert reviewed["review_status"] == "ACCEPTED" and reviewed["briefing"] == draft["briefing"]
    assert reviewed["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    assert reviewed["review"]["scope"] == "INVESTIGATION_DRAFT_REVIEW_ONLY"
    assert reviewed["review"]["case_verdict_changed"] is False
    assert reviewed["actions_created"] == 0 and reviewed["approval_requests"] == []
    assert setup.detail == before
    report = setup.service.report(ASSET)
    assert "합성 원천 보고서" in report and "AI 조사 브리핑 — 채택" in report
    assert _md("fixture-assessment") in report and "SHA-256" in report
    with pytest.raises(ReviewConflict):
        setup.service.review(ASSET, body(draft, decision="REJECT"))
    assert setup.calls == {"session": 1, "closed": 1, "generate": 1}


def test_independent_approval_change_invalidates_draft_and_old_review(service_setup):
    setup = service_setup
    draft = setup.service.generate(ASSET)["briefing_draft"]
    setup.detail["response_cases"][0]["approval_status"] = "APPROVED_BY_SEPARATE_OPERATOR"
    assert setup.service.get(ASSET)["briefing_draft"] is None
    with pytest.raises(AssetBriefingChanged):
        setup.service.review(ASSET, body(draft))
    assert not setup.store.path.exists() and "AI 조사 브리핑" not in setup.service.report(ASSET)


def test_failed_session_exit_does_not_publish_asset_draft(service_setup):
    @contextmanager
    def failing_session():
        yield object()
        raise RuntimeError("SYNTHETIC_EXIT_FAILURE")

    service_setup.service._provider_session = failing_session
    with pytest.raises(RuntimeError, match="SYNTHETIC_EXIT_FAILURE"):
        service_setup.service.generate(ASSET)
    assert service_setup.service.get(ASSET)["briefing_draft"] is None
