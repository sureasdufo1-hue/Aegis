"""SYNTHETIC Korean contract regressions, not native inference/quality proof."""
import hashlib
import json
from copy import deepcopy

import pytest

from analyzer.ai import reviewed_output
from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.providers.ollama_provider import ModelAnalysisUnavailable, OllamaProvider
from analyzer.ai.schemas.analysis import AIIncidentAnalysis

WEB = "web-sql-20261125"
DIAG = "diagnostic-20261124"
REF = "SYNTHETIC-EVIDENCE-ONLY"
DIAGNOSTIC_SUMMARY = (
    "탐지 기록: Suricata의 ICMP 진단 이벤트는 유효한 진단 탐지입니다.\n"
    "분류 오류: 정상 진단에 부여된 Wazuh 정찰 분류가 오탐입니다.\n"
    "판정 주체: 후속 사례 검토가 해당 분류를 FALSE_POSITIVE로 판단했습니다. 트래픽의 기존 판정은 BENIGN입니다."
)


def source(case_id=WEB):
    return {"case_id": case_id, "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
            "origin": "HISTORICAL_MEASURED", "generator": "REVIEWED_CASE_PROJECTION",
            "model_executed": False,
            "facts": [{"text": "입력의 합성 경보 기록은 한 건입니다.", "evidence_refs": [REF]},
                      {"text": "합성 메타데이터의 SHA-256은 " + "a"*64 + "입니다.", "evidence_refs": [REF]}],
            "hypotheses": [{"text": "합성 표식이 조건과 일치했을 가능성을 검토할 수 있습니다.",
                            "evidence_refs": [REF]}],
            "unknowns": ["합성 입력에서 실제 침해와 내용 안전성은 확인되지 않았습니다."],
            "next_investigations": [{"text": "제공된 합성 경보의 원 근거를 읽기 전용으로 대조합니다.",
                                      "evidence_refs": [REF]}],
            "review": {"verdict": "BENIGN", "classification_verdict": "FALSE_POSITIVE" if case_id == DIAG else None}}


class EmptyRetriever:
    def retrieve_for_incident(self, **_kwargs):
        return "", []


def prepared(case_id=WEB):
    return AIOrchestrator(retriever=EmptyRetriever()).prepare_reviewed_case(source(case_id))


def answer(policy):
    return {"incident_id": policy["case_id"], "analysis_status": "partial",
            "summary": (policy["summary_choices"][0] if policy["case_id"] == DIAG else
                        "제공된 합성 경보와 기존 검토를 구분한 미검토 조사 초안입니다."),
            "observed_facts": [policy["observed_facts"][0]["text"]], "hypotheses": [],
            "unknowns": [policy["unknowns"][0]], "recommended_investigations": [
                policy["recommended_investigations"][0]["text"]],
            "risk_assessment": None, "attack_mapping": [], "knowledge_refs": [],
            "evidence_refs": [REF], "recommended_actions": []}


def fake_native(monkeypatch, changes=None, *, case_id=WEB):
    data = prepared(case_id)
    values = answer(data["reviewed_output_contract"])
    values.update(changes or {})
    calls = []

    def transport(_self, path, *, payload=None, timeout):
        assert path == "/api/generate"
        calls.append(payload)
        return {"model": "SYNTHETIC-model:v1", "done": True, "done_reason": "stop",
                "response": json.dumps(values, ensure_ascii=False), "eval_count": 1}

    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", lambda _self: {
        "proof_sha256": "a"*64, "activation_scope": "SYNTHETIC_NOT_RUNTIME_PROOF"})
    monkeypatch.setattr(OllamaProvider, "_request_json", transport)
    provider = OllamaProvider(model="SYNTHETIC-model:v1")
    return provider, data, calls


@pytest.mark.parametrize("case_id", [WEB, DIAG])
def test_policy_keeps_existing_verdict_attribution_and_canonical_source_binding(case_id):
    card = source(case_id)
    before = deepcopy(card)
    data = AIOrchestrator(retriever=EmptyRetriever()).prepare_reviewed_case(card)
    context = json.loads(data["provider_input"]["evidence_context"])
    policy = context["reviewed_output_contract"]
    expected_version = (reviewed_output.DIAGNOSTIC_CONTRACT_VERSION if case_id == DIAG
                        else reviewed_output.CONTRACT_VERSION)
    assert card == before and data["prompt_version"] == expected_version
    assert context["source_fact_count"] == 2 and "facts" not in context
    canonical = json.dumps(card["facts"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    assert context["source_facts_sha256"] == hashlib.sha256(canonical.encode()).hexdigest()
    assert len(policy["observed_facts"]) == 1  # hash fact remains in source, not selectable prose
    assert policy["existing_review"]["traffic_verdict"] == "BENIGN"
    assert policy["existing_review"]["classification_verdict"] == ("FALSE_POSITIVE" if case_id == DIAG else None)
    assert policy["constraints"]["pcap_content_provided"] is False
    assert policy["constraints"]["official_attack_mapping_verified"] is False


@pytest.mark.parametrize("case_id", [WEB, DIAG])
def test_native_schema_and_postcheck_enforce_same_korean_source_sentence_contract(monkeypatch, case_id):
    provider, data, calls = fake_native(monkeypatch, case_id=case_id)
    result = provider.analyze_incident(**data["provider_input"])
    assert result.analysis.summary and result.analysis.knowledge_refs == []
    assert len(calls) == 1 and calls[0]["model"] == "SYNTHETIC-model:v1"
    schema = calls[0]["format"]["properties"]
    assert schema["summary"]["type"] == "string" and schema["summary"]["minLength"] == 12
    assert schema["analysis_status"]["enum"] == ["partial"]
    assert schema["risk_assessment"] == {"type": "null"}
    assert all(schema[key]["maxItems"] == 0 for key in
               ("attack_mapping", "recommended_actions", "knowledge_refs"))
    assert schema["observed_facts"]["items"]["enum"] == [source(case_id)["facts"][0]["text"]]
    assert "한국어" in calls[0]["system"] and "summary (string/null)" not in calls[0]["system"]
    assert calls[0]["options"]["num_ctx"] == 8192 and calls[0]["options"]["num_predict"] == 1024


@pytest.mark.parametrize("changes", [
    {"summary": None}, {"summary": "No abnormalities were observed in this packet capture."},
    {"summary": "此次事件为误报，实际为正常请求。"},
    {"observed_facts": ["PCAP 내용에서 이상이 없고 모든 시스템이 안전합니다."]},
    {"observed_facts": ["Wazuh가 이 경보를 FALSE_POSITIVE로 판정했습니다."]},
    {"unknowns": ["실제 SQL 실행이 성공했습니다."]},
    {"hypotheses": ["확인된 악성 공격이므로 차단이 필요합니다."]},
    {"recommended_investigations": ["외부 주소를 스캔합니다."]},
    {"risk_assessment": {"level": "LOW", "data_loss_risk": False}},
    {"attack_mapping": [{"technique_id": "T1046", "grounded_in_evidence": [REF]}]},
    {"analysis_status": "completed"}, {"evidence_refs": ["SYNTHETIC-UNSUPPLIED"]},
    {"recommended_actions": ["BLOCK_IP"]},
])
def test_invalid_output_is_rejected_without_repair_retry_or_false_execution_zero(monkeypatch, changes):
    provider, data, calls = fake_native(monkeypatch, changes)
    with pytest.raises(ModelAnalysisUnavailable) as caught:
        provider.analyze_incident(**data["provider_input"])
    assert len(calls) == 1 and provider.runtime_identity is None
    assert caught.value.failure_metadata["model_executed"] is True
    assert caught.value.failure_metadata["generate_response_received"] is True
    assert caught.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


def test_changed_review_stops_before_provider_dispatch():
    card = source()
    card["review"]["classification_verdict"] = "FALSE_POSITIVE"
    with pytest.raises(AIAnalysisUnavailable, match="SOURCE_REVIEW_CHANGED"):
        AIOrchestrator(retriever=EmptyRetriever()).prepare_reviewed_case(card)


def test_post_provider_rejection_preserves_known_completed_execution_metadata():
    class Provider:
        def analyze_incident(self, **kwargs):
            policy = json.loads(kwargs["evidence_context"])["reviewed_output_contract"]
            values = answer(policy)
            values["observed_facts"] = ["내용을 받지 않고도 이상이 없다고 단정합니다."]
            values["model_info"] = {"model_executed": True, "fixture_only": True}
            self.original = AIIncidentAnalysis(**values)
            return ProviderResponse(analysis=self.original, model_name="SYNTHETIC-only")
    provider = Provider()
    with pytest.raises(AIAnalysisUnavailable, match="SOURCE_SENTENCE_INVALID") as caught:
        AIOrchestrator(provider=provider, retriever=EmptyRetriever()).analyze_reviewed_case(source())
    assert caught.value.failure_metadata["model_executed"] is True
    assert caught.value.failure_metadata["analysis_accepted"] is False
    assert provider.original.observed_facts == ["내용을 받지 않고도 이상이 없다고 단정합니다."]
