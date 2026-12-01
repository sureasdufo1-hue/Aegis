"""SYNTHETIC attribution regressions; no native inference or quality PASS proof."""
import hashlib
import json
from copy import deepcopy

import pytest
import test_ai_reviewed_output_contract as fixtures

from analyzer.ai import reviewed_output
from analyzer.ai.orchestrator import AIOrchestrator
from analyzer.ai.providers.ollama_provider import ModelAnalysisUnavailable
from analyzer.ai.schemas.analysis import AIIncidentAnalysis

AMBIGUOUS_V4_SUMMARY = (
    "정상 진단 EVE 세 건은 당시 Wazuh 규칙이 분류한 오류였습니다. "
    "패킷 자체는 승인된 정상 진단입니다."
)


def test_diagnostic_input_separates_roles_and_excludes_ambiguous_source_prose():
    card = fixtures.source(fixtures.DIAG)
    card["review"].update(reasoning=AMBIGUOUS_V4_SUMMARY,
                         analyst="SYNTHETIC_UNAUTHENTICATED_NAME", decision_basis="SYNTHETIC_OLD_TEXT")
    before = deepcopy(card)
    data = AIOrchestrator(retriever=fixtures.EmptyRetriever()).prepare_reviewed_case(card)
    context = json.loads(data["provider_input"]["evidence_context"])
    policy = context["reviewed_output_contract"]
    user = json.loads(data["provider_input"]["user_prompt"])
    assert data["prompt_version"] == policy["version"] == reviewed_output.DIAGNOSTIC_CONTRACT_VERSION
    assert policy["version"].startswith("reviewed-ko-v6-")
    assert policy["summary_attribution"] == {
        "detection_record": {"producer": "Suricata", "subject": "ICMP 진단 이벤트", "assessment": "유효한 진단 탐지"},
        "classification_error": {"system": "Wazuh", "subject": "정찰 분류", "assessment": "FALSE_POSITIVE"},
        "judgment_authority": {"kind": "FOLLOW_UP_CASE_REVIEW", "label": "후속 사례 검토", "original_case_analyst": None},
    }
    assert policy["summary_choices"] == [fixtures.DIAGNOSTIC_SUMMARY]
    assert user["existing_review_not_to_override"] == {
        "verdict": "BENIGN", "classification_verdict": "FALSE_POSITIVE",
        "decision_authority": "FOLLOW_UP_CASE_REVIEW", "analyst": None,
    }
    assert AMBIGUOUS_V4_SUMMARY not in data["provider_input"]["user_prompt"]
    assert "SYNTHETIC_UNAUTHENTICATED_NAME" not in data["provider_input"]["user_prompt"]
    assert "SYNTHETIC_OLD_TEXT" not in data["provider_input"]["user_prompt"]
    assert card == before  # Source/review history is preserved; model-only context is narrowed.
    canonical = json.dumps(card["facts"], sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    assert context["source_facts_sha256"] == hashlib.sha256(canonical.encode()).hexdigest()


def test_web_input_keeps_v4_prompt_original_review_and_no_diagnostic_roles():
    card = fixtures.source(fixtures.WEB)
    card["review"].update(reasoning="보존할 합성 웹 판정 사유입니다.", analyst=None,
                         decision_basis="SYNTHETIC_WEB_REVIEW")
    data = AIOrchestrator(retriever=fixtures.EmptyRetriever()).prepare_reviewed_case(card)
    context = json.loads(data["provider_input"]["evidence_context"])
    expected_user = {"incident_id": fixtures.WEB, "origin": "HISTORICAL_MEASURED",
                     "purpose": "READ_ONLY_INVESTIGATION_DRAFT",
                     "existing_review_not_to_override": card["review"]}
    assert data["prompt_version"] == "reviewed-ko-v4"
    assert context["reviewed_output_contract"]["version"] == "reviewed-ko-v4"
    assert "summary_attribution" not in context["reviewed_output_contract"]
    assert data["provider_input"]["system_prompt"] == reviewed_output.SYSTEM_PROMPT
    assert data["provider_input"]["user_prompt"] == json.dumps(expected_user, ensure_ascii=False)


def test_three_role_summary_is_valid_without_replacing_native_words():
    policy = fixtures.prepared(fixtures.DIAG)["reviewed_output_contract"]
    analysis = AIIncidentAnalysis(**fixtures.answer(policy))
    original = analysis.model_copy(deep=True)
    reviewed_output.validate_analysis(analysis, policy)
    assert analysis == original and analysis.summary == fixtures.DIAGNOSTIC_SUMMARY
    assert analysis.attack_mapping == [] and analysis.recommended_actions == []


def test_admitted_summary_separates_valid_detection_classification_and_review_authority():
    policy = fixtures.prepared(fixtures.DIAG)["reviewed_output_contract"]
    values = fixtures.answer(policy)
    analysis = AIIncidentAnalysis(**values)
    reviewed_output.validate_analysis(analysis, policy)
    assert analysis.summary == policy["summary_choices"][0]
    detection, classification, authority = analysis.summary.split("\n")
    assert all(word in detection for word in ("Suricata", "ICMP", "진단", "유효"))
    assert all(word in classification for word in ("Wazuh", "정찰", "분류", "오탐"))
    assert all(word in authority for word in ("후속 사례 검토", "FALSE_POSITIVE", "기존 판정", "BENIGN"))


def test_native_summary_schema_uses_admitted_json_enum_and_checks_after_decode(monkeypatch):
    provider, data, calls = fixtures.fake_native(monkeypatch, case_id=fixtures.DIAG)
    response = provider.analyze_incident(**data["provider_input"])
    summary = calls[0]["format"]["properties"]["summary"]
    assert summary["type"] == "string" and summary["minLength"] == 12 and summary["maxLength"] == 240
    assert "pattern" not in summary  # Native newline grammar failed; preserve strict JSON decoding.
    assert summary["enum"] == data["reviewed_output_contract"]["summary_choices"]
    assert response.analysis.summary == data["reviewed_output_contract"]["summary_choices"][0]
    assert len(calls) == 1


def test_selected_summary_is_explicitly_labeled_instead_of_claiming_free_model_generation(monkeypatch):
    provider, data, calls = fixtures.fake_native(monkeypatch, case_id=fixtures.DIAG)
    analysis, approvals = AIOrchestrator(
        provider=provider, retriever=fixtures.EmptyRetriever()
    ).analyze_reviewed_case(fixtures.source(fixtures.DIAG))
    assert analysis.summary == data["reviewed_output_contract"]["summary_choices"][0]
    assert analysis.model_info["summary_generation_mode"] == "EXACT_REVIEWED_ATTRIBUTION_SELECTION"
    assert analysis.model_info["output_policy_version"] == reviewed_output.DIAGNOSTIC_CONTRACT_VERSION
    assert analysis.model_info["review_status"] == "NOT_REVIEWED"
    assert analysis.model_info["summary_review_required"] is True
    assert approvals == [] and len(calls) == 1


@pytest.mark.parametrize("alteration", ["actor", "count", "verdict", "engine", "paraphrase"])
def test_unadmitted_actor_number_or_even_free_paraphrase_is_not_adopted(alteration):
    policy = fixtures.prepared(fixtures.DIAG)["reviewed_output_contract"]
    values = fixtures.answer(policy)
    replacements = {
        "actor": ("후속 사례 검토", "Wazuh 자체 분석"),
        "count": ("유효한 진단 탐지", "유효한 진단 탐지 99건"),
        "verdict": ("BENIGN", "MALICIOUS"),
        "engine": ("Suricata", "Snort"),
        "paraphrase": ("유효한 진단 탐지입니다.", "유효한 진단 탐지임."),
    }
    values["summary"] = values["summary"].replace(*replacements[alteration], 1)
    analysis = AIIncidentAnalysis(**values)
    with pytest.raises(reviewed_output.ReviewedOutputUnavailable):
        reviewed_output.validate_analysis(analysis, policy)
    assert analysis.summary == values["summary"]


def test_unquoted_duplicate_summary_lines_are_rejected_without_json_repair(monkeypatch):
    provider, data, calls = fixtures.fake_native(monkeypatch, case_id=fixtures.DIAG)
    policy = data["reviewed_output_contract"]
    valid = json.dumps(fixtures.answer(policy), ensure_ascii=False, indent=2)
    malformed = valid.replace(
        '  "observed_facts":',
        '분류 오류: Wazuh 정찰 분류는 FALSE_POSITIVE입니다.\n'
        '판정 주체: 후속 사례 검토",\n  "observed_facts":',
        1,
    )
    before = malformed

    def transport(path, *, payload=None, timeout):
        assert path == "/api/generate"
        calls.append(payload)
        return {"model": "SYNTHETIC-model:v1", "done": True, "done_reason": "stop", "response": malformed}

    monkeypatch.setattr(provider, "_request_json", transport)
    with pytest.raises(ModelAnalysisUnavailable) as caught:
        provider.analyze_incident(**data["provider_input"])
    assert malformed == before and len(calls) == 1 and provider.runtime_identity is None
    assert caught.value.failure_metadata["model_executed"] is True
    assert caught.value.failure_metadata["generate_response_received"] is True
    assert caught.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


@pytest.mark.parametrize("summary", [
    AMBIGUOUS_V4_SUMMARY,
    "Suricata ICMP 진단 이벤트는 유효합니다.\\nWazuh 정찰 분류는 FALSE_POSITIVE입니다.\\n판정 주체: 후속 사例检讨",
    "Suricata 진단 탐지는 유효하며 Wazuh 정찰 분류만 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효합니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.",
    "분류 오류: Wazuh 정찰 분류는 오탐입니다.\n탐지 기록: Suricata 진단 이벤트는 유효합니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효한 오류입니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효한 오탐입니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: 정상 패킷은 유효합니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효합니다.\n분류 오류: Suricata 정찰 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효합니다.\n분류 오류: Wazuh 일반 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효합니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.\n판정 주체: Wazuh가 FALSE_POSITIVE로 판단했습니다.",
    "탐지 기록: Suricata 진단 이벤트는 유효합니다.\n분류 오류: Wazuh 정찰 분류는 오류입니다.\n판정 주체: 후속 사례 검토에서 BENIGN으로 판단했습니다.",
    fixtures.DIAGNOSTIC_SUMMARY + "\n모든 PCAP 내용에 이상이 없습니다.",
])
def test_missing_or_confused_roles_are_rejected_without_repair(summary):
    policy = fixtures.prepared(fixtures.DIAG)["reviewed_output_contract"]
    values = fixtures.answer(policy)
    values["summary"] = summary
    analysis = AIIncidentAnalysis(**values)
    with pytest.raises(reviewed_output.ReviewedOutputUnavailable):
        reviewed_output.validate_analysis(analysis, policy)
    assert analysis.summary == summary  # Rejected source is not rewritten into a successful draft.


def test_provider_rejects_previous_failure_without_retry_or_false_execution_zero(monkeypatch):
    provider, data, calls = fixtures.fake_native(monkeypatch,
        {"summary": AMBIGUOUS_V4_SUMMARY}, case_id=fixtures.DIAG)
    with pytest.raises(ModelAnalysisUnavailable) as caught:
        provider.analyze_incident(**data["provider_input"])
    assert len(calls) == 1
    assert caught.value.failure_metadata["model_executed"] is True
    assert caught.value.failure_metadata["generate_response_received"] is True
    assert caught.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


def test_web_keeps_general_korean_summary_contract():
    policy = fixtures.prepared(fixtures.WEB)["reviewed_output_contract"]
    analysis = AIIncidentAnalysis(**fixtures.answer(policy))
    reviewed_output.validate_analysis(analysis, policy)
    assert analysis.summary == "제공된 합성 경보와 기존 검토를 구분한 미검토 조사 초안입니다."
