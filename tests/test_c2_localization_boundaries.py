"""Local explanation fixtures only; no C2 traffic, native rule or model proof."""
from copy import deepcopy
from pathlib import Path
from xml.etree import ElementTree

import pytest

from analyzer.ai.localization.interpreter import SecurityEventInterpreter
from analyzer.ai.localization.korean_dict import SEVERITY_MAP

ROOT = Path(__file__).resolve().parents[1]
CURRENT_C2 = "SOC-MALWARE: Potential Interactive Reverse Shell Session (/bin/sh Prompt on High Port)"
LEGACY_C2 = "SOC-MALWARE: Interactive Reverse Shell Session Established (/bin/sh prompt detected)"
LEGACY_WAZUH = "SOC-CRITICAL: Active Malware C2 Communication / Reverse Shell Established [" + LEGACY_C2 + "]"
LEGACY_SNORT = "SNORT-MALWARE: Reverse Shell Session Activity (/bin/sh)"
OUTBOUND_SURI_C2 = "SOC-MALWARE: Outbound TCP /bin/sh String Indicator (Execution Unconfirmed)"
OUTBOUND_SNORT_C2 = "SNORT-MALWARE: Outbound TCP /bin/sh String Indicator (Execution Unconfirmed)"
C2_PREFIX = "SOC-INDICATOR: C2-related network indicator observed; execution and compromise not established ["
VOLUME_PREFIX = "SOC-ANOMALY: Network SYN or HTTP login-request volume threshold matched; authentication outcome not established ["


def current_wazuh_description():
    """Read source declaration only; the parent owns XML and native validation."""
    rule = ElementTree.parse(ROOT / "wazuh/rules/local_rules.xml").getroot().find(".//rule[@id='100104']")
    assert rule is not None
    text = rule.findtext("description")
    assert isinstance(text, str) and text
    return text.replace("$(alert.signature)", CURRENT_C2)


@pytest.mark.parametrize("signature", [CURRENT_C2, LEGACY_C2, LEGACY_WAZUH, OUTBOUND_SURI_C2, OUTBOUND_SNORT_C2,
    "SOC-MALWARE: TLS SNI Malicious C2 Domain Indicator (evil-c2.lab)",
    "SYNTHETIC unclassified network indicator"], ids=["current-9030", "legacy-9030", "legacy-100104", "outbound-suri-r3", "outbound-snort-r3", "lab-domain", "neutral"])
@pytest.mark.parametrize("severity", ["CRITICAL", "critical"])
def test_critical_source_priority_is_not_a_compromise_or_containment_decision(signature, severity):
    interpreter = SecurityEventInterpreter()
    value = interpreter.interpret_alert(signature, severity=severity)
    assert value["source_signature"] == signature and value["severity_ko"] == "심각"
    assert "원천 경보" in value["severity_desc"] and "조사 우선순위" in value["severity_desc"]
    assert "침해 성공·격리/차단 필요성·조치 승인을 확정하지 않습니다" in value["severity_desc"]
    assert "긴급 침해 사고" not in value["severity_desc"]
    assert "즉각적인 격리" not in value["severity_desc"]
    assert "즉시 격리" not in value["severity_desc"] and "즉시 차단" not in value["severity_desc"]
    assert "추가 검증 필요" in value["compromise_status"]
    assert interpreter.interpret_alert(signature, severity=severity) == value


def test_current_wazuh_description_keeps_critical_label_without_asserting_containment():
    signature = current_wazuh_description()
    value = SecurityEventInterpreter().interpret_alert(signature, severity="CRITICAL")
    assert value["source_signature"] == signature and value["severity_ko"] == "심각"
    assert "확정하지 않습니다" in value["severity_desc"]
    assert "긴급 침해 사고" not in value["severity_desc"] and "즉각적인 격리" not in value["severity_desc"]
    assert "확인되지 않았습니다" in value["security_meaning"]
    assert "별도 승인" in value["recommended_checks"][0]


@pytest.mark.parametrize("signature", [CURRENT_C2, LEGACY_C2, LEGACY_WAZUH, LEGACY_SNORT, OUTBOUND_SURI_C2, OUTBOUND_SNORT_C2,
    "SNORT-MALWARE: Potential Interactive Reverse Shell /bin/sh Output",
    "SOC-MALWARE: TLS SNI Malicious C2 Domain Indicator (evil-c2.lab)",
    "CUSTOM-TROJAN: SYNTHETIC network indicator"])
def test_c2_explanations_keep_network_observation_separate_from_execution_and_containment(signature):
    value = SecurityEventInterpreter().interpret_alert(signature, severity="CRITICAL", mitre_id="T1071")
    assert value["source_signature"] == signature and value["severity_ko"] == "심각"
    assert "규칙 조건과 일치한 관측" in value["security_meaning"]
    assert "확인되지 않았습니다" in value["security_meaning"]
    for field in ("security_meaning", "severity_desc"):
        assert "제어권을 획득" not in value[field]
        assert "침해 가능성이 매우 높습니다" not in value[field]
        assert "긴급 침해 사고" not in value[field]
    checks = value["recommended_checks"]
    assert "원문·PCAP" in checks[0] and "프로세스·로그·연결 기록" in checks[0]
    assert "읽기 전용" in checks[0] and "별도 승인과 검증" in checks[0]
    assert all("즉각 격리" not in item and "즉시 격리" not in item and
               "즉시 차단" not in item and "메모리 덤프를 확보" not in item for item in checks)
    assert checks[-1].startswith("원천 제공 ATT&CK 참고 정의(실제 행위 확인 아님): T1071")


@pytest.mark.parametrize("embedded", ["SSH BRUTE FORCE", "SQL INJECTION", "MALWARE REVERSE SHELL", "neutral source text"])
def test_canonical_c2_wrapper_wins_over_embedded_keywords_without_asserting_source_truth(embedded):
    signature = C2_PREFIX + embedded + "]"
    value = SecurityEventInterpreter().interpret_alert(signature, severity="CRITICAL", mitre_id="T1071")
    assert value["source_signature"] == signature and value["severity_ko"] == "심각"
    assert value["korean_title"] == "C2 관련 네트워크 지표의 원천 분류"
    assert "원천의 신원·진실성을 검증하지 않습니다" in value["security_meaning"]
    assert "침해 성공은 확인되지 않았습니다" in value["security_meaning"]
    assert "제어권을 획득" not in value["security_meaning"]
    assert "읽기 전용" in value["recommended_checks"][0] and "별도 승인" in value["recommended_checks"][0]
    assert value["recommended_checks"][-1].startswith("원천 제공 ATT&CK 참고 정의(실제 행위 확인 아님)")


@pytest.mark.parametrize("embedded", ["SSH BRUTE FORCE", "SQL INJECTION", "MALWARE REVERSE SHELL", "neutral source text"])
def test_canonical_volume_wrapper_never_becomes_authentication_attack_or_mitre_proof(embedded):
    signature = VOLUME_PREFIX + embedded + "]"
    value = SecurityEventInterpreter().interpret_alert(signature, severity="CRITICAL", mitre_id="T1110")
    assert value["source_signature"] == signature and value["severity_ko"] == "심각"
    assert value["korean_title"] == "SYN·로그인 URI HTTP POST 빈도 조건의 원천 분류"
    assert "원천의 신원·진실성을 검증하지 않습니다" in value["security_meaning"]
    assert "인증 성공·실패는 이 관측으로 확인되지 않습니다" in value["security_meaning"]
    assert "우회하려는 시도" not in value["security_meaning"]
    assert all("ATT&CK" not in item and "T1110" not in item for item in value["recommended_checks"])
    assert "인증 결과나 침해 판정을 뜻하지 않습니다" in value["severity_desc"]


def test_dictionary_priority_metadata_and_other_severities_are_preserved_by_interpretation():
    before = deepcopy(SEVERITY_MAP)
    interpreter = SecurityEventInterpreter()
    critical = interpreter.interpret_alert(CURRENT_C2, severity="CRITICAL")
    assert SEVERITY_MAP["CRITICAL"]["ko"] == critical["severity_ko"] == "심각"
    assert SEVERITY_MAP["CRITICAL"]["en"] == "Critical"
    assert SEVERITY_MAP["CRITICAL"]["badge_class"] == "bg-red-500/20 text-red-400 border-red-500/30"
    for severity in ("HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        result = interpreter.interpret_alert("SYNTHETIC network observation", severity=severity)
        assert result["severity_ko"] == before[severity]["ko"]
        assert result["severity_desc"] == before[severity]["desc"]
    assert SEVERITY_MAP == before
