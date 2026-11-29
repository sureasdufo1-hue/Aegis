"""SYN-volume source and Korean explanation contracts; not native engine proof.

All source descriptions and embedded strings are local fixtures. No telemetry,
Manager, PCAP, model, service or historical evidence is modified or executed.
"""
import re
import xml.etree.ElementTree as ET
from copy import deepcopy
from pathlib import Path

import pytest

from analyzer.ai.localization.interpreter import SecurityEventInterpreter
from analyzer.ai.localization.korean_dict import SEVERITY_MAP, SIGNATURE_MAP
from dashboard import rules_manager, telemetry
from scripts.validate_rules import RuleValidator

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "wazuh/rules/local_rules.xml"
RELATIVE = "wazuh/rules/local_rules.xml"
OLD_SIGNATURE = "SOC-RECON: Bounded TCP SYN burst observed"
NEW_SIGNATURE = "SOC-VOLUME: Bounded TCP SYN burst observed"
WRAPPER_PREFIX = (
    "SOC-VOLUME: Bounded TCP SYN packet threshold matched; "
    "scan intent and compromise not established ["
)


def test_volume_and_scan_selectors_are_disjoint_and_preserve_other_source_ids():
    rules = ET.parse(SOURCE).getroot()
    scan = rules.find(".//rule[@id='100101']")
    volume = rules.find(".//rule[@id='100122']")
    assert scan is not None and volume is not None
    assert scan.attrib == {"id": "100101", "level": "6"}
    assert scan.findtext("field") == "^900000[1-4]$"
    assert scan.findtext("mitre/id") == "T1046"
    assert volume.attrib == {"id": "100122", "level": "6"}
    assert [child.tag for child in volume] == ["if_sid", "field", "description"]
    assert volume.findtext("if_sid") == "86601,100100"
    assert volume.find("field").attrib == {"name": "alert.signature_id", "type": "pcre2"}
    assert volume.findtext("field") == "^9000005$"
    assert volume.findtext("description") == WRAPPER_PREFIX + "$(alert.signature)]"
    assert volume.find("mitre") is None and volume.find("group") is None
    # These are selector membership checks, not a simulation of native Wazuh
    # hierarchy, inherited groups, decoder output or live alert production.
    for sid in range(9000001, 9000007):
        assert bool(re.fullmatch(scan.findtext("field"), str(sid))) == (sid <= 9000004)
        assert bool(re.fullmatch(volume.findtext("field"), str(sid))) == (sid == 9000005)
    for sid in (9039001, 9000020, 9010001, 9020001, 9020010, 9030002):
        assert re.fullmatch(volume.findtext("field"), str(sid)) is None


def test_new_volume_rule_has_one_repository_owner_and_does_not_activate_host_outcome_rules():
    validator = RuleValidator(ROOT)
    assert validator.parse_wazuh_rules() >= 9
    assert validator.wazuh_rule_ids[100122][0] == RELATIVE
    assert 100110 not in validator.wazuh_rule_ids and 100111 not in validator.wazuh_rule_ids
    assert not [finding for finding in validator.findings if finding.severity == "ERROR"]


def test_volume_catalogue_does_not_load_events_or_claim_mitre_runtime_or_hits(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("SOURCE_CATALOG_MUST_NOT_LOAD_TELEMETRY")

    monkeypatch.setattr(telemetry, "load_normalized_alerts", forbidden)
    rows = [row for row in rules_manager.get_repository_detection_rules(ROOT)
            if row["engine"] == "Wazuh" and row["sid"] == 100122]
    assert len(rows) == 1
    row = rows[0]
    assert row["file"] == RELATIVE and row["action"] == "LEVEL 6"
    assert row["status"] == "SOURCE_ONLY" and row["runtime_status"] == "NOT VERIFIED"
    assert row["mitre_ids"] == [] and row["mitre_id"] == "" and row["mitre_mapping_status"] == "NOT VERIFIED"
    assert all(key not in row for key in ("hits", "last_seen", "runtime_pass", "accepted_alert_count"))


@pytest.mark.parametrize("signature", [OLD_SIGNATURE, NEW_SIGNATURE], ids=["retained-rev1", "prepared-rev2"])
@pytest.mark.parametrize("severity", ["MEDIUM", "HIGH", "CRITICAL"])
def test_bounded_syn_signature_never_inherits_scan_intent_or_t1046_from_old_metadata(signature, severity):
    before = deepcopy(SIGNATURE_MAP)
    interpreter = SecurityEventInterpreter()
    value = interpreter.interpret_alert(signature, category="attempted-recon", severity=severity, mitre_id="T1046")
    assert value["source_signature"] == signature
    assert value["korean_title"] == "제한된 TCP SYN 패킷 빈도 관측"
    assert value["severity_ko"] == SEVERITY_MAP[severity]["ko"]
    assert "단일 목적지 포트" in value["security_meaning"] and "재전송" in value["security_meaning"]
    assert "스캔 의도·열린 포트·침해 성공을 증명하지 않습니다" in value["security_meaning"]
    assert "스캔 의도" in value["severity_desc"] and "뜻하지 않습니다" in value["severity_desc"]
    assert "읽기 전용" in value["recommended_checks"][0] and "별도 승인" in value["recommended_checks"][0]
    assert all("T1046" not in item and "ATT&CK" not in item for item in value["recommended_checks"])
    assert "공격자가" not in value["security_meaning"]
    assert "전송하여" not in value["security_meaning"]
    assert SIGNATURE_MAP == before
    assert interpreter.interpret_alert(signature, category="attempted-recon", severity=severity, mitre_id="T1046") == value


@pytest.mark.parametrize("embedded", [OLD_SIGNATURE, NEW_SIGNATURE, "SCAN RECON SSH BRUTE FORCE", "SQL INJECTION MALWARE REVERSE SHELL"])
def test_manager_volume_wrapper_is_neutral_even_with_legacy_or_unrelated_embedded_keywords(embedded):
    description = ET.parse(SOURCE).getroot().findtext(".//rule[@id='100122']/description")
    signature = description.replace("$(alert.signature)", embedded)
    value = SecurityEventInterpreter().interpret_alert(signature, severity="MEDIUM", mitre_id="T1046")
    assert value["source_signature"] == signature and value["korean_title"] == "제한된 TCP SYN 패킷 빈도 관측"
    assert "원천의 신원·진실성을 검증하지 않습니다" in value["security_meaning"]
    assert "증명하지 않습니다" in value["security_meaning"]
    assert "공격자가" not in value["security_meaning"] and "우회하려는 시도" not in value["security_meaning"]
    assert all("ATT&CK" not in item and "T1046" not in item for item in value["recommended_checks"])


def test_bounded_syn_dictionary_aliases_are_neutral_without_reclassifying_other_scan_sources():
    assert SIGNATURE_MAP[OLD_SIGNATURE] == SIGNATURE_MAP[NEW_SIGNATURE]
    assert SIGNATURE_MAP[OLD_SIGNATURE]["category_ko"] == "네트워크 수량 관측"
    signature = "SOC-SCAN: Nmap Stealth NULL Scan Detected (Zero Flags)"
    value = SecurityEventInterpreter().interpret_alert(signature, severity="MEDIUM", mitre_id="T1046")
    assert value["source_signature"] == signature and "Nmap" in value["korean_title"]
    assert value["severity_desc"] == SEVERITY_MAP["MEDIUM"]["desc"]
    assert any("T1046" in item for item in value["recommended_checks"])
