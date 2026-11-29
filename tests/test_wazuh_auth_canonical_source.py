"""Current auth invariants and immutable EV-WAZUH-012 history, not live proof.

No private runtime candidate, credentials, event dataset or service is required.
"""
import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from dashboard import rules_manager, telemetry
from scripts.validate_rules import RuleValidator

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = "wazuh/rules/local_rules.xml"
SOURCE = ROOT / RELATIVE
HISTORICAL_SNAPSHOT = ROOT / "evidence/EV-WAZUH-012/deployed-local-rules.snapshot.xml"
HISTORICAL_SHA256 = "b911deaf8225f4e84cce53541a7881e0d178e32d59b0358917eb5560e1b9c9be"
WEB_RELATIVE = "wazuh/rules/soc_web_access.xml"
WEB_SHA256 = "21102cb4886d6013bba8c447c4d1bc4c6d49d94c1052e86986ca1c55f54578f1"
NEUTRAL_DESCRIPTION = (
    "SOC-ANOMALY: Network SYN or HTTP login-request volume threshold matched; "
    "authentication outcome not established [$(alert.signature)]"
)
# Current auth and unchanged nodes survive subsequent classification corrections.
RETAINED_NODES = {
    "100100": (151, "0a1365fb9480d0d53aad756a94c6faa5d40f563bcc36817c866be3247724a0a3"),
    "100120": (270, "b0df8699da505176c3341ec4485c8cb09ed61343c983e522785f0f83262901ac"),
    "100121": (267, "50d33b2d7020280d553b1d89a78d9c037409fd8f30761edae3221f7d68fce3af"),
    "100102": (309, "38ef203c9d61b5eb1132af9c5725d3aae6e962ce7ae49d1942bae32778f97897"),
    "100103": (316, "d3221af7236f185dae0cff09958cc0ab4f7b698831c6f49eed05a5e1eabb9df6"),
}
HISTORICAL_RECON_NODE = (315, "bbe0ab16574c29d6d3d7f294702a0b6693c166bc372d5b680a9d741f96e56bcd")


def test_historical_deployed_snapshot_keeps_the_exact_reviewed_candidate_without_private_dependencies():
    raw = HISTORICAL_SNAPSHOT.read_bytes()
    assert len(raw) == 3312
    assert hashlib.sha256(raw).hexdigest() == HISTORICAL_SHA256
    # This old node is intentionally changed in current source; its reviewed
    # bytes and the original auth snapshot pin remain historical commitments.
    old_recon = re.findall(rb'<rule id="100101".*?</rule>', raw, re.DOTALL)
    assert len(old_recon) == 1
    assert (len(old_recon[0]), hashlib.sha256(old_recon[0]).hexdigest()) == HISTORICAL_RECON_NODE


def test_volume_rule_selects_only_the_reviewed_sids_without_authentication_or_attack_mapping():
    root = ET.parse(SOURCE).getroot()
    matches = root.findall(".//rule[@id='100103']")
    assert len(matches) == 1
    rule = matches[0]
    assert rule.attrib == {"id": "100103", "level": "8"}
    assert [child.tag for child in rule] == ["if_sid", "field", "description"]
    assert rule.findtext("if_sid") == "86601,100100"
    selector = rule.find("field")
    assert selector is not None
    assert selector.attrib == {"name": "alert.signature_id", "type": "pcre2"}
    assert selector.text == "^(?:9020001|9020010)$"
    assert rule.findtext("description") == NEUTRAL_DESCRIPTION
    assert rule.find("mitre") is None and rule.find("group") is None
    assert "brute" not in rule.findtext("description").lower()


@pytest.mark.parametrize("rule_id", RETAINED_NODES)
def test_auth_and_unchanged_rule_nodes_keep_their_exact_prechange_bytes(rule_id):
    nodes = re.findall(rb'<rule id="' + rule_id.encode("ascii") + rb'".*?</rule>', SOURCE.read_bytes(), re.DOTALL)
    expected_bytes, expected_sha256 = RETAINED_NODES[rule_id]
    assert len(nodes) == 1
    assert len(nodes[0]) == expected_bytes
    assert hashlib.sha256(nodes[0]).hexdigest() == expected_sha256


def test_disabled_volume_to_host_outcome_correlations_are_not_active_rules():
    root = ET.parse(SOURCE).getroot()
    ids = [rule.attrib["id"] for rule in root.findall(".//rule")]
    assert len(ids) == len(set(ids)) == 8
    assert set(ids) == set(RETAINED_NODES) | {"100101", "100104", "100122"}
    assert not {"100110", "100111", "5715", "5760", "100130"}.intersection(ids)


def test_separate_informational_web_access_source_is_preserved_byte_for_byte():
    raw = (ROOT / WEB_RELATIVE).read_bytes()
    assert len(raw) == 701 and hashlib.sha256(raw).hexdigest() == WEB_SHA256
    rules = ET.fromstring(raw).findall(".//rule")
    assert len(rules) == 1 and rules[0].attrib == {"id": "100130", "level": "3"}
    assert rules[0].findtext("decoded_as") == "soc-lab-python-http"
    assert rules[0].find("mitre") is None and rules[0].find("active-response") is None


def test_actual_catalogue_keeps_volume_source_only_without_live_hits_or_authentication_claims(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("LOCAL_SOURCE_CATALOG_MUST_NOT_LOAD_TELEMETRY")

    monkeypatch.setattr(telemetry, "load_normalized_alerts", forbidden)
    rows = [row for row in rules_manager.get_repository_detection_rules(ROOT) if row["engine"] == "Wazuh"]
    assert not {100110, 100111}.intersection(row["sid"] for row in rows)
    volume = [row for row in rows if row["sid"] == 100103]
    assert len(volume) == 1
    row = volume[0]
    assert row["file"] == RELATIVE and row["msg"] == NEUTRAL_DESCRIPTION
    assert row["status"] == "SOURCE_ONLY" and row["runtime_status"] == "NOT VERIFIED"
    assert row["mitre_id"] == "" and row["mitre_ids"] == [] and row["mitre_technique"] == ""
    assert row["mitre_mapping_status"] == "NOT VERIFIED" and row["stage"] != "Credential Access"
    assert all(field not in row for field in ("hits", "last_seen", "active_threats", "runtime_pass"))
    assert [row["file"] for row in rows if row["sid"] == 100130] == [WEB_RELATIVE]


def test_repository_xml_static_scan_has_unique_volume_and_web_owners():
    validator = RuleValidator(ROOT)
    assert validator.parse_wazuh_rules() >= 8
    assert validator.wazuh_rule_ids[100103][0] == RELATIVE
    assert validator.wazuh_rule_ids[100130][0] == WEB_RELATIVE
    assert 100110 not in validator.wazuh_rule_ids and 100111 not in validator.wazuh_rule_ids
    assert not [finding for finding in validator.findings if finding.severity == "ERROR"]
