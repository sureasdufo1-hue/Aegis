"""Static integrity and boundary tests for Track A Gingerbread & Honey-Token rules."""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from scripts.validate_rules import RuleValidator

ROOT = Path(__file__).resolve().parents[1]
SURICATA_DECEPTION = ROOT / "suricata" / "rules" / "9031-deception-gingerbread.rules"
SNORT_DECEPTION = ROOT / "snort" / "rules" / "9131-deception-gingerbread.rules"
WAZUH_DECEPTION = ROOT / "wazuh" / "rules" / "deception_rules.xml"


def _active_rule_lines(path: Path) -> list[str]:
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def test_track_a_suricata_rules_passive_and_sid_range():
    lines = _active_rule_lines(SURICATA_DECEPTION)
    assert len(lines) == 5
    sids = []
    for line in lines:
        assert line.startswith("alert "), "Suricata deception rules must remain passive alert-only"
        match = re.search(r"\bsid:(\d+);", line)
        assert match is not None
        sid = int(match.group(1))
        assert 9031001 <= sid <= 9031010
        sids.append(sid)
    assert sids == [9031001, 9031002, 9031003, 9031004, 9031005]
    assert any("AEGIS_HONEY_TOK_" in line for line in lines)


def test_track_a_snort_rules_passive_and_parity():
    lines = _active_rule_lines(SNORT_DECEPTION)
    assert len(lines) == 5
    sids = []
    for line in lines:
        assert line.startswith("alert "), "Snort deception rules must remain passive alert-only"
        match = re.search(r"\bsid:(\d+);", line)
        assert match is not None
        sid = int(match.group(1))
        assert 9131001 <= sid <= 9131010
        sids.append(sid)
    assert sids == [9131001, 9131002, 9131003, 9131004, 9131005]
    assert any("AEGIS_HONEY_TOK_" in line for line in lines)


def test_track_a_wazuh_deception_xml_and_rule_ids():
    root = ET.fromstring(WAZUH_DECEPTION.read_text(encoding="utf-8"))
    assert root.tag == "group"
    rule_ids = [int(elem.attrib["id"]) for elem in root.findall("rule")]
    assert rule_ids == [100140, 100141, 100142, 100143]
    levels = {int(elem.attrib["id"]): int(elem.attrib["level"]) for elem in root.findall("rule")}
    assert levels == {100140: 12, 100141: 14, 100142: 15, 100143: 13}


def test_repo_rule_validator_passes_with_no_sid_collisions():
    validator = RuleValidator(ROOT)
    assert validator.validate_all() is True
    errors = [f for f in validator.findings if f.severity == "ERROR"]
    assert errors == []
