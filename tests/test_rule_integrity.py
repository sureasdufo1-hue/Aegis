"""
tests/test_rule_integrity.py
Unit tests verifying Detection-as-Code (DaC) ruleset syntax and integrity.
Ensures zero errors and zero warnings across canonical Suricata, Snort 3, and Wazuh rules.
"""

from scripts.validate_rules import REPO_ROOT, RuleValidator


def test_canonical_rules_integrity():
    validator = RuleValidator(REPO_ROOT, include_legacy=False)
    suri_count = validator.parse_suricata_rules()
    snort_count = validator.parse_snort_rules()
    wazuh_count = validator.parse_wazuh_rules()

    assert suri_count >= 20, f"Expected at least 20 canonical Suricata rules, got {suri_count}"
    assert snort_count >= 10, f"Expected at least 10 canonical Snort rules, got {snort_count}"
    assert wazuh_count >= 5, f"Expected at least 5 Wazuh XML rules, got {wazuh_count}"

    errors = [f for f in validator.findings if f.severity == "ERROR"]
    warnings = [f for f in validator.findings if f.severity == "WARNING"]

    assert len(errors) == 0, f"Canonical rules contain errors: {errors}"
    assert len(warnings) == 0, f"Canonical rules contain warnings: {warnings}"


def test_suricata_sid_allocations():
    validator = RuleValidator(REPO_ROOT, include_legacy=False)
    validator.parse_suricata_rules()

    for sid in validator.suricata_sids:
        assert 9000000 <= sid <= 9099999, f"Suricata SID {sid} is outside 9000000-9099999 range"


def test_snort_sid_allocations():
    validator = RuleValidator(REPO_ROOT, include_legacy=False)
    validator.parse_snort_rules()

    for sid in validator.snort_sids:
        assert 9100000 <= sid <= 9199999, f"Snort SID {sid} is outside 9100000-9199999 range"



def test_wazuh_consecutive_groups_are_all_counted_and_duplicates_still_fail(tmp_path):
    directory = tmp_path / "wazuh/rules"
    directory.mkdir(parents=True)
    path = directory / "groups.xml"
    path.write_text('<?xml version="1.0"?>\n<group name="one"><rule id="100001" level="3"><description>One</description></rule></group>\n'
                    '<group name="two"><rule id="100002" level="3"><description>Two</description></rule></group>', encoding="utf-8-sig")
    validator = RuleValidator(tmp_path)
    assert validator.parse_wazuh_rules() == 2 and validator.findings == []
    path.write_text(path.read_text(encoding="utf-8-sig").replace('id="100002"', 'id="100001"'), encoding="utf-8")
    validator = RuleValidator(tmp_path)
    assert validator.parse_wazuh_rules() == 2
    assert any("Duplicate Wazuh rule id" in row.message for row in validator.findings)


def test_wazuh_broken_trailing_group_does_not_count_a_valid_prefix(tmp_path):
    directory = tmp_path / "wazuh/rules"
    directory.mkdir(parents=True)
    (directory / "groups.xml").write_text('<group><rule id="100001"><description>One</description></rule></group><group>', encoding="utf-8")
    validator = RuleValidator(tmp_path)
    assert validator.parse_wazuh_rules() == 0
    assert any("XML syntax parse error" in row.message for row in validator.findings)
