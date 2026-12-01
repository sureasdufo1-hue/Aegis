"""SID collisions must fail static validation within each IDS engine's scan."""
from pathlib import Path

import pytest

from scripts.validate_rules import RuleValidator


ENGINES = [("Suricata", "suricata", 9000001), ("Snort", "snort", 9100001)]


def rule(sid: int, *, rev: int = 1) -> str:
    return f'alert tcp any any -> any any (msg:"SID fixture"; sid:{sid}; rev:{rev};)\n'


def write_rule(root: Path, directory: str, filename: str, content: str) -> Path:
    path = root / directory / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def scan(validator: RuleValidator, engine: str) -> int:
    return getattr(validator, f"parse_{engine.lower()}_rules")()


def duplicates(validator: RuleValidator):
    return [finding for finding in validator.findings if finding.message.startswith("Duplicate SID ")]


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_same_file_duplicate_with_different_revision_fails(tmp_path, engine, directory, sid, capsys):
    write_rule(tmp_path, f"{directory}/rules", "local.rules", rule(sid) + rule(sid, rev=2))
    validator = RuleValidator(tmp_path)

    assert validator.validate_all() is False

    finding, = duplicates(validator)
    assert (finding.rule_type, finding.sid, finding.severity) == (engine, sid, "ERROR")
    assert (finding.file, finding.line) == (f"{directory}/rules/local.rules", 2)
    assert finding.message.endswith(f"{directory}/rules/local.rules:1")
    assert "RULE INTEGRITY VALIDATION FAILED" in capsys.readouterr().out


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_cross_file_duplicate_is_an_error_at_the_later_definition(tmp_path, engine, directory, sid):
    write_rule(tmp_path, f"{directory}/rules", "a.rules", rule(sid))
    write_rule(tmp_path, f"{directory}/rules", "b.rules", "# comment\n" + rule(sid))
    validator = RuleValidator(tmp_path)

    assert scan(validator, engine) == 2

    finding, = duplicates(validator)
    assert finding.severity == "ERROR"
    assert finding.file == f"{directory}/rules/b.rules"
    assert finding.line == 2
    assert finding.message.endswith(f"{directory}/rules/a.rules:1")


def test_unique_custom_ids_in_both_engines_and_wazuh_pass(tmp_path):
    for _, directory, sid in ENGINES:
        write_rule(tmp_path, f"{directory}/rules", "a.rules", rule(sid))
        write_rule(tmp_path, f"{directory}/rules", "b.rules", rule(sid + 1))
    write_rule(tmp_path, "wazuh/rules", "local.xml",
               '<group name="test"><rule id="100100"><description>Fixture</description></rule></group>')
    validator = RuleValidator(tmp_path)

    assert validator.validate_all() is True
    assert validator.findings == []


def test_same_number_in_different_engines_is_not_a_sid_collision(tmp_path):
    # Snort still receives its independent allocation warning for this number.
    sid = 9000001
    write_rule(tmp_path, "suricata/rules", "local.rules", rule(sid))
    write_rule(tmp_path, "snort/rules", "local.rules", rule(sid))
    write_rule(tmp_path, "wazuh/rules", "local.xml",
               f'<group name="test"><rule id="{sid}"><description>Fixture</description></rule></group>')
    validator = RuleValidator(tmp_path)

    assert validator.parse_suricata_rules() == 1
    assert validator.parse_snort_rules() == 1
    assert validator.parse_wazuh_rules() == 1

    assert duplicates(validator) == []
    warning, = validator.findings
    assert (warning.rule_type, warning.sid, warning.severity) == ("Snort", sid, "WARNING")
    assert "outside Snort custom allocation" in warning.message


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_including_legacy_source_does_not_hide_a_mirrored_collision(tmp_path, engine, directory, sid):
    write_rule(tmp_path, f"{directory}/rules", "local.rules", rule(sid))
    write_rule(tmp_path, f"rules/{directory}", "local.rules", rule(sid))
    validator = RuleValidator(tmp_path, include_legacy=True)

    assert scan(validator, engine) == 2

    finding, = duplicates(validator)
    assert finding.severity == "ERROR"
    assert finding.file == f"rules/{directory}/local.rules"
    assert finding.message.endswith(f"{directory}/rules/local.rules:1")


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_rescanning_unique_source_does_not_create_a_duplicate(tmp_path, engine, directory, sid):
    write_rule(tmp_path, f"{directory}/rules", "local.rules", rule(sid))
    validator = RuleValidator(tmp_path)

    assert scan(validator, engine) == scan(validator, engine) == 1
    assert validator.findings == []


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_rescanning_duplicate_source_retains_one_real_collision(tmp_path, engine, directory, sid):
    write_rule(tmp_path, f"{directory}/rules", "local.rules", rule(sid) + rule(sid))
    validator = RuleValidator(tmp_path)

    assert scan(validator, engine) == scan(validator, engine) == 2
    assert len(duplicates(validator)) == 1


def test_rescan_preserves_other_engine_findings(tmp_path):
    write_rule(tmp_path, "suricata/rules", "local.rules", rule(9000001))
    write_rule(tmp_path, "snort/rules", "local.rules", rule(9100001) + rule(9100001))
    validator = RuleValidator(tmp_path)
    validator.parse_suricata_rules()
    validator.parse_snort_rules()

    validator.parse_suricata_rules()

    finding, = duplicates(validator)
    assert finding.rule_type == "Snort" and finding.severity == "ERROR"


@pytest.mark.parametrize("engine,directory,sid", ENGINES)
def test_duplicate_error_blocks_release_rule_policy_check(tmp_path, monkeypatch, engine, directory, sid):
    from scripts import verify_master_release_gate

    for _, rule_directory, rule_sid in ENGINES:
        write_rule(tmp_path, f"{rule_directory}/rules", "local.rules", rule(rule_sid))
    write_rule(tmp_path, f"{directory}/rules", "extra.rules", rule(sid))
    write_rule(tmp_path, "wazuh/rules", "local.xml",
               '<group name="test"><rule id="100100"><description>Fixture</description></rule></group>')
    monkeypatch.setattr(verify_master_release_gate, "REPO_ROOT", tmp_path)

    passed, reason = verify_master_release_gate.check_dac_rules()

    assert passed is False
    assert "Static rule policy check failed" in reason
