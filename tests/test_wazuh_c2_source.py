"""Local C2 declaration/statistics regressions, not native or accepted alerts.

All event-like records below are synthetic unit fixtures, including RUNTIME
labels used to exercise provenance and native-engine separation.
"""
import re
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzer.models import DataProvenance, EngineType
from dashboard import rules_manager, telemetry

ROOT = Path(__file__).resolve().parents[1]
RELATIVE = "wazuh/rules/local_rules.xml"
NEUTRAL_DESCRIPTION = (
    "SOC-INDICATOR: C2-related network indicator observed; "
    "execution and compromise not established [$(alert.signature)]"
)


def test_c2_rule_preserves_the_native_match_and_priority_without_execution_or_compromise_mapping():
    root = ET.parse(ROOT / RELATIVE).getroot()
    matches = root.findall(".//rule[@id='100104']")
    assert len(matches) == 1
    rule = matches[0]
    assert rule.attrib == {"id": "100104", "level": "13"}
    assert [child.tag for child in rule] == ["if_sid", "field", "description"]
    assert rule.findtext("if_sid") == "86601,100100"
    selector = rule.find("field")
    assert selector is not None and selector.attrib == {"name": "alert.signature_id"}
    assert selector.text == "^9030"
    assert rule.findtext("description") == NEUTRAL_DESCRIPTION
    assert rule.find("mitre") is None and rule.find("group") is None


def test_c2_selector_keeps_the_benign_pipeline_validation_sid_outside_its_scope():
    root = ET.parse(ROOT / RELATIVE).getroot()
    selector = root.find(".//rule[@id='100104']/field").text
    # This simple anchored-prefix assertion is source policy, not native OSRegex evidence.
    assert re.match(selector, "9030001") is not None
    assert re.match(selector, "9039001") is None
    benign = root.find(".//rule[@id='100120']")
    assert benign is not None and benign.attrib == {"id": "100120", "level": "3"}
    assert benign.find("field").attrib == {"name": "alert.signature_id", "type": "pcre2"}
    assert benign.findtext("field") == "^9039001$" and benign.find("mitre") is None


def test_c2_catalogue_does_not_load_events_or_claim_mitre_coverage_or_accepted_alerts(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("LOCAL_SOURCE_CATALOG_MUST_NOT_LOAD_TELEMETRY")

    monkeypatch.setattr(telemetry, "load_normalized_alerts", forbidden)
    rows = [row for row in rules_manager.get_repository_detection_rules(ROOT)
            if row["engine"] == "Wazuh" and row["sid"] == 100104]
    assert len(rows) == 1
    row = rows[0]
    assert row["file"] == RELATIVE and row["msg"] == NEUTRAL_DESCRIPTION and row["action"] == "LEVEL 13"
    assert row["status"] == "SOURCE_ONLY" and row["runtime_status"] == "NOT VERIFIED"
    assert row["mitre_id"] == "" and row["mitre_ids"] == [] and row["mitre_mapping_status"] == "NOT VERIFIED"
    assert all(key not in row for key in ("hits", "last_seen", "active_threats", "runtime_pass", "accepted_alert_count"))


@pytest.mark.parametrize("kind", ["synthetic", "runtime-label-with-synthetic-marker", "different-native-engine"])
def test_c2_does_not_borrow_loaded_hits_from_synthetic_or_other_engine_records(monkeypatch, tmp_path, kind):
    source = tmp_path / "synthetic-c2-fixture.txt"
    source.write_text("SYNTHETIC UNIT FIXTURE; NOT RUNTIME EVIDENCE\n", encoding="utf-8")
    record = SimpleNamespace(engine=EngineType.WAZUH, sid=100104, gid=None, rev=None,
        timestamp=datetime(2026, 11, 29, tzinfo=UTC), source_path=str(source),
        data_provenance=DataProvenance.SYNTHETIC,
        raw_data={"data_provenance": "SYNTHETIC", "rule": {"id": "100104"}})
    if kind == "runtime-label-with-synthetic-marker":
        record.data_provenance = DataProvenance.RUNTIME
    elif kind == "different-native-engine":
        record.engine, record.sid, record.gid, record.rev = EngineType.SURICATA, 9030001, 1, 1
        record.data_provenance = DataProvenance.RUNTIME
        record.raw_data = {"data_provenance": "RUNTIME", "alert": {"signature_id": 9030001, "gid": 1, "rev": 1}}
    monkeypatch.setattr(telemetry, "load_normalized_alerts", lambda: [record])
    data = rules_manager.get_all_detection_rules(ROOT)
    matches = [row for row in data["rules"] if row["engine"] == "Wazuh" and row["sid"] == 100104]
    assert len(matches) == 1
    row = matches[0]
    assert row["hits"] is None and row["last_hit"] is None and row["hits_scope"] == "NOT VERIFIED"
    assert row["status"] == "SOURCE_ONLY" and row["runtime_status"] == "NOT VERIFIED"
    assert "accepted_alert_count" not in row and row["mitre_ids"] == []
