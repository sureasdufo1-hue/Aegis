"""Synthetic correlation regression; no packets, IDS, live source or attack run.

The selected 9000005 event represents the existing three-SYN threshold, not
three distinct scanned ports. Its valid volume observation must remain visible.
"""
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from test_console_live import NOW as READER_NOW
from test_current_correlation import SCOPE_HASH, event, prepared

from analyzer.detection.batch_correlation import BatchCorrelationEngine
from analyzer.detection.correlation_engine import CorrelationEngine, MetadataCorrelationAlert
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity
from dashboard.current_correlation import build_current_correlation
from dashboard.received_observations import observation_context

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def alert(sid, *, engine=EngineType.SURICATA, gid=1, rev=1, seconds=0,
          signature="SOC-RECON: Bounded TCP SYN burst observed", mitre="T1046", severity=Severity.MEDIUM):
    return NormalizedAlert(id=f"synthetic-{engine}-{gid}-{sid}-{rev}-{seconds}", timestamp=NOW + timedelta(seconds=seconds),
        engine=engine, data_provenance=DataProvenance.SYNTHETIC, sid=sid, rev=rev, gid=gid,
        signature=signature, mitre_technique=mitre, severity=severity, src_ip="10.77.20.20", src_port=45142,
        dst_ip="10.77.30.20", dst_port=80, protocol="TCP", raw_data={"synthetic": True})


@pytest.mark.parametrize("engine,sid", [(EngineType.SURICATA, 9000005), (EngineType.SNORT, 9100023),
                                       (EngineType.WAZUH, 100122)])
@pytest.mark.parametrize("reverse", [False, True])
def test_exact_volume_rules_override_scan_label_mitre_and_critical_without_erasing_events(engine, sid, reverse):
    volume = alert(sid, engine=engine, severity=Severity.CRITICAL,
        signature="SOC-VOLUME: SCAN RECON; scan intent and compromise not established")
    web = alert(9010001, seconds=1, signature="SQL marker observation", mitre=None, severity=Severity.HIGH)
    original = deepcopy(volume.model_dump())
    core = CorrelationEngine()
    assert core.classify_stage(volume) == "Generic Security Activity"
    ordered = [web, volume] if reverse else [volume, web]
    assert [core.process_alert(row) for row in ordered] == [None, None]
    assert core.ip_sessions[volume.src_ip] == ordered and volume.model_dump() == original
    assert BatchCorrelationEngine().analyze_alert_batch(ordered) == []


def test_metadata_missing_gid_is_allowed_only_for_the_known_suricata_volume_namespace():
    value = MetadataCorrelationAlert(id="synthetic-volume", timestamp=NOW, engine=EngineType.SURICATA,
        data_provenance=DataProvenance.UNKNOWN, signature="SCAN RECON", sid=9000005, gid=None,
        severity=Severity.CRITICAL, src_ip="10.77.20.20", dst_ip="10.77.30.20", mitre_technique="T1046")
    core = CorrelationEngine()
    assert core.classify_stage(value) == "Generic Security Activity" and core.process_metadata(value) is None
    assert value.gid is None


@pytest.mark.parametrize("engine,sid,gid", [(EngineType.SURICATA, 9000005, 2),
    (EngineType.SNORT, 9100023, 2), (EngineType.WAZUH, 100122, 2), (EngineType.HOST, 9000005, 1)])
def test_same_number_in_another_generator_or_producer_is_not_silently_suppressed(engine, sid, gid):
    value = alert(sid, engine=engine, gid=gid, signature="SCAN classification", mitre="T1046")
    assert CorrelationEngine().classify_stage(value) == "1. Reconnaissance"


def test_legacy_wazuh_recon_wrapper_without_underlying_sid_is_not_guessed_to_be_volume():
    value = alert(100101, engine=EngineType.WAZUH, signature="Reconaissance classification", mitre="T1046")
    assert "data" not in value.raw_data
    assert CorrelationEngine().classify_stage(value) == "1. Reconnaissance"


@pytest.mark.parametrize("sid", [9000001, 9000002, 9000003, 9000004])
def test_distinct_null_xmas_fin_synfin_pattern_and_web_keep_two_stage_candidate(sid):
    core = CorrelationEngine()
    recon = alert(sid, signature="Observed non-volume flag pattern", mitre=None)
    web = alert(9010001, seconds=1, signature="SQL marker observation", mitre=None, severity=Severity.HIGH)
    assert core.process_alert(recon) is None
    candidate = core.process_alert(web)
    assert candidate is not None and candidate.attack_stages == ["1. Reconnaissance", "2. Initial Access / Exploitation"]
    assert candidate.alerts == [recon, web] and candidate.activity_status == "SUSPICIOUS_ATTEMPT"
    assert candidate.verdict.startswith("UNRESOLVED:")


@pytest.mark.parametrize("wrapper,revision", [("100101", "1"), ("100122", "2")])
@pytest.mark.parametrize("include_web", [False, True])
def test_same_port_syn_threshold_and_optional_web_keep_no_two_stage_candidate_and_identical_received(wrapper, revision, include_web):
    syn = event(1, 9000005, -2)
    syn["_source"]["rule"]["id"] = wrapper
    syn["_source"]["data"]["alert"].update(rev=revision, signature="SOC-RECON: Bounded TCP SYN burst observed")
    web = event(2, 9010001, -1)
    rows, received = prepared([syn, web] if include_web else [syn])
    original = deepcopy(received)
    contexts = [observation_context(received, item["id"], now=READER_NOW) for item in received["rows"]]
    result = build_current_correlation(rows, received=received, reader_scope_sha256=SCOPE_HASH, now=READER_NOW)
    assert result["status"] == "CONNECTED" and result["candidates"] == result["excluded"] == []
    assert received == original and len(received["rows"]) == (2 if include_web else 1)
    assert received["rows"][0]["sid"] == "9000005" and received["rows"][0]["rule_id"] == wrapper
    if include_web:
        assert received["rows"][1]["sid"] == "9010001"
    assert [observation_context(received, item["id"], now=READER_NOW) for item in received["rows"]] == contexts


@pytest.mark.parametrize("sid", [9000001, 9000002, 9000003, 9000004])
def test_reader_keeps_distinct_flag_pattern_web_contributors_and_leaves_volume_in_original_list(sid):
    rows, received = prepared([event(1, 9000005, -3), event(2, sid, -2), event(3, 9010001, -1)])
    original = deepcopy(received)
    result = build_current_correlation(rows, received=received, reader_scope_sha256=SCOPE_HASH, now=READER_NOW)
    assert result["status"] == "CONNECTED" and len(result["candidates"]) == 1
    candidate = result["candidates"][0]
    assert candidate["member_observation_ids"] == [item["id"] for item in received["rows"][1:]]
    assert candidate["stages"] == ["1. Reconnaissance", "2. Initial Access / Exploitation"]
    assert candidate["incident_verdict"] == "UNRESOLVED" and candidate["counts_as_accepted_alert"] is False
    assert received == original and len(received["rows"]) == 3
    assert result["actions_created"] == result["model_calls"] == 0
