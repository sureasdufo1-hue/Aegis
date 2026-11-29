"""Synthetic event-time window checks, not attack or runtime acceptance."""
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity

NOW = datetime(2026, 11, 29, tzinfo=UTC)


def event(sid, seconds=0, *, engine=EngineType.SURICATA, severity=Severity.HIGH,
          source="10.77.20.20", signature="Synthetic classification fixture"):
    return NormalizedAlert(
        id=f"SYNTHETIC-WINDOW-{engine.value}-{sid}-{seconds}-{source}",
        timestamp=NOW + timedelta(seconds=seconds), engine=engine,
        data_provenance=DataProvenance.SYNTHETIC, sid=sid, gid=1, rev=3,
        signature=signature, severity=severity, src_ip=source, dst_ip="10.77.30.20",
        raw_data={"synthetic": True},
    )


@pytest.mark.parametrize("seconds,within", [(899, True), (900, True), (901, False)])
@pytest.mark.parametrize("reverse", [False, True])
def test_default_event_time_window_includes_900_and_excludes_901_in_either_arrival_order(seconds, within, reverse):
    engine = CorrelationEngine()
    recon, web = event(9000001), event(9010001, seconds)
    first, second = (web, recon) if reverse else (recon, web)
    assert engine.process_alert(first) is None
    result = engine.process_alert(second)
    if within:
        assert result is not None
        assert {row.id for row in result.alerts} == {recon.id, web.id}
        assert result.start_time == NOW and result.last_seen == NOW + timedelta(seconds=seconds)
        assert result.activity_status == "SUSPICIOUS_ATTEMPT"
        assert result.verdict.startswith("UNRESOLVED: Correlation candidate")
        assert "compromise not established" in result.verdict
    else:
        # A single noncritical stage does not meet the existing incident rule.
        assert result is None
        assert [row.id for row in engine.ip_sessions[recon.src_ip]] == [web.id]


def test_late_expired_stage_cannot_be_resurrected_into_the_latest_window():
    engine = CorrelationEngine()
    original, latest = event(9000001), event(9010001, 901)
    assert engine.process_alert(original) is None
    assert engine.process_alert(latest) is None
    assert engine.process_alert(original) is None
    assert [row.id for row in engine.ip_sessions[original.src_ip]] == [latest.id]
    new_recon = event(9000001, 902)
    incident = engine.process_alert(new_recon)
    assert incident is not None
    assert {row.id for row in incident.alerts} == {latest.id, new_recon.id}
    assert incident.start_time == latest.timestamp and incident.last_seen == new_recon.timestamp


def test_critical_single_stage_keeps_its_existing_incident_condition_after_expiration():
    engine = CorrelationEngine()
    original, critical = event(9000001), event(9010001, 901, severity=Severity.CRITICAL)
    assert engine.process_alert(original) is None
    incident = engine.process_alert(critical)
    assert incident is not None
    assert [row.id for row in incident.alerts] == [critical.id]
    assert incident.start_time == incident.last_seen == critical.timestamp
    assert incident.highest_severity == Severity.CRITICAL
    assert incident.activity_status == "SUSPICIOUS_ATTEMPT"
    assert incident.verdict.startswith("UNRESOLVED:")


@pytest.mark.parametrize("seconds", [899, 900, 901])
@pytest.mark.parametrize("engine_type,sid", [
    (EngineType.SURICATA, 9020001), (EngineType.SURICATA, 9020010), (EngineType.WAZUH, 100103),
])
def test_neutral_volume_observations_cannot_supply_an_attack_stage_at_window_boundaries(seconds, engine_type, sid):
    engine = CorrelationEngine()
    observation = event(sid, seconds, engine=engine_type, severity=Severity.CRITICAL,
                        signature="Legacy SSH BRUTE FORCE / SQL / C2 wording")
    observation.mitre_technique = "T1110"
    assert engine.classify_stage(observation) == "Generic Security Activity"
    assert engine.process_alert(event(9000001)) is None
    assert engine.process_alert(observation) is None
    assert all(engine.classify_stage(row) != "2. Initial Access / Exploitation"
               for row in engine.ip_sessions[observation.src_ip])


def test_source_windows_remain_separate():
    engine = CorrelationEngine()
    first = event(9000001)
    other = event(9010001, 1, source="10.77.20.21")
    assert engine.process_alert(first) is None
    assert engine.process_alert(other) is None
    assert [row.id for row in engine.ip_sessions[first.src_ip]] == [first.id]
    assert [row.id for row in engine.ip_sessions[other.src_ip]] == [other.id]


def test_diagnostic_events_do_not_establish_an_actionable_stage():
    engine = CorrelationEngine()
    diagnostic = event(9000020, signature="SOC-INFO: ICMP Ping Echo Diagnostic")
    assert engine.process_alert(diagnostic) is None
    assert engine.process_alert(event(9010001, 900)) is None
