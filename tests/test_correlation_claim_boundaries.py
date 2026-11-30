"""Synthetic local tests: no runtime outcome, packet traffic or compromise proof."""
from datetime import UTC, datetime, timedelta

import pytest

from analyzer.detection.batch_correlation import BatchCorrelationEngine
from analyzer.detection.correlation_engine import CorrelationEngine
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity

NOW = datetime(2026, 11, 26, tzinfo=UTC)


def event(sid, label, *, seconds=0, severity=Severity.MEDIUM, dst='10.77.30.20', raw=None):
    return NormalizedAlert(
        id=f'SYNTHETIC-CLAIM-{sid}-{seconds}', timestamp=NOW + timedelta(seconds=seconds),
        engine=EngineType.SURICATA, data_provenance=DataProvenance.SYNTHETIC,
        sid=sid, gid=1, rev=1, signature=label, severity=severity,
        src_ip='10.77.20.20', dst_ip=dst,
        raw_data=raw or {'synthetic': True, 'outcome': 'failure'},
    )


@pytest.mark.parametrize('sid,label', [
    (9030010, 'Network marker without host outcome'),
    (2000000, 'Reverse Shell attempt blocked'),
    (9030001, 'Transfer classification without transfer proof'),
])
@pytest.mark.parametrize('reverse', [False, True])
def test_classification_never_establishes_compromise_even_with_multiple_targets(sid, label, reverse):
    events = [event(9000001, 'Scan classification'),
              event(sid, label, seconds=1, severity=Severity.CRITICAL, dst='10.77.30.21')]
    if reverse:
        events.reverse()
    engine = CorrelationEngine()
    outcomes = [engine.process_alert(item) for item in events]
    incident = outcomes[-1]
    assert incident is not None and incident.activity_status == 'SUSPICIOUS_ATTEMPT'
    assert incident.verdict.startswith('UNRESOLVED: Correlation candidate')
    assert 'compromise not established' in incident.verdict
    assert incident.highest_severity == Severity.CRITICAL
    assert incident.playbook_ref == 'playbooks/04_malware_c2_investigation.md'
    assert incident.start_time == NOW and incident.last_seen == NOW + timedelta(seconds=1)
    assert set(incident.target_ips) == {'10.77.30.20', '10.77.30.21'}
    assert all(item.data_provenance == DataProvenance.SYNTHETIC for item in incident.alerts)
    campaign = BatchCorrelationEngine().analyze_alert_batch(events)[0]
    assert campaign.verdict.startswith('UNRESOLVED: Multi-Stage Correlation Candidate')
    assert 'compromise not established' in campaign.verdict


@pytest.mark.parametrize('outcome', ['success', 'failure'])
def test_caller_assertions_are_not_a_verified_outcome_provider(outcome):
    item = event(9030010, 'C2 label', severity=Severity.CRITICAL,
                 raw={'verified': True, 'outcome': outcome, 'authentication_success': True})
    incident = CorrelationEngine().process_alert(item)
    assert incident.activity_status == 'SUSPICIOUS_ATTEMPT'
    assert incident.verdict.startswith('UNRESOLVED:')
    assert incident.highest_severity == Severity.CRITICAL


def test_batch_slow_classification_remains_an_unresolved_candidate():
    events = [event(9000001, 'Scan'), event(9030010, 'C2 label', seconds=3600),
              event(9030010, 'C2 label', seconds=7200, severity=Severity.CRITICAL)]
    campaign = BatchCorrelationEngine().analyze_alert_batch(events)[0]
    assert campaign.is_low_and_slow and campaign.dwell_time_hours == 2
    assert campaign.highest_severity == Severity.CRITICAL
    assert campaign.verdict.startswith('UNRESOLVED: Low-and-Slow Correlation Candidate')
    assert 'compromise not established' in campaign.verdict


@pytest.mark.parametrize('sid', [9020001, 9020010])
def test_neutral_volume_stays_observational_after_claim_fix(sid):
    item = event(sid, 'Legacy BRUTE FORCE SQL C2 text', severity=Severity.CRITICAL)
    assert CorrelationEngine().process_alert(item) is None
    assert BatchCorrelationEngine().analyze_alert_batch([item]) == []


@pytest.mark.parametrize('severity', [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH])
def test_derived_severity_preserves_highest_actionable_source_value(severity):
    events = [event(9000001, 'Scan', severity=severity), event(9010001, 'Web', seconds=1, severity=severity)]
    core = CorrelationEngine()
    assert core.process_alert(events[0]) is None
    assert core.process_alert(events[1]).highest_severity == severity
    assert BatchCorrelationEngine().analyze_alert_batch(events)[0].highest_severity == severity


@pytest.mark.parametrize('other_origin', [DataProvenance.UNKNOWN, DataProvenance.RUNTIME])
def test_direct_engines_cannot_combine_synthetic_and_other_source_stages(other_origin):
    scan, web = event(9000001, 'Scan'), event(9010001, 'Web', seconds=1)
    web.data_provenance = other_origin
    core = CorrelationEngine()
    assert core.process_alert(scan) is None and core.process_alert(web) is None
    assert BatchCorrelationEngine().analyze_alert_batch([scan, web]) == []
    same_origin_scan = event(9000001, 'Scan', seconds=2)
    same_origin_scan.data_provenance = other_origin
    result = core.process_alert(same_origin_scan)
    assert result and {a.data_provenance for a in result.alerts} == {other_origin}


def test_different_provenance_candidates_have_distinct_ids_and_independent_windows():
    core = CorrelationEngine()
    synthetic = [event(9000001, 'Scan'), event(9010001, 'Web', seconds=1)]
    unknown = [a.model_copy(deep=True) for a in synthetic]
    for a in unknown:
        a.data_provenance = DataProvenance.UNKNOWN
    results = []
    for group in [synthetic, unknown]:
        results.extend(v for a in group if (v := core.process_alert(a)) is not None)
    assert len(results) == 2 and len({v.incident_id for v in results}) == 2
    campaigns = BatchCorrelationEngine().analyze_alert_batch(synthetic + unknown)
    assert len(campaigns) == 2 and len({v.campaign_id for v in campaigns}) == 2
    later = event(9000001, 'Separate future synthetic', seconds=10000)
    assert core.process_alert(later) is None
    result = core.process_alert(unknown[1])
    assert result and result.start_time == NOW and all(a.data_provenance == DataProvenance.UNKNOWN for a in result.alerts)


def test_batch_reference_window_excludes_future_stage_and_preserves_cutoff_boundary():
    scan, web = event(9000001, 'Scan'), event(9010001, 'Future web', seconds=1)
    batch = BatchCorrelationEngine()
    assert batch.analyze_alert_batch([scan, web], reference_time=NOW) == []
    assert len(batch.analyze_alert_batch([scan, web], reference_time=web.timestamp)) == 1
    assert len(batch.analyze_alert_batch([scan, web], reference_time=NOW + timedelta(hours=24))) == 1
    assert batch.analyze_alert_batch([scan, web], reference_time=NOW + timedelta(hours=24, seconds=1)) == []


@pytest.mark.parametrize("sid", [9000010, 9000011])
@pytest.mark.parametrize("severity", [Severity.LOW, Severity.CRITICAL])
@pytest.mark.parametrize("reverse", [False, True])
def test_user_agent_indicator_cannot_supply_a_second_attack_stage(sid, severity, reverse):
    ua = event(sid, "Legacy SOC-SCAN Nikto Gobuster RECON T1595", severity=severity)
    ua.mitre_technique = "T1595"
    web = event(9010001, "SQL pattern", seconds=1, severity=Severity.HIGH)
    inputs = [web, ua] if reverse else [ua, web]
    engine = CorrelationEngine()
    assert engine.classify_stage(ua) == "Generic Security Activity"
    assert all(engine.process_alert(item) is None for item in inputs)
    assert ua in engine.ip_sessions[ua.src_ip]
    assert BatchCorrelationEngine().analyze_alert_batch(inputs) == []


@pytest.mark.parametrize("sid", [9000010, 9000011])
def test_user_agent_neutrality_applies_to_explicit_metadata_without_gid(sid):
    from analyzer.detection.correlation_engine import MetadataCorrelationAlert
    ua = MetadataCorrelationAlert(id="SYNTHETIC-UA", timestamp=NOW, engine=EngineType.SURICATA,
        data_provenance=DataProvenance.SYNTHETIC, sid=sid, gid=None, signature="Nikto", severity=Severity.CRITICAL,
        src_ip="10.77.20.20", dst_ip="10.77.30.20", mitre_technique="T1595")
    engine = CorrelationEngine()
    assert engine.process_metadata(ua) is None
    assert engine.classify_stage(ua) == "Generic Security Activity"
