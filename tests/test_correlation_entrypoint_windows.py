"""Synthetic boundary inputs through the CLI and existing incident API.

No runtime packet delivery, automatic live-console correlation or compromise is
asserted by these local checks. A single noncritical web alert need not escalate.
"""
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import analyzer.main as cli
import dashboard.app as api
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity
from dashboard.telemetry import build_incidents


def _inputs(gap):
    start = datetime(2026, 11, 29, tzinfo=UTC)
    return [NormalizedAlert(
        id=f"SYNTHETIC-window-{sid}-{gap}", timestamp=start + timedelta(seconds=seconds),
        engine=EngineType.SURICATA, data_provenance=DataProvenance.SYNTHETIC,
        sid=sid, signature=label, severity=severity,
        src_ip="10.77.20.20", dst_ip="10.77.30.20",
        raw_data={"synthetic": True},
    ) for sid, seconds, label, severity in [
        (9000001, 0, "SYNTHETIC scan classification", Severity.MEDIUM),
        (9010001, gap, "SYNTHETIC web pattern classification", Severity.HIGH),
    ]]


@pytest.mark.parametrize("gap, expected", [(899, 1), (900, 1), (901, 0)])
def test_batch_cli_uses_approved_window_without_mutating_source(tmp_path, monkeypatch, gap, expected):
    source = tmp_path / "synthetic-source.jsonl"
    source.write_text("SYNTHETIC local parser fixture\n", encoding="utf-8")
    events = _inputs(gap)
    before = [event.model_dump() for event in events]
    incidents = []
    monkeypatch.setattr(cli, "stream_eve_log", lambda _path: iter(reversed(events)))
    monkeypatch.setattr(cli.ThreatIntelEngine, "check_ip", lambda _ip: None)
    monkeypatch.setattr(cli, "print_alert_rich", lambda _alert: None)
    monkeypatch.setattr(cli, "print_incident_rich", incidents.append)
    cli.run_batch_analysis(source, None)
    assert len(incidents) == expected
    assert [event.model_dump() for event in events] == before
    for incident in incidents:
        assert {alert.id for alert in incident.alerts} == {event.id for event in events}
        assert incident.activity_status == "SUSPICIOUS_ATTEMPT"
        assert incident.verdict.startswith("UNRESOLVED:")
        assert "compromise not established" in incident.verdict


@pytest.mark.parametrize("gap, expected", [(899, 1), (900, 1), (901, 0)])
def test_existing_http_incident_path_uses_same_boundary(monkeypatch, gap, expected):
    events = _inputs(gap)
    before = [event.model_dump() for event in events]
    monkeypatch.setattr(api, "get_all_alerts", lambda include_synthetic=False: list(reversed(events)))
    with TestClient(api.app, base_url="http://127.0.0.1:8878",
                    client=("127.0.0.1", 54000)) as client:
        response = client.get("/api/incidents?include_synthetic=true")
    assert response.status_code == 200
    incidents = response.json()
    assert len(incidents) == expected
    assert [event.model_dump() for event in events] == before
    for incident in incidents:
        assert incident["runtime_verified"] is False
        assert incident["provenance_counts"] == {"SYNTHETIC": 2}
        assert incident["incident_id"].startswith("SYNTHETIC-")
        assert incident["activity_status"] == "SUSPICIOUS_ATTEMPT"
        assert incident["verdict"].startswith("UNRESOLVED:")
        assert {alert["id"] for alert in incident["alerts"]} == {event.id for event in events}


@pytest.mark.parametrize("gap, expected", [(899, 1), (900, 1), (901, 0)])
def test_dashboard_telemetry_uses_same_boundary_and_preserves_origin(gap, expected):
    events = _inputs(gap)
    before = [event.model_dump() for event in events]
    incidents = build_incidents(list(reversed(events)))
    assert len(incidents) == expected
    assert [event.model_dump() for event in events] == before
    for incident in incidents:
        assert {alert.id for alert in incident.alerts} == {event.id for event in events}
        assert all(alert.data_provenance == DataProvenance.SYNTHETIC for alert in incident.alerts)
        assert incident.activity_status == "SUSPICIOUS_ATTEMPT"
        assert incident.verdict.startswith("UNRESOLVED:")


@pytest.mark.parametrize("first, second, expected", [
    (DataProvenance.SYNTHETIC, DataProvenance.RUNTIME, 0),
    (DataProvenance.SYNTHETIC, DataProvenance.UNKNOWN, 0),
    (DataProvenance.RUNTIME, DataProvenance.UNKNOWN, 0),
    (DataProvenance.SYNTHETIC, DataProvenance.SYNTHETIC, 1),
    (DataProvenance.RUNTIME, DataProvenance.RUNTIME, 1),
    (DataProvenance.UNKNOWN, DataProvenance.UNKNOWN, 1),
])
def test_cli_cannot_combine_distinct_declared_origins(tmp_path, monkeypatch, capsys, first, second, expected):
    # RUNTIME here is a declared fixture field, not a real observation.
    events = _inputs(1)
    events[0].data_provenance, events[1].data_provenance = first, second
    before = [event.model_dump() for event in events]
    source = tmp_path / "synthetic-provenance-input.jsonl"
    source.write_text("SYNTHETIC local parser fixture\n", encoding="utf-8")
    incidents = []
    monkeypatch.setattr(cli, "stream_eve_log", lambda _path: iter(events))
    monkeypatch.setattr(cli.ThreatIntelEngine, "check_ip", lambda _ip: None)
    monkeypatch.setattr(cli, "print_alert_rich", lambda _alert: None)
    monkeypatch.setattr(cli, "print_incident_rich", incidents.append)
    cli.run_batch_analysis(source, None)
    assert len(incidents) == expected
    assert [event.model_dump() for event in events] == before
    assert all(len({alert.data_provenance for alert in item.alerts}) == 1 for item in incidents)
    if expected:
        assert f"provenance={first.value} runtime_verified=False" in capsys.readouterr().out
