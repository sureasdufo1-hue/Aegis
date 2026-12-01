"""Regressions for synthetic contamination and fabricated runtime telemetry."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from analyzer.models import DataProvenance, NormalizedAlert, Severity
from analyzer.parsers.eve_parser import parse_eve_record, stream_eve_log
from analyzer.parsers.snort_parser import parse_snort_record, stream_snort_log
from dashboard.attack_simulator import AttackSimulatorEngine
from dashboard import telemetry


def eve_record(**extra):
    return {
        "timestamp": "2026-11-23T00:00:00+00:00",
        "event_type": "alert", "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20",
        "alert": {"signature_id": 9000001, "signature": "Scan", "severity": 3},
        **extra,
    }


def snort_record(**extra):
    return {
        "timestamp": "2026-11-23T00:00:00+00:00",
        "src_addr": "10.77.20.20", "dst_addr": "10.77.30.20", "sid": 9100020, "msg": "Scan",
        **extra,
    }


@pytest.mark.parametrize("parser,record", [(parse_eve_record, eve_record), (parse_snort_record, snort_record)])
def test_record_shape_and_production_path_do_not_establish_runtime(parser, record):
    alert = parser(record(), source_path="/var/log/suricata/eve.json")
    assert alert.data_provenance == DataProvenance.UNKNOWN
    assert alert.source_path == "/var/log/suricata/eve.json"
    declared = parser(record(data_provenance="RUNTIME"))
    assert declared.data_provenance == DataProvenance.RUNTIME


@pytest.mark.parametrize("marker", [
    {"data_provenance": "SYNTHETIC"},
    {"generator": "aegis.attack_simulator"},
    {"scenario": "E2E-DEMO"},
    {"scenario_id": "web_sqli"},
    {"synthetic": True},
    {"http": {"http_user_agent": "Mozilla/5.0 (Aegis-RedTeam-Simulator)"}},
])
def test_current_and_historical_markers_override_claimed_runtime(marker):
    record = eve_record(data_provenance="RUNTIME")
    record.update(marker)
    assert parse_eve_record(record).data_provenance == DataProvenance.SYNTHETIC


def test_simulator_ignores_production_log_environment(tmp_path, monkeypatch):
    runtime_eve = tmp_path / "eve.json"
    runtime_snort = tmp_path / "alert_json.txt"
    runtime_eve.write_text("runtime-eve-sentinel", encoding="utf-8")
    runtime_snort.write_text("runtime-snort-sentinel", encoding="utf-8")
    monkeypatch.setenv("SURICATA_EVE_PATH", str(runtime_eve))
    monkeypatch.setenv("SNORT_ALERT_PATH", str(runtime_snort))
    engine = AttackSimulatorEngine(synthetic_root=tmp_path / "synthetic")
    result = engine.launch("recon_nmap", intensity=2, live_inject=True)
    assert runtime_eve.read_text(encoding="utf-8") == "runtime-eve-sentinel"
    assert runtime_snort.read_text(encoding="utf-8") == "runtime-snort-sentinel"
    assert result.data_provenance == DataProvenance.SYNTHETIC
    assert result.runtime_verified is False
    for stream, path in ((stream_eve_log, engine.eve_log_path), (stream_snort_log, engine.snort_log_path)):
        events = list(stream(path))
        assert len(events) == 2
        assert all(event.data_provenance == DataProvenance.SYNTHETIC for event in events)
        assert all(event.source_path == str(path) for event in events)


def test_simulator_refuses_redirect_to_runtime_after_construction(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime.json"
    monkeypatch.setenv("SURICATA_EVE_PATH", str(runtime))
    engine = AttackSimulatorEngine(synthetic_root=tmp_path / "synthetic")
    engine.eve_log_path = runtime
    with pytest.raises(ValueError, match="isolated synthetic"):
        engine.launch("recon_nmap")
    assert not runtime.exists()


def test_preview_generates_no_records_or_packet_measurements(tmp_path):
    engine = AttackSimulatorEngine(synthetic_root=tmp_path / "synthetic")
    result = engine.launch("recon_nmap", live_inject=False)
    assert result.alerts_generated == 0
    assert result.details == []
    assert result.runtime_verified is False
    assert not engine.eve_log_path.exists()


def test_loader_requires_opt_in_and_filters_legacy_poisoning(tmp_path, monkeypatch):
    normal_eve = tmp_path / "eve.json"
    normal_eve.write_text("\n".join(json.dumps(row) for row in [
        eve_record(), eve_record(data_provenance="RUNTIME"),
        eve_record(http={"http_user_agent": "Aegis-RedTeam-Simulator"}),
    ]), encoding="utf-8")
    engine = AttackSimulatorEngine(synthetic_root=tmp_path / "synthetic")
    engine.launch("recon_nmap", intensity=1)
    monkeypatch.setattr(telemetry, "SURICATA_LOG", normal_eve)
    monkeypatch.setattr(telemetry, "SNORT_LOG", tmp_path / "absent.json")
    monkeypatch.setattr(telemetry, "SYNTHETIC_SURICATA_LOG", engine.eve_log_path)
    monkeypatch.setattr(telemetry, "SYNTHETIC_SNORT_LOG", engine.snort_log_path)
    default_events = telemetry.load_normalized_alerts()
    assert len(default_events) == 2
    assert {event.data_provenance for event in default_events} == {DataProvenance.UNKNOWN, DataProvenance.RUNTIME}
    demo_events = telemetry.load_normalized_alerts(include_synthetic=True)
    assert len(demo_events) == 5
    assert sum(event.data_provenance == DataProvenance.SYNTHETIC for event in demo_events) == 3
    assert len({event.id for event in demo_events}) == 5


def test_synthetic_directory_cannot_be_relabelled_runtime(tmp_path):
    synthetic_path = tmp_path / "synthetic" / "eve.json"
    synthetic_path.parent.mkdir()
    synthetic_path.write_text(json.dumps(eve_record(data_provenance="RUNTIME")), encoding="utf-8")
    assert next(stream_eve_log(synthetic_path)).data_provenance == DataProvenance.SYNTHETIC


def test_missing_timestamp_is_rejected_instead_of_inventing_an_event(tmp_path):
    source = tmp_path / "eve.json"
    record = eve_record()
    record.pop("timestamp")
    source.write_text(json.dumps(record), encoding="utf-8")
    errors = []
    assert list(stream_eve_log(source, on_error=errors.append)) == []
    assert len(errors) == 1
    assert errors[0].reason == "NORMALIZATION_ValueError"
    assert errors[0].raw_bytes == source.read_bytes()


def test_event_ids_remain_stable_with_a_valid_source_timestamp(tmp_path, monkeypatch):
    source = tmp_path / "eve.json"
    source.write_text(json.dumps(eve_record()), encoding="utf-8")
    monkeypatch.setattr(telemetry, "SURICATA_LOG", source)
    monkeypatch.setattr(telemetry, "SNORT_LOG", tmp_path / "missing.json")
    first = telemetry.load_normalized_alerts()
    second = telemetry.load_normalized_alerts()
    assert first[0].id == second[0].id


def test_incident_cannot_combine_synthetic_and_runtime_stages():
    now = datetime.now(UTC)
    alerts = [
        NormalizedAlert(id="runtime-recon", timestamp=now, src_ip="10.77.20.20", dst_ip="10.77.30.20", sid=9000001, signature="Scan", data_provenance=DataProvenance.RUNTIME),
        NormalizedAlert(id="synthetic-exploit", timestamp=now + timedelta(seconds=1), src_ip="10.77.20.20", dst_ip="10.77.30.20", sid=9010001, signature="SQL injection", severity=Severity.HIGH, data_provenance=DataProvenance.SYNTHETIC),
    ]
    assert telemetry.build_incidents(alerts) == []


def test_runtime_health_and_counters_remain_unknown_after_simulation(tmp_path, monkeypatch):
    monkeypatch.setattr(telemetry, "SURICATA_LOG", tmp_path / "missing-eve")
    monkeypatch.setattr(telemetry, "SNORT_LOG", tmp_path / "missing-snort")
    engine = AttackSimulatorEngine(synthetic_root=tmp_path / "synthetic")
    before = telemetry.get_network_interfaces_telemetry()
    engine.launch("recon_nmap", intensity=3)
    assert telemetry.get_network_interfaces_telemetry() == before
    assert all(row["status"] == "NOT VERIFIED" and row["rx_pkts"] is None for row in before)
    assert all(row["health"] == "NOT VERIFIED" and row["heartbeat"] == "NOT VERIFIED" for row in telemetry.get_sensors_telemetry())
    summary = telemetry.get_dashboard_summary_telemetry()
    assert summary["kpis"]["total_alerts"] == 0
    assert summary["kpis"]["blocked_connections"] is None
    assert summary["system_telemetry"]["cpu_usage_pct"] is None
    assert telemetry.get_traffic_analysis_data()["total_mbps"] is None
