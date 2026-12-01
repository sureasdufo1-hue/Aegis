"""Deferred local CLI boundary tests; synthetic inputs, no runtime acceptance."""
import json

import pytest

from analyzer import main
from analyzer.models import DataProvenance
from analyzer.parsers.host_observation import HostObservationError


def write(path, record):
    path.write_bytes((json.dumps(record) + "\n").encode())
    return path


def audit_record(**changes):
    record = {"timestamp": "2026-11-24T23:20:13.448538Z", "action": "fixture_review",
              "result": "REVIEWED", "data_provenance": "SYNTHETIC"}
    record.update(changes)
    return record


def test_explicit_host_inputs_keep_distinct_observations_without_fake_network_alerts(tmp_path, monkeypatch):
    wazuh = write(tmp_path / "wazuh.json", {
        "timestamp": "2026-11-24T23:20:13.448538Z", "id": "fixture.1",
        "rule": {"id": "5710", "description": "PRIVATE_DESCRIPTION", "level": 5,
                 "groups": ["authentication_failed"]}, "agent": {"id": "002"},
        "data_provenance": "SYNTHETIC",
    })
    gateway = write(tmp_path / "gateway.json", {
        "timestamp": "2026-11-24T23:20:14Z", "message": "PRIVATE_KERNEL_TEXT",
        "data_provenance": "SYNTHETIC",
    })
    audit = write(tmp_path / "audit.json", audit_record(actor="PRIVATE_ACTOR"))
    displayed = []
    monkeypatch.setattr(main.console, "print", lambda *args, **kwargs: displayed.append(args))
    values = main.run_host_observation_analysis(wazuh_path=wazuh, gateway_path=gateway, audit_path=audit)
    assert [value.source_type.value for value in values] == ["wazuh_alert", "gateway_nftables", "audit"]
    assert [value.authentication_outcome for value in values] == ["failure", None, None]
    assert all(value.source_ip is None and value.destination_ip is None for value in values)
    assert all(value.data_provenance == DataProvenance.SYNTHETIC for value in values)
    assert all(value.raw_event_ref.startswith("sha256:") for value in values)
    assert all(value.runtime_verified is False for value in values)
    assert "PRIVATE_" not in str(displayed)
    assert "PRIVATE_" not in json.dumps([value.model_dump(mode="json") for value in values])
    assert all("sid" not in value.model_dump() for value in values)


def test_invalid_later_host_source_does_not_display_a_successful_prefix(tmp_path, monkeypatch):
    gateway = write(tmp_path / "gateway.json", {
        "timestamp": "2026-11-24T23:20:13Z", "message": "PRIVATE_VALID_PREFIX"})
    audit = write(tmp_path / "audit.json", audit_record(timestamp="PRIVATE_BAD_TIME"))
    displayed = []
    monkeypatch.setattr(main.console, "print", lambda *args, **kwargs: displayed.append(args))
    with pytest.raises(HostObservationError, match="HOST_SOURCE_RECORD_REJECTED") as caught:
        main.run_host_observation_analysis(gateway_path=gateway, audit_path=audit)
    assert "PRIVATE_" not in str(caught.value)
    assert displayed == []


@pytest.mark.parametrize("budget", [{"max_records": 1}, {"max_total_bytes": 1}])
def test_budget_is_shared_across_selected_host_sources(tmp_path, monkeypatch, budget):
    gateway = write(tmp_path / "gateway.json", {
        "timestamp": "2026-11-24T23:20:13Z", "message": "fixture"})
    audit = write(tmp_path / "audit.json", audit_record())
    displayed = []
    monkeypatch.setattr(main.console, "print", lambda *args, **kwargs: displayed.append(args))
    with pytest.raises(HostObservationError, match="HOST_BATCH_RECORD_BUDGET"):
        main.run_host_observation_analysis(gateway_path=gateway, audit_path=audit, **budget)
    assert displayed == []


def test_explicit_missing_host_input_is_refused(tmp_path):
    with pytest.raises(HostObservationError):
        main.run_host_observation_analysis(wazuh_path=tmp_path / "missing.json")
