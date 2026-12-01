"""Deferred SYNTHETIC source-profile contracts, not runtime/ACL/ECS proof.

No SSH, network requests, authentication activity, IDS or product engine is used.
"""
from datetime import UTC, datetime
import json
from pathlib import Path
import traceback
from types import SimpleNamespace

import pytest

from analyzer.evidence import RawEventEvidence
from analyzer.models import DataProvenance
from analyzer.parsers import host_observation as host
from analyzer.parsers.host_observation import (
    HostObservationError,
    HostSourceType,
    parse_audit_observation,
    parse_gateway_observation,
    parse_wazuh_alert,
    stream_host_observations,
)


def wazuh(**changes):
    record = {
        "timestamp": "2026-11-25T12:30:00.123456+0900",
        "id": "synthetic-wazuh-event-01",
        "rule": {"id": "5710", "level": 5, "description": "Private auth observation",
                 "groups": ["sshd", "authentication_failed"]},
        "agent": {"id": "002"},
        "decoder": {"name": "sshd"},
        "data_provenance": "SYNTHETIC",
    }
    record.update(changes)
    return record


def gateway(**changes):
    record = {"timestamp": "2026-11-25T03:30:00Z",
              "message": "PRIVATE_KERNEL_TEXT IN=ens33 SRC=10.77.20.20 DROP SSH failed",
              "data_provenance": "SYNTHETIC"}
    record.update(changes)
    return record


def audit(**changes):
    record = {"timestamp": "2026-11-25T03:30:00Z", "id": "synthetic-audit-01",
              "actor": "PRIVATE_ACTOR", "action": "Analyst reviewed observation",
              "result": "REVIEWED", "data_provenance": "SYNTHETIC"}
    record.update(changes)
    return record


def encoded(record, ending=b"\n"):
    return b" " + json.dumps(record, ensure_ascii=False).encode() + b" " + ending


def test_wazuh_preserves_declared_groups_without_inventing_network_alert_fields():
    observation = parse_wazuh_alert(wazuh())
    assert observation.source_type == HostSourceType.WAZUH_ALERT
    assert observation.source_timestamp == datetime(2026, 11, 25, 3, 30, 0, 123456, tzinfo=UTC)
    assert observation.rule_id == "5710"
    assert observation.agent_id == "002"
    assert observation.decoder_name == "sshd"
    assert observation.authentication_outcome == "failure"
    assert observation.authentication_basis == "WAZUH_DECLARED_GROUP_ONLY"
    assert observation.source_ip is None and observation.destination_ip is None
    public = observation.model_dump(mode="json")
    assert "sid" not in public and "@timestamp" not in public
    assert public["runtime_verified"] is False
    assert public["raw_event_ref"] is None
    assert public["reference_basis"] == "NOT VERIFIED"
    assert observation.raw_data == {}


@pytest.mark.parametrize("groups,expected", [
    (["authentication_success"], "success"),
    (["sshd"], None),
    (["authentication_failures"], None),
    ([], None),
])
def test_authentication_requires_an_exact_declared_group(groups, expected):
    value = wazuh()
    value["rule"]["groups"] = groups
    value["rule"]["description"] = "5 SSH connections or failed-password words are not attempt proof"
    value["decoder"]["name"] = "sshd"
    assert parse_wazuh_alert(value).authentication_outcome == expected


def test_conflicting_authentication_declarations_are_rejected():
    value = wazuh()
    value["rule"]["groups"] = ["authentication_failed", "authentication_success"]
    with pytest.raises(HostObservationError, match="CONFLICTING_AUTHENTICATION_GROUPS"):
        parse_wazuh_alert(value)


@pytest.mark.parametrize("field", ["timestamp", "rule", "agent", "description", "rule_id", "agent_id"])
def test_wazuh_required_source_values_cannot_be_defaulted(field):
    value = wazuh()
    if field in ("timestamp", "rule", "agent"):
        del value[field]
    elif field == "description":
        del value["rule"]["description"]
    elif field == "rule_id":
        del value["rule"]["id"]
    else:
        del value["agent"]["id"]
    with pytest.raises(HostObservationError):
        parse_wazuh_alert(value)


@pytest.mark.parametrize("timestamp", [None, "2026-11-25T03:30:00", "11/25-03:30:00", "PRIVATE_TIMESTAMP"])
def test_source_timestamp_never_falls_back_to_today(timestamp):
    with pytest.raises(HostObservationError) as caught:
        parse_wazuh_alert(wazuh(timestamp=timestamp))
    assert "PRIVATE_TIMESTAMP" not in "".join(traceback.format_exception(caught.value))


def test_observed_ip_is_optional_but_present_invalid_values_fail_closed():
    value = wazuh(data={"srcip": "10.77.20.20", "dstip": "10.77.30.20"})
    observation = parse_wazuh_alert(value)
    assert observation.source_ip == "10.77.20.20"
    assert observation.destination_ip == "10.77.30.20"
    value["data"]["srcip"] = "PRIVATE_INVALID_IP"
    with pytest.raises(HostObservationError) as caught:
        parse_wazuh_alert(value)
    assert "PRIVATE_INVALID_IP" not in "".join(traceback.format_exception(caught.value))


def test_raw_reader_binding_preserves_framing_and_hides_private_content(tmp_path):
    value = wazuh(full_log="PRIVATE_FULL_LOG_증적🙂")
    raw = encoded(value, b"\r\n")
    path = tmp_path / "wazuh.jsonl"
    path.write_bytes(raw)
    observation, = list(stream_host_observations(path, source_type="wazuh_alert"))
    assert observation.raw_evidence.original.encode() == raw
    assert observation.raw_event_ref == "sha256:" + observation.raw_evidence.sha256
    assert observation.source_path == str(path)
    assert observation.reference_basis == "READER_INPUT_BYTES_ONLY"
    public = json.dumps(observation.model_dump(mode="json"))
    assert "PRIVATE_FULL_LOG" not in public
    assert "Private auth observation" not in public
    assert "raw_evidence" not in public and "raw_data" not in public
    assert "PRIVATE_FULL_LOG" not in repr(observation)
    assert "source_path" not in public


def test_forged_raw_or_mismatched_path_cannot_be_bound():
    value = wazuh()
    evidence = RawEventEvidence.from_bytes(encoded(value), source_path="input.json", byte_offset=0)
    with pytest.raises(HostObservationError):
        parse_wazuh_alert(value, raw_evidence=evidence, source_path="different.json")
    value["agent"]["id"] = "999"
    with pytest.raises(HostObservationError):
        parse_wazuh_alert(value, raw_evidence=evidence)


def test_gateway_message_does_not_invent_a_drop_or_authentication_result():
    observation = parse_gateway_observation(gateway())
    assert observation.message.startswith("PRIVATE_KERNEL_TEXT")
    assert observation.action is observation.outcome is observation.authentication_outcome is None
    assert observation.source_ip is observation.destination_ip is None
    assert "PRIVATE_KERNEL_TEXT" not in json.dumps(observation.model_dump(mode="json"))
    declared = parse_gateway_observation(gateway(src_ip="10.77.20.20", action="firewall-drop"))
    assert declared.source_ip == "10.77.20.20"
    assert declared.action == "firewall-drop"
    assert declared.runtime_verified is False


def test_audit_preserves_existing_result_without_authentication_or_success_inference():
    observation = parse_audit_observation(audit())
    assert observation.outcome == "REVIEWED"
    assert observation.action == "Analyst reviewed observation"
    assert observation.authentication_outcome is None
    assert "PRIVATE_ACTOR" not in json.dumps(observation.model_dump(mode="json"))
    value = audit()
    del value["result"]
    with pytest.raises(HostObservationError, match="EXPLICIT_AUDIT_OUTCOME_REQUIRED"):
        parse_audit_observation(value)


def test_audit_outcome_and_result_must_not_conflict_or_fallback_from_null():
    with pytest.raises(HostObservationError, match="CONFLICTING_AUDIT_OUTCOMES"):
        parse_audit_observation(audit(outcome="SUCCESS"))
    with pytest.raises(HostObservationError):
        parse_audit_observation(audit(outcome=None))
    assert parse_audit_observation(audit(outcome="REVIEWED")).outcome == "REVIEWED"


def test_unmarked_provenance_stays_unknown_and_synthetic_overrides_runtime_claim():
    value = wazuh()
    del value["data_provenance"]
    assert parse_wazuh_alert(value).data_provenance == DataProvenance.UNKNOWN
    assert parse_wazuh_alert(wazuh(data_provenance="RUNTIME", synthetic=True)).data_provenance == DataProvenance.SYNTHETIC
    declared = parse_wazuh_alert(wazuh(data_provenance="RUNTIME"))
    assert declared.data_provenance == DataProvenance.RUNTIME
    assert declared.runtime_verified is False


@pytest.mark.parametrize("changes", [
    {"runtime_verified": True}, {"raw_event_ref": "sha256:" + "0" * 64},
    {"source_timestamp": datetime(2026, 11, 25)}, {"authentication_outcome": "success"},
])
def test_model_copy_does_not_bypass_source_evidence_or_classification_checks(changes):
    with pytest.raises(ValueError):
        parse_wazuh_alert(wazuh()).model_copy(update=changes)


@pytest.mark.parametrize("changes", [
    {"rule_id": "9999"}, {"agent_id": "999"}, {"data_provenance": DataProvenance.RUNTIME},
    {"source_timestamp": datetime(2026, 1, 1, tzinfo=UTC)},
    {"description": "PRIVATE_FORGED_DESCRIPTION"},
])
def test_bound_metadata_cannot_diverge_from_the_actual_raw_record(changes):
    value = wazuh()
    evidence = RawEventEvidence.from_bytes(encoded(value), source_path="input.json", byte_offset=0)
    observation = parse_wazuh_alert(value, raw_evidence=evidence)
    with pytest.raises(ValueError):
        observation.model_copy(update=changes)


@pytest.mark.parametrize("record", [wazuh(rule={"id": "1", "description": "x", "groups": ["x"] * 65}),
                                  gateway(message="x" * 16385), audit(action="x" * 257)])
def test_bounded_profile_fields_reject_oversized_input(record):
    parser = parse_wazuh_alert if "rule" in record else parse_gateway_observation if "message" in record else parse_audit_observation
    with pytest.raises(HostObservationError):
        parser(record)


def test_stream_bad_tail_raises_instead_of_claiming_a_complete_prefix(tmp_path):
    path = tmp_path / "wazuh.jsonl"
    path.write_bytes(encoded(wazuh()) + b'{"PRIVATE_BAD_JSON":\n')
    stream = stream_host_observations(path, source_type="wazuh_alert")
    assert next(stream).rule_id == "5710"
    with pytest.raises(HostObservationError) as caught:
        next(stream)
    assert "PRIVATE_BAD_JSON" not in "".join(traceback.format_exception(caught.value))


def test_stream_callback_is_private_and_cannot_turn_a_rejection_into_success(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_bytes(encoded({"timestamp": "2026-11-25T03:30:00Z", "action": "x"}))
    errors = []
    with pytest.raises(HostObservationError):
        list(stream_host_observations(path, source_type="audit", on_error=errors.append))
    assert len(errors) == 1 and errors[0].reason == "HOST_NORMALIZATION_REJECTED"
    assert errors[0].raw_bytes is None


def test_record_bound_raises_after_prefix_and_missing_input_is_rejected(tmp_path):
    path = tmp_path / "wazuh.jsonl"
    path.write_bytes(encoded(wazuh()) * 2)
    stream = stream_host_observations(path, source_type="wazuh_alert", max_records=1)
    assert next(stream).rule_id == "5710"
    with pytest.raises(HostObservationError, match="HOST_OBSERVATION_RECORD_BOUND"):
        next(stream)
    with pytest.raises(HostObservationError):
        list(stream_host_observations(tmp_path / "missing.jsonl", source_type="audit"))


@pytest.mark.parametrize("path", [r"\\server\share\log.json", r"\\?\C:\log.json", r"C:log.json",
                                 r"C:\log.json:stream", r"folder\..\log.json"])
def test_windows_ambiguous_or_remote_syntax_is_refused_before_path_io(monkeypatch, path):
    monkeypatch.setattr(host, "os", SimpleNamespace(name="nt"))

    def unexpected(*_args, **_kwargs):
        raise AssertionError("PATH_IO_BEFORE_LEXICAL_REJECTION")

    monkeypatch.setattr(Path, "lstat", unexpected)
    with pytest.raises(HostObservationError, match="WINDOWS_"):
        host._local_source_path(path)
