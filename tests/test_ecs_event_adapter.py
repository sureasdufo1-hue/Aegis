"""Deferred SYNTHETIC ADR-016 contracts; not clock/ACL/store runtime evidence.

Fixture clock values and archive-export dictionaries are deliberate test doubles.
They do not attest producer clocks, actual receiver observations or policy review.
"""
import hashlib
import json
import traceback
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from analyzer.ecs import ECSAdapterError, IngestContext, IngestMode, build_ecs_fragment
from analyzer.evidence import RawEventEvidence
from analyzer.models import NormalizedAlert
from analyzer.parsers.eve_parser import parse_eve_record
from analyzer.parsers.host_observation import parse_audit_observation, parse_wazuh_alert


BASE = datetime(2026, 11, 24, 23, 20, 13, 448538, tzinfo=UTC)


def alert(*, occurred=BASE, created=None, **changes):
    value = {"timestamp": occurred.isoformat(), "event_type": "alert", "synthetic": True,
             "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 40123,
             "dest_port": 80, "proto": "TCP", "alert": {"signature_id": 9010001, "rev": 2,
             "signature": "Fixture marker", "severity": 2},
             "payload_printable": "PRIVATE_ORIGINAL_증적🙂"}
    if created is not None:
        value["event"] = {"created": created}
    value.update(changes)
    raw = b" " + json.dumps(value, ensure_ascii=False).encode() + b" \r\n"
    parsed = parse_eve_record(value, raw_evidence=RawEventEvidence.from_bytes(
        raw, source_path="/private/original.json", byte_offset=0))
    parsed.id = "fixture-alert-1"
    return parsed


def context(mode=IngestMode.ONLINE, received=BASE):
    return IngestContext(mode=mode, received_at=received)


def reviewed_export(source, *, include_original=True):
    evidence = source.raw_evidence
    fields = {"aegis": {"raw_event_ref": "sha256:" + evidence.sha256}}
    if include_original:
        fields["event"] = {"original": evidence.original}
    return {"ecs_field_fragment": fields,
            "retained_evidence_receipt": {"run_id": "synthetic-export", "manifest_sha256": "a" * 64,
                "seal_sha256": "b" * 64, "observation_id": "synthetic-export:000001",
                "retained_artifact": {"sha256": evidence.sha256, "byte_length": evidence.byte_length}},
            "scope": "EXPLICIT_RAW_FIELD_EXPORT_NOT_UNIFIED_EVENT_OR_ELK_ACCEPTANCE"}


def test_occurrence_and_receiver_time_are_separate_without_synthetic_creation():
    source = alert()
    fragment = build_ecs_fragment(source, context(received=BASE + timedelta(seconds=10)))
    fields = fragment.wire_fields()
    assert fields["@timestamp"] == "2026-11-24T23:20:13.448538Z"
    assert fields["event"]["ingested"] == "2026-11-24T23:20:23.448538Z"
    assert "created" not in fields["event"]
    assert "time_drift_flag" not in fields["aegis"]
    assert "mode" not in fields and "mode" not in fields["aegis"]
    assert fragment.metadata_receipt()["mode"] == "ONLINE"
    assert fragment.metadata_receipt()["drift_comparison_basis"] == "NOT MEASURED_NO_EXPLICIT_SOURCE_CREATED"
    assert fragment.runtime_verified is False
    assert fragment.complete_schema_validated is False


@pytest.mark.parametrize("delta_us", [-600_000_000, -599_999_999, 599_999_999, 600_000_000])
def test_online_window_accepts_exact_positive_and_negative_boundaries(delta_us):
    fragment = build_ecs_fragment(alert(), context(received=BASE + timedelta(microseconds=delta_us)))
    assert fragment.metadata_receipt()["online_window_status"] == "WITHIN_BOUND"
    assert fragment.metadata_receipt()["received_minus_source_microseconds"] == delta_us


@pytest.mark.parametrize("delta_us", [-600_000_001, 600_000_001])
def test_online_window_rejects_one_microsecond_outside_without_rewriting_source(delta_us):
    source = alert()
    original, digest = source.raw_evidence.original, source.raw_evidence.sha256
    with pytest.raises(ECSAdapterError, match="ONLINE_TIME_WINDOW_EXCEEDED") as caught:
        build_ecs_fragment(source, context(received=BASE + timedelta(microseconds=delta_us)))
    assert caught.value.metadata_receipt()["online_window_status"] == "REJECTED_OUTSIDE_BOUND"
    assert source.raw_evidence.original == original and source.raw_evidence.sha256 == digest
    assert "PRIVATE_ORIGINAL" not in json.dumps(caught.value.metadata_receipt())


def test_explicit_replay_preserves_historical_occurrence_without_online_freshness_claim():
    past = datetime(2024, 1, 2, 3, 4, 5, 6, tzinfo=UTC)
    fragment = build_ecs_fragment(alert(occurred=past), context(IngestMode.OFFLINE_REPLAY))
    assert fragment.wire_fields()["@timestamp"] == "2024-01-02T03:04:05.000006Z"
    assert fragment.wire_fields()["event"]["ingested"] == "2026-11-24T23:20:13.448538Z"
    assert fragment.metadata_receipt()["online_window_status"] == "NOT_APPLICABLE_OFFLINE_REPLAY"
    assert fragment.metadata_receipt()["online_window_seconds"] is None
    with pytest.raises(ECSAdapterError, match="ONLINE_TIME_WINDOW_EXCEEDED"):
        build_ecs_fragment(alert(occurred=past), context())


@pytest.mark.parametrize("values", [
    {}, {"mode": IngestMode.ONLINE}, {"received_at": BASE},
    {"mode": IngestMode.ONLINE, "received_at": datetime(2026, 11, 24)},
    {"mode": IngestMode.ONLINE, "received_at": BASE.astimezone(timezone(timedelta(hours=9)))},
])
def test_mode_and_actual_utc_receiver_observation_have_no_fallback(values):
    with pytest.raises((ValidationError, ECSAdapterError)):
        IngestContext(**values)


@pytest.mark.parametrize("difference_us, expected", [(-5_000_001, True), (-5_000_000, False),
                                                    (5_000_000, False), (5_000_001, True)])
def test_drift_compares_only_explicit_source_occurrence_and_source_creation(difference_us, expected):
    created = (BASE + timedelta(microseconds=difference_us)).isoformat()
    fragment = build_ecs_fragment(alert(created=created), context(
        IngestMode.OFFLINE_REPLAY, received=BASE + timedelta(days=1)))
    assert fragment.wire_fields()["aegis"]["time_drift_flag"] is expected
    assert fragment.metadata_receipt()["source_created_minus_occurred_microseconds"] == difference_us
    assert fragment.metadata_receipt()["created_source_field"] == "event.created"
    assert "NOT_CLOCK_SKEW_OR_LATENCY" in fragment.metadata_receipt()["drift_comparison_basis"]


@pytest.mark.parametrize("created", ["2026-11-24T23:20:13", "2026-11-24T23:20:13-00:00",
                                     "2026-11-24T23:20:13.4485387Z", "PRIVATE_BAD_CREATED"])
def test_invalid_explicit_created_is_not_replaced_or_echoed(created):
    with pytest.raises(ECSAdapterError) as caught:
        build_ecs_fragment(alert(created=created), context())
    assert "PRIVATE_BAD_CREATED" not in "".join(traceback.format_exception(caught.value))


def test_unknown_vendor_creation_fields_are_not_guessed():
    fragment = build_ecs_fragment(alert(created_at="2026-11-24T23:20:14Z"), context())
    assert "created" not in fragment.wire_fields()["event"]
    assert "time_drift_flag" not in fragment.wire_fields()["aegis"]


def test_source_offsets_and_microsecond_precision_survive_utc_normalization():
    source = alert(occurred=BASE.astimezone(timezone(timedelta(hours=9))),
                   created=(BASE + timedelta(microseconds=1)).astimezone(timezone(timedelta(hours=9))).isoformat())
    fields = build_ecs_fragment(source, context()).wire_fields()
    assert fields["@timestamp"] == "2026-11-24T23:20:13.448538Z"
    assert fields["event"]["created"] == "2026-11-24T23:20:13.448539Z"


def test_reviewed_original_binds_exact_bytes_and_stays_out_of_default_exports_and_repr():
    source = alert()
    fragment = build_ecs_fragment(source, context(), raw_export=reviewed_export(source))
    assert fragment.has_original is True
    assert "original" not in fragment.wire_fields()["event"]
    full = fragment.wire_fields(include_original=True)
    assert full["event"]["original"].encode() == source.raw_evidence.original.encode()
    assert full["aegis"]["raw_event_ref"] == "sha256:" + hashlib.sha256(full["event"]["original"].encode()).hexdigest()
    for visible in (repr(fragment), fragment.model_dump_json(), json.dumps(fragment.metadata_receipt())):
        assert "PRIVATE_ORIGINAL" not in visible
        assert "/private/original.json" not in visible
    full["event"]["original"] = "changed"
    assert fragment.wire_fields(include_original=True)["event"]["original"] == source.raw_evidence.original


def test_reviewed_metadata_only_export_does_not_manufacture_original():
    source = alert()
    fragment = build_ecs_fragment(source, context(), raw_export=reviewed_export(source, include_original=False))
    assert fragment.has_original is False
    assert "original" not in fragment.wire_fields(include_original=True)["event"]
    assert fragment.metadata_receipt()["archive_export_commitment"]["observation_id"] == "synthetic-export:000001"


@pytest.mark.parametrize("mutation", ["original", "digest", "retained_length", "manifest", "scope"])
def test_bad_or_unbound_raw_export_is_rejected(mutation):
    source = alert()
    exported = reviewed_export(source)
    if mutation == "original":
        exported["ecs_field_fragment"]["event"]["original"] += "\n"
    elif mutation == "digest":
        exported["ecs_field_fragment"]["aegis"]["raw_event_ref"] = "sha256:" + "0" * 64
    elif mutation == "retained_length":
        exported["retained_evidence_receipt"]["retained_artifact"]["byte_length"] += 1
    elif mutation == "manifest":
        exported["retained_evidence_receipt"]["manifest_sha256"] = "invalid"
    else:
        exported["scope"] = "unreviewed"
    with pytest.raises(ECSAdapterError):
        build_ecs_fragment(source, context(), raw_export=exported)


def test_source_field_mutation_cannot_relabel_attached_reader_input():
    source = alert()
    source.timestamp = BASE + timedelta(seconds=1)
    with pytest.raises(ECSAdapterError):
        build_ecs_fragment(source, context())


def test_fragment_metadata_and_wire_snapshots_are_independent():
    source = alert()
    fragment = build_ecs_fragment(source, context())
    source.raw_data["timestamp"] = "changed after build"
    source.id = "changed"
    receipt = fragment.metadata_receipt()
    receipt["mode"] = "changed"
    assert fragment.metadata_receipt()["mode"] == "ONLINE"
    assert fragment.metadata_receipt()["source_id"] == "fixture-alert-1"
    with pytest.raises(ValidationError):
        fragment.model_copy(update={"runtime_verified": True})


def test_host_observation_omits_unobserved_network_and_outcome_semantics():
    record = {"timestamp": BASE.isoformat(), "action": "review", "outcome": "DECLARED_ALLOWED", "synthetic": True}
    raw = json.dumps(record).encode() + b"\n"
    source = parse_audit_observation(record, raw_evidence=RawEventEvidence.from_bytes(raw))
    fields = build_ecs_fragment(source, context()).wire_fields()
    assert fields["event"]["action"] == "review"
    assert "outcome" not in fields["event"]
    assert "source" not in fields and "destination" not in fields and "network" not in fields
    assert fields["aegis"]["data_provenance"] == "SYNTHETIC"


def test_wazuh_groups_do_not_become_authentication_attempt_counts_or_invented_coordinates():
    record = {"timestamp": BASE.isoformat(), "id": "fixture-wazuh", "rule": {
        "id": "5716", "description": "Fixture declared group", "groups": ["authentication_failed"]},
        "agent": {"id": "001"}, "synthetic": True}
    source = parse_wazuh_alert(record)
    fragment = build_ecs_fragment(source, context())
    fields = fragment.wire_fields()
    assert fields["rule"]["id"] == "5716"
    assert "outcome" not in fields["event"]
    assert "source" not in fields and "destination" not in fields
    assert "original" not in fields["event"] and "raw_event_ref" not in fields["aegis"]
    assert fragment.metadata_receipt()["source_id"] == "fixture-wazuh"


def test_normalized_alert_without_explicit_source_time_cannot_get_receiver_time_fallback():
    source = NormalizedAlert(id="fixture", signature="Fixture", sid=9010001,
                             src_ip="10.77.20.20", dst_ip="10.77.30.20")
    with pytest.raises(ECSAdapterError):
        build_ecs_fragment(source, context())


def test_constructed_invalid_context_cannot_bypass_required_mode_or_utc():
    invalid = IngestContext.model_construct(mode=IngestMode.ONLINE, received_at=datetime(2026, 11, 24))
    with pytest.raises(ECSAdapterError):
        build_ecs_fragment(alert(), invalid)
