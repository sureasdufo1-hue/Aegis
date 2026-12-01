"""Deferred ADR-017-A contract tests; fixtures are synthetic, not Lab evidence."""
from copy import deepcopy
import hashlib
import json

import pytest

from analyzer.unified_event import (
    DOMAINS, UnifiedEventError, UnifiedSecurityEvent, compose_unified_event,
    unified_event_mapping, unified_event_mapping_sha256, validate_unified_event_bytes,
)


def _wire():
    original = '{"timestamp":"2026-11-25T08:00:00Z","synthetic":true,"note":"회귀 전용"}\n'
    return {
        "@timestamp": "2026-11-25T08:00:00.000000Z",
        "ecs": {"version": "8.11.0"},
        "event": {
            "id": "explicit-synthetic-source-id", "domain": "NETWORK",
            "category": ["network", "intrusion_detection"], "type": "signature_match",
            "action": "observed", "kind": "alert", "severity": 3, "risk_score": 40,
            "outcome": "unknown", "ingested": "2026-11-25T08:00:01.000000Z",
            "original": original,
        },
        "source": {"ip": "10.77.20.20", "port": 45678},
        "destination": {"ip": "10.77.30.20", "port": 80},
        "network": {"transport": "tcp"},
        "rule": {"id": "9010001", "name": "Synthetic contract test marker"},
        "aegis": {
            "trace_id": "550e8400-e29b-41d4-a716-446655440000", "confidence": 0.5,
            "raw_event_ref": "sha256:" + hashlib.sha256(original.encode("utf-8")).hexdigest(),
            "data_provenance": "SYNTHETIC",
        },
    }


def _bytes(wire):
    return json.dumps(wire, ensure_ascii=False, allow_nan=False).encode("utf-8")


def _assign(wire, path, value):
    parent = wire
    for part in path[:-1]:
        parent = parent[part]
    parent[path[-1]] = value


@pytest.mark.parametrize("domain", DOMAINS)
def test_eight_explicit_domains_and_exact_original_roundtrip(domain):
    wire = _wire()
    wire["event"]["domain"] = domain
    event = validate_unified_event_bytes(_bytes(wire))
    assert event.wire_fields(include_original=True) == wire
    assert event.metadata_receipt()["runtime_verified"] is False
    assert event.metadata_receipt()["archive_manifest_verified_by_schema"] is False


@pytest.mark.parametrize("path", [
    ("@timestamp",), ("ecs",), ("event", "id"), ("event", "domain"),
    ("event", "category"), ("event", "type"), ("event", "action"),
    ("event", "kind"), ("event", "severity"), ("event", "risk_score"),
    ("event", "outcome"), ("event", "ingested"), ("event", "original"),
    ("aegis", "trace_id"), ("aegis", "confidence"), ("aegis", "raw_event_ref"),
    ("aegis", "data_provenance"), ("rule", "id"), ("rule", "name"),
])
def test_required_values_are_never_generated(path):
    wire = _wire()
    parent = wire
    for part in path[:-1]:
        parent = parent[part]
    del parent[path[-1]]
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))


@pytest.mark.parametrize(("path", "value"), [
    (("event", "severity"), True), (("event", "severity"), "3"),
    (("event", "severity"), 3.0), (("event", "severity"), 0),
    (("event", "severity"), 11), (("event", "risk_score"), False),
    (("event", "risk_score"), 101), (("aegis", "confidence"), True),
    (("aegis", "confidence"), 1), (("aegis", "confidence"), 1.01),
    (("event", "domain"), "NETWORK_SECURITY"), (("event", "domain"), "UNKNOWN"),
    (("aegis", "trace_id"), "tr-20261125-a1b2c3d4"),
    (("aegis", "trace_id"), "550e8400-e29b-11d4-a716-446655440000"),
    (("event", "category"), "network"), (("event", "category"), []),
    (("event", "category"), ["network", "network"]),
    (("event", "category"), ["network", 1]),
    (("@timestamp",), "2026-11-25T08:00:00"),
    (("@timestamp",), "2026-11-25T09:00:00+01:00"),
    (("event", "ingested"), "now"), (("source", "ip"), "sensor.local"),
    (("source", "port"), True), (("source", "port"), 65536),
    (("ecs", "version"), "8.19.20"),
])
def test_invalid_types_shapes_and_unknown_values_rejected(path, value):
    wire = _wire()
    _assign(wire, path, value)
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))


@pytest.mark.parametrize("path", [(), ("event",), ("aegis",), ("source",), ("rule",)])
def test_extra_fields_rejected_at_every_boundary(path):
    wire = _wire()
    parent = wire
    for part in path:
        parent = parent[part]
    parent["unexpected"] = "must not be indexed"
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))


def test_unknown_optional_source_coordinates_and_created_stay_absent():
    wire = _wire()
    del wire["source"], wire["destination"], wire["network"]
    result = validate_unified_event_bytes(_bytes(wire)).wire_fields(include_original=True)
    assert result == wire
    assert "created" not in result["event"]
    assert "source" not in result and "destination" not in result


def test_explicit_source_created_and_drift_are_checked_without_filling():
    wire = _wire()
    wire["event"]["created"] = "2026-11-25T08:00:06Z"
    wire["aegis"]["time_drift_flag"] = True
    assert validate_unified_event_bytes(_bytes(wire)).wire_fields(include_original=True) == wire
    wire["aegis"]["time_drift_flag"] = False
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))
    del wire["event"]["created"]
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))


def test_hash_exact_utf8_and_line_framing_are_preserved():
    wire = _wire()
    wire["event"]["original"] = wire["event"]["original"].rstrip("\n")
    with pytest.raises(UnifiedEventError):
        validate_unified_event_bytes(_bytes(wire))


def test_private_original_never_appears_in_default_dump_repr_or_metadata():
    event = validate_unified_event_bytes(_bytes(_wire()))
    assert "original" not in event.model_dump()["event"]
    assert "original" not in json.loads(event.model_dump_json())["event"]
    assert "original" not in event.wire_fields()["event"]
    assert "회귀 전용" not in repr(event)
    assert "회귀 전용" not in str(event.metadata_receipt())
    with pytest.raises(UnifiedEventError):
        event.wire_fields(include_original=1)


def test_copies_and_instances_are_revalidated_and_arrays_are_immutable():
    event = validate_unified_event_bytes(_bytes(_wire()))
    assert type(event.event.category) is tuple
    clone = event.model_copy(deep=True)
    assert clone.wire_fields(include_original=True) == _wire()
    assert UnifiedSecurityEvent.model_validate(event).wire_fields(include_original=True) == _wire()
    bad = deepcopy(_wire()["event"])
    bad["severity"] = False
    with pytest.raises(UnifiedEventError):
        event.model_copy(update={"event": bad})
    with pytest.raises(UnifiedEventError):
        UnifiedSecurityEvent.model_construct(**_wire())
    object.__setattr__(event.aegis, "trace_id", "unsafe mutation")
    with pytest.raises(UnifiedEventError):
        event.wire_fields(include_original=True)


@pytest.mark.parametrize("options", [
    {"strict": False}, {"extra": "allow"}, {"by_name": True}, {"from_attributes": True},
])
def test_validation_options_cannot_disable_contract(options):
    with pytest.raises(UnifiedEventError):
        UnifiedSecurityEvent.model_validate(_wire(), **options)


def test_optional_none_has_stable_omitted_wire_and_revalidates():
    wire = _wire()
    wire["host"] = None
    wire["event"]["created"] = None
    event = validate_unified_event_bytes(_bytes(wire))
    expected = _wire()
    assert event.wire_fields(include_original=True) == expected
    assert UnifiedSecurityEvent.model_validate(event).wire_fields(include_original=True) == expected
    assert event.model_copy().wire_fields(include_original=True) == expected


def test_composition_only_adds_explicit_missing_values():
    complete = _wire()
    base = {"@timestamp": complete["@timestamp"],
            "event": {key: complete["event"][key] for key in ("original", "ingested")},
            "aegis": {key: complete["aegis"][key] for key in ("raw_event_ref", "data_provenance")},
            "source": deepcopy(complete["source"]), "destination": deepcopy(complete["destination"]),
            "network": deepcopy(complete["network"])}
    additions = deepcopy(complete)
    del additions["event"]["original"]
    result = compose_unified_event(base, additions)
    assert result.wire_fields(include_original=True) == complete
    assert base["event"] == {key: complete["event"][key] for key in ("original", "ingested")}


@pytest.mark.parametrize("additions", [
    {"@timestamp": "2026-11-25T09:00:00Z"},
    {"event": {"ingested": "2026-11-25T09:00:00Z"}},
    {"event": {"original": "even equal raw must not enter additions"}},
    {"event": {"severity": 3.0}},
    {"aegis": {"raw_event_ref": "sha256:" + "0" * 64}},
])
def test_composition_forbids_override_or_original_injection(additions):
    with pytest.raises(UnifiedEventError):
        compose_unified_event(_wire(), additions)


@pytest.mark.parametrize(("base_missing", "additions"), [
    (None, {"event": {"created": "2026-11-25T08:00:00Z"}}),
    (None, {"aegis": {"time_drift_flag": False}}),
    ("source", {"source": {"ip": "10.77.20.20"}}),
    ("destination", {"destination": {"ip": "10.77.30.20"}}),
    ("network", {"network": {"transport": "tcp"}}),
])
def test_source_time_and_coordinates_cannot_be_enriched_when_missing(base_missing, additions):
    base = _wire()
    if base_missing is not None:
        del base[base_missing]
    with pytest.raises(UnifiedEventError):
        compose_unified_event(base, additions)


def test_missing_source_port_cannot_be_added_even_if_address_exists():
    base = _wire()
    del base["source"]["port"]
    with pytest.raises(UnifiedEventError):
        compose_unified_event(base, {"source": {"port": 45678}})


def test_json_duplicates_nonfinite_nonobjects_and_raw_errors_are_fixed():
    raw_secret = "private-contract-test-raw"
    invalids = [b'[]', b'{"event":1,"event":2}', b'{"value":NaN}', b'\xff', b'']
    for document in invalids:
        with pytest.raises(UnifiedEventError) as caught:
            validate_unified_event_bytes(document)
        assert str(caught.value) == "UNIFIED_EVENT_DOCUMENT_REJECTED"
    wire = _wire()
    wire["event"]["original"] = raw_secret
    with pytest.raises(UnifiedEventError) as caught:
        UnifiedSecurityEvent.model_validate(wire)
    assert raw_secret not in str(caught.value) and raw_secret not in repr(caught.value)


def test_mapping_is_fresh_strict_and_does_not_index_original():
    mapping = unified_event_mapping()
    assert mapping["dynamic"] == "strict"
    fields = mapping["properties"]
    assert fields["event"]["properties"]["severity"]["type"] == "long"
    assert fields["event"]["properties"]["severity"]["coerce"] is False
    assert fields["source"]["properties"]["ip"]["ignore_malformed"] is False
    assert fields["@timestamp"]["ignore_malformed"] is False
    assert mapping["_source"]["enabled"] is True
    assert fields["event"]["properties"]["original"] == {
        "type": "keyword", "index": False, "doc_values": False,
    }
    assert fields["aegis"]["properties"]["raw_event_ref"]["type"] == "keyword"
    before = unified_event_mapping_sha256()
    mapping["properties"]["event"]["properties"]["severity"]["type"] = "keyword"
    assert unified_event_mapping_sha256() == before
