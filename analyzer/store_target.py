"""Pure, fail-closed preparation of an explicitly reviewed storage destination.

This module opens no files, fetches no descriptors, creates no roles/indices and
does not select Elasticsearch instead of Wazuh Indexer. Supplied observations
are hash-bound caller inputs, not independent TLS/product/permission evidence.
Explicit regular-alias and standard data-stream layouts preserve their distinct
contracts. Mapping selection never promotes a partial event into a full event.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
import hashlib
from ipaddress import ip_address
import json
import re
from typing import Any
from urllib.parse import urlsplit

from analyzer.evidence import decode_json_object, same_json_values
from analyzer.parsers.coordinates import parse_source_timestamp

MAX_DESCRIPTOR_BYTES = 128 * 1024
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
FRAGMENT_CONTRACT = "ADR015016_ECS_FRAGMENT_V1_NOT_UNIFIED_SECURITY_EVENT"
UNIFIED_CONTRACT = "ADR017_UNIFIED_SECURITY_EVENT_V1"
ELASTICSEARCH_BASELINE = "8.19.20"
METADATA_READER_FIELDS = (
    "@timestamp", "event.id", "event.domain", "event.category", "event.type",
    "event.action", "event.outcome", "event.severity", "event.ingested", "event.created",
    "source.ip", "source.port", "destination.ip", "destination.port", "network.transport",
    "rule.id", "rule.name", "host.name", "aegis.trace_id", "aegis.data_provenance",
    "aegis.raw_event_ref",
)


class StoreTargetError(ValueError):
    """Fixed, content-free preparation rejection."""


class Backend(StrEnum):
    ELASTICSEARCH = "ELASTICSEARCH"
    WAZUH_INDEXER_OPEN_SEARCH = "WAZUH_INDEXER_OPEN_SEARCH"


class TargetIntent(StrEnum):
    READ_ONLY = "READ_ONLY"
    CREATE_AND_READBACK = "CREATE_AND_READBACK"


class TargetLayout(StrEnum):
    REGULAR_ALIAS = "REGULAR_ALIAS"
    DATA_STREAM = "DATA_STREAM"


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise StoreTargetError(code) from None


def _encode(value: Any) -> bytes:
    try:
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False).encode("utf-8", errors="strict")
    except Exception:
        raise StoreTargetError("TARGET_DESCRIPTOR_JSON_REQUIRED") from None
    _need(0 < len(raw) <= MAX_DESCRIPTOR_BYTES, "TARGET_DESCRIPTOR_BYTE_BOUND")
    return raw


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _utc(value: Any) -> datetime:
    _need(type(value) is datetime and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "TARGET_UTC_OBSERVATION_REQUIRED")
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _identifier(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"[a-z][a-z0-9_-]{2,63}", value) is not None and
          value not in {"admin", "administrator", "root", "elastic", "kibanaserver", "wazuh"},
          "EXPLICIT_NON_ADMIN_TARGET_ID_REQUIRED")
    return value


def _name(value: Any) -> str:
    _need(type(value) is str and
          re.fullmatch(r"soc-(?:events|alerts)-[a-z0-9][a-z0-9._-]{0,79}", value) is not None,
          "EXACT_TARGET_NAMESPACE_REQUIRED")
    return value


def _backing_name(value: Any) -> str:
    # Data-stream backing names are implementation details, including after
    # shrink/restore. Check safe opaque syntax, then exact observed membership;
    # do not infer a stream, creation date or generation from the name.
    _need(type(value) is str and value not in {".", ".."} and
          re.fullmatch(r"[a-z0-9.][a-z0-9._-]{0,254}", value) is not None,
          "EXACT_SAFE_BACKING_INDEX_REQUIRED")
    return value


def _index_uuid(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", value) is not None,
          "EXPLICIT_BACKING_INDEX_UUID_REQUIRED")
    return value


def _origin(value: Any) -> str:
    _need(type(value) is str and 0 < len(value) <= 256 and value.isascii() and
          all(ord(char) >= 33 for char in value), "EXPLICIT_TARGET_HTTPS_ORIGIN_REQUIRED")
    try:
        parsed = urlsplit(value)
        valid = (parsed.scheme == "https" and bool(parsed.hostname) and
                 parsed.username is None and parsed.password is None and
                 parsed.path in ("", "/") and not parsed.query and not parsed.fragment and
                 (parsed.port is None or 0 < parsed.port <= 65535))
    except Exception:
        valid = False
    _need(valid, "EXPLICIT_TARGET_HTTPS_ORIGIN_REQUIRED")
    return value


@dataclass(frozen=True)
class TargetSpec:
    backend: Backend
    approved_version: str
    endpoint_reference: str
    alias: str
    backing_index: str
    intent: TargetIntent
    reader_principal: str
    reader_role: str
    writer_principal: str
    writer_role: str
    reviewer: str
    reviewed_at: datetime
    expires_at: datetime
    fragment_review_reference: str
    expected_mapping_sha256: str
    contract: str = FRAGMENT_CONTRACT
    layout: TargetLayout = TargetLayout.REGULAR_ALIAS
    backing_index_uuid: str | None = None
    data_stream_generation: int | None = None


def _check_spec(spec: TargetSpec) -> None:
    _need(type(spec) is TargetSpec and type(spec.backend) is Backend and
          type(spec.intent) is TargetIntent and type(spec.layout) is TargetLayout,
          "EXPLICIT_TYPED_TARGET_SPEC_REQUIRED")
    _need(type(spec.approved_version) is str and
          re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", spec.approved_version) is not None,
          "EXPLICIT_PINNED_BACKEND_VERSION_REQUIRED")
    _need(spec.backend != Backend.ELASTICSEARCH or spec.approved_version == ELASTICSEARCH_BASELINE,
          "APPROVED_ELASTICSEARCH_BASELINE_REQUIRED")
    _need(type(spec.contract) is str and spec.contract in {FRAGMENT_CONTRACT, UNIFIED_CONTRACT},
          "EXPLICIT_REVIEWED_MAPPING_CONTRACT_REQUIRED")
    _origin(spec.endpoint_reference)
    _name(spec.alias)
    if spec.layout == TargetLayout.REGULAR_ALIAS:
        _name(spec.backing_index)
        family = "soc-events-" if spec.alias.startswith("soc-events-") else "soc-alerts-"
        _need(spec.backing_index.startswith(family) and spec.alias != spec.backing_index and
              spec.backing_index_uuid is None and spec.data_stream_generation is None,
              "EXPLICIT_SAME_FAMILY_ALIAS_AND_INDEX_REQUIRED")
    else:
        _need(spec.backend == Backend.ELASTICSEARCH, "DATA_STREAM_BACKEND_NOT_APPROVED")
        _backing_name(spec.backing_index)
        _index_uuid(spec.backing_index_uuid)
        _need(spec.alias != spec.backing_index and type(spec.data_stream_generation) is int and
              spec.data_stream_generation > 0, "EXPLICIT_DATA_STREAM_GENERATION_REQUIRED")
    for value in (spec.reader_principal, spec.reader_role, spec.writer_principal,
                  spec.writer_role, spec.reviewer):
        _identifier(value)
    _need(len({spec.reader_principal, spec.writer_principal, spec.reviewer}) == 3 and
          spec.reader_role != spec.writer_role, "SEPARATE_TARGET_IDENTITIES_REQUIRED")
    _need(_utc(spec.reviewed_at) < _utc(spec.expires_at), "TARGET_REVIEW_WINDOW_REQUIRED")
    _need(type(spec.fragment_review_reference) is str and
          re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{2,127}", spec.fragment_review_reference) is not None,
          "EXPLICIT_FRAGMENT_REVIEW_REFERENCE_REQUIRED")
    _need(type(spec.expected_mapping_sha256) is str and
          re.fullmatch(r"[0-9a-f]{64}", spec.expected_mapping_sha256) is not None and
          spec.expected_mapping_sha256 == mapping_sha256(spec.contract),
          "REVIEWED_CONTRACT_MAPPING_HASH_REQUIRED")


def fragment_mapping() -> dict[str, Any]:
    """A new copy of the existing field fragment's strict mapping, never a template."""
    date = {"type": "date", "format": "strict_date_optional_time", "ignore_malformed": False}
    keyword = {"type": "keyword"}
    endpoint = {"dynamic": "strict", "properties": {
        "ip": {"type": "ip", "ignore_malformed": False},
        "port": {"type": "long", "coerce": False},
    }}
    return {
        "dynamic": "strict",
        "_source": {"enabled": True},
        "_meta": {"contract": FRAGMENT_CONTRACT, "complete_schema_validated": False},
        "properties": {
            "@timestamp": dict(date),
            "event": {"dynamic": "strict", "properties": {
                "created": dict(date), "ingested": dict(date), "action": dict(keyword),
                "original": {"type": "keyword", "index": False, "doc_values": False},
            }},
            "aegis": {"dynamic": "strict", "properties": {
                "raw_event_ref": dict(keyword), "data_provenance": dict(keyword),
                "time_drift_flag": {"type": "boolean"},
            }},
            "source": json.loads(json.dumps(endpoint)),
            "destination": json.loads(json.dumps(endpoint)),
            "network": {"dynamic": "strict", "properties": {"transport": dict(keyword)}},
            "rule": {"dynamic": "strict", "properties": {"id": dict(keyword)}},
        },
    }


def fragment_mapping_sha256() -> str:
    return _sha(_encode(fragment_mapping()))


def mapping_for_contract(contract: str) -> dict[str, Any]:
    """Select only a named approved contract; never fill fragment fields to fit it."""
    if type(contract) is str and contract == FRAGMENT_CONTRACT:
        return fragment_mapping()
    _need(type(contract) is str and contract == UNIFIED_CONTRACT,
          "EXPLICIT_REVIEWED_MAPPING_CONTRACT_REQUIRED")
    from analyzer.unified_event import unified_event_mapping
    return unified_event_mapping()


def mapping_sha256(contract: str) -> str:
    return _sha(_encode(mapping_for_contract(contract)))


def _spec_bytes(spec: TargetSpec) -> bytes:
    return _encode({
        "backend": spec.backend.value, "approved_version": spec.approved_version,
        "endpoint_reference": spec.endpoint_reference, "alias": spec.alias,
        "backing_index": spec.backing_index, "intent": spec.intent.value,
        "reader_principal": spec.reader_principal, "reader_role": spec.reader_role,
        "writer_principal": spec.writer_principal, "writer_role": spec.writer_role,
        "reviewer": spec.reviewer, "reviewed_at": _iso(spec.reviewed_at),
        "expires_at": _iso(spec.expires_at), "review_reference": spec.fragment_review_reference,
        "expected_mapping_sha256": spec.expected_mapping_sha256, "contract": spec.contract,
        "layout": spec.layout.value, "backing_index_uuid": spec.backing_index_uuid,
        "data_stream_generation": spec.data_stream_generation,
    })


def role_descriptors(spec: TargetSpec) -> dict[str, Any]:
    """Return bodies for review, not operations or claims of effective privileges.

    OpenSearch index permission also authorizes replacement. It is deliberately
    not presented as a create-only writer role. Selecting that write intent is
    rejected rather than silently broadening the backend account.
    """
    _check_spec(spec)
    names = [spec.alias, spec.backing_index]
    if spec.backend == Backend.ELASTICSEARCH:
        reader = {"cluster": [], "run_as": [], "applications": [], "indices": [
            {"names": names, "privileges": ["read"], "allow_restricted_indices": False,
             "field_security": {"grant": list(METADATA_READER_FIELDS)}}]}
        roles = {spec.reader_role: reader}
        if spec.intent == TargetIntent.CREATE_AND_READBACK:
            roles[spec.writer_role] = {
                "cluster": [], "run_as": [], "applications": [], "indices": [
                    {"names": [spec.alias], "privileges": ["create_doc"],
                     "allow_restricted_indices": False},
                    {"names": [spec.backing_index], "privileges": ["read"],
                     "allow_restricted_indices": False},
                ]}
        return roles
    _need(spec.intent == TargetIntent.READ_ONLY, "BACKEND_CREATE_ONLY_PRIVILEGE_UNAVAILABLE")
    return {spec.reader_role: {
        "cluster_permissions": [], "tenant_permissions": [],
        "index_permissions": [{"index_patterns": names,
                               "allowed_actions": ["indices:data/read/get", "indices:data/read/search"],
                               "fls": list(METADATA_READER_FIELDS)}],
    }}


def expected_security_descriptor(spec: TargetSpec) -> dict[str, Any]:
    roles = role_descriptors(spec)
    principals = {spec.reader_principal: [spec.reader_role]}
    if spec.intent == TargetIntent.CREATE_AND_READBACK:
        principals[spec.writer_principal] = [spec.writer_role]
    return {"effective_roles": roles, "principal_role_assignments": principals,
            "additional_effective_roles": [], "admin_or_superuser": False}


@dataclass(frozen=True)
class TargetObservation:
    """Descriptors must be collected and normalized by an authorized operator.

    role assignments represent the total effective role set, not one selected
    role. This object cannot establish that they were actually measured.
    """
    product: str
    version: str
    endpoint_reference: str
    observed_at: datetime
    alias_descriptor: dict[str, Any] = field(repr=False)
    mapping_descriptor: dict[str, Any] = field(repr=False)
    security_descriptor: dict[str, Any] = field(repr=False)
    data_stream_descriptor: dict[str, Any] | None = field(default=None, repr=False)


def observation_bytes(observation: TargetObservation) -> bytes:
    _need(type(observation) is TargetObservation, "EXPLICIT_TARGET_OBSERVATION_REQUIRED")
    return _encode({
        "product": observation.product, "version": observation.version,
        "endpoint_reference": observation.endpoint_reference, "observed_at": _iso(observation.observed_at),
        "alias_descriptor": observation.alias_descriptor, "mapping_descriptor": observation.mapping_descriptor,
        "security_descriptor": observation.security_descriptor,
        "data_stream_descriptor": observation.data_stream_descriptor,
    })


def _check_data_stream_descriptor(spec: TargetSpec, descriptor: Any) -> None:
    """Validate a reviewed selection from GET _data_stream/<exact-name>.

    This is not the full server response or proof of collection. The entire
    selection, including each backing UUID and order, is covered by its external
    observation commitment. Standard, local, non-system streams only.
    """
    _need(type(descriptor) is dict and set(descriptor) == {
        "name", "timestamp_field", "generation", "index_mode", "system",
        "replicated", "rollover_on_write", "indices"}, "TARGET_DATA_STREAM_DESCRIPTOR_FIELDS_DIFFER")
    _need(descriptor["name"] == spec.alias and descriptor["timestamp_field"] == "@timestamp" and
          type(descriptor["generation"]) is int and descriptor["generation"] == spec.data_stream_generation and
          descriptor["index_mode"] == "standard" and descriptor["system"] is False and
          descriptor["replicated"] is False and descriptor["rollover_on_write"] is False,
          "TARGET_DATA_STREAM_IDENTITY_OR_MODE_DIFFERS")
    indices = descriptor["indices"]
    _need(type(indices) is list and 1 <= len(indices) <= 128,
          "TARGET_DATA_STREAM_BACKING_BOUND")
    names, uuids = set(), set()
    for row in indices:
        _need(type(row) is dict and set(row) == {"index_name", "index_uuid"},
              "TARGET_DATA_STREAM_BACKING_FIELDS_DIFFER")
        name, uuid = _backing_name(row["index_name"]), _index_uuid(row["index_uuid"])
        _need(name not in names and uuid not in uuids, "TARGET_DATA_STREAM_DUPLICATE_BACKING")
        names.add(name)
        uuids.add(uuid)
    _need(indices[-1]["index_name"] == spec.backing_index and
          indices[-1]["index_uuid"] == spec.backing_index_uuid,
          "TARGET_DATA_STREAM_WRITE_INDEX_DIFFERS")


@dataclass(frozen=True)
class PreparedTarget:
    spec: TargetSpec
    _receipt_bytes: bytes = field(repr=False)

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._receipt_bytes)

    def ensure_fresh(self, now: datetime) -> None:
        _check_spec(self.spec)
        receipt = self.metadata_receipt()
        _need(receipt.get("spec_sha256") == _sha(_spec_bytes(self.spec)),
              "PREPARED_TARGET_SPEC_COMMITMENT_DIFFERS")
        _need(self.spec.reviewed_at <= _utc(now) < self.spec.expires_at,
              "TARGET_REVIEW_EXPIRED_OR_NOT_YET_VALID")

    def validate_document(self, document: bytes) -> None:
        """Validate exact current fragment values; never emit or retain raw data."""
        _check_spec(self.spec)
        _need(self.metadata_receipt().get("spec_sha256") == _sha(_spec_bytes(self.spec)),
              "PREPARED_TARGET_SPEC_COMMITMENT_DIFFERS")
        _need(self.spec.intent == TargetIntent.CREATE_AND_READBACK,
              "READ_ONLY_TARGET_CANNOT_STORE")
        try:
            if self.spec.contract == FRAGMENT_CONTRACT:
                _validate_fragment(document)
            else:
                from analyzer.unified_event import validate_unified_event_bytes
                validate_unified_event_bytes(document)
        except StoreTargetError:
            raise
        except Exception:
            raise StoreTargetError("TARGET_DOCUMENT_FRAGMENT_REJECTED") from None


def prepare_target(
    spec: TargetSpec, observation: TargetObservation, *, expected_observation_sha256: str,
    now: datetime,
) -> PreparedTarget:
    """Compare exact reviewed descriptors. No I/O, account or deployment action."""
    try:
        _check_spec(spec)
        now = _utc(now)
        _need(spec.reviewed_at <= now < spec.expires_at, "TARGET_REVIEW_EXPIRED_OR_NOT_YET_VALID")
        raw = observation_bytes(observation)
        observed = decode_json_object(raw)
        _need(type(expected_observation_sha256) is str and
              re.fullmatch(r"[0-9a-f]{64}", expected_observation_sha256) is not None and
              _sha(raw) == expected_observation_sha256, "TARGET_OBSERVATION_HASH_DIFFERS")
        expected_product = "Elasticsearch" if spec.backend == Backend.ELASTICSEARCH else "OpenSearch"
        _need(observed["product"] == expected_product and observed["version"] == spec.approved_version and
              observed["endpoint_reference"] == spec.endpoint_reference,
              "TARGET_PRODUCT_VERSION_OR_ENDPOINT_DIFFERS")
        _need(spec.reviewed_at <= _utc(observation.observed_at) <= now,
              "TARGET_OBSERVATION_OUTSIDE_REVIEW_WINDOW")
        if spec.layout == TargetLayout.REGULAR_ALIAS:
            alias = {spec.backing_index: {"aliases": {spec.alias: {"is_write_index": True}}}}
            _need(same_json_values(observed["alias_descriptor"], alias) and
                  observed["data_stream_descriptor"] is None, "TARGET_ALIAS_DESCRIPTOR_DIFFERS")
        else:
            _need(type(observed["alias_descriptor"]) is dict and observed["alias_descriptor"] == {},
                  "DATA_STREAM_MUST_NOT_USE_ALIAS_DESCRIPTOR")
            _check_data_stream_descriptor(spec, observed["data_stream_descriptor"])
        mapping = {spec.backing_index: {"mappings": mapping_for_contract(spec.contract)}}
        _need(same_json_values(observed["mapping_descriptor"], mapping), "TARGET_MAPPING_DESCRIPTOR_DIFFERS")
        _need(same_json_values(observed["security_descriptor"], expected_security_descriptor(spec)),
              "TARGET_EFFECTIVE_SECURITY_DESCRIPTOR_DIFFERS")
        receipt = {
            "scope": "CALLER_TARGET_DESCRIPTORS_COMPARED_NOT_RUNTIME_OR_AUTHORIZATION_PROOF",
            "backend": spec.backend.value, "approved_version": spec.approved_version,
            "endpoint_reference": spec.endpoint_reference, "alias": spec.alias,
            "backing_index": spec.backing_index, "intent": spec.intent.value,
            "target_layout": spec.layout.value, "backing_index_uuid": spec.backing_index_uuid,
            "data_stream_generation": spec.data_stream_generation,
            "data_stream_descriptor_scope": "REVIEWED_SELECTED_METADATA_NOT_FULL_SERVER_RESPONSE"
                if spec.layout == TargetLayout.DATA_STREAM else None,
            "data_stream_descriptor_sha256": _sha(_encode(observed["data_stream_descriptor"]))
                if spec.layout == TargetLayout.DATA_STREAM else None,
            "mapping_contract": spec.contract, "schema_review_reference": spec.fragment_review_reference,
            "spec_sha256": _sha(_spec_bytes(spec)),
            "reviewer": spec.reviewer, "reviewed_at": _iso(spec.reviewed_at),
            "expires_at": _iso(spec.expires_at), "observed_at": observed["observed_at"],
            "observation_sha256": expected_observation_sha256,
            "mapping_sha256": spec.expected_mapping_sha256,
            "alias_sha256": _sha(_encode(observed["alias_descriptor"])),
            "effective_security_sha256": _sha(_encode(observed["security_descriptor"])),
            "complete_schema_validated": False, "runtime_verified": False,
            "tls_identity_verified": False, "backend_permissions_exercised": False,
            "reader_field_security_requested": True,
            "reader_field_security_enforced": "NOT VERIFIED",
            "field_security_license_or_plugin_support": "NOT VERIFIED",
            "metadata_reader_fields_sha256": _sha(_encode(list(METADATA_READER_FIELDS))),
            "deployment_acceptance": "NOT VERIFIED", "write_side_effects": False,
            "wazuh_application_baseline": "4.14.7" if spec.backend == Backend.WAZUH_INDEXER_OPEN_SEARCH else None,
        }
        return PreparedTarget(spec, _encode(receipt))
    except StoreTargetError:
        raise
    except Exception:
        raise StoreTargetError("TARGET_PREPARATION_REJECTED") from None


def _bounded_string(value: Any, maximum: int = 256) -> None:
    _need(type(value) is str and 0 < len(value.encode("utf-8", errors="strict")) <= maximum,
          "TARGET_FRAGMENT_STRING_BOUND")


def _keys(value: Any, allowed: set[str], required: set[str]) -> None:
    _need(type(value) is dict and required <= set(value) <= allowed,
          "TARGET_FRAGMENT_FIELDS_DIFFER")


def _validate_fragment(document: bytes) -> None:
    _need(type(document) is bytes and 0 < len(document) <= MAX_DOCUMENT_BYTES,
          "TARGET_DOCUMENT_BYTE_BOUND")
    data = decode_json_object(document)
    _keys(data, {"@timestamp", "event", "aegis", "source", "destination", "network", "rule"},
          {"@timestamp", "event", "aegis"})
    for value in (data["@timestamp"], data["event"].get("ingested")):
        _bounded_string(value, 64)
        parse_source_timestamp(value)
    event, aegis = data["event"], data["aegis"]
    _keys(event, {"created", "ingested", "original", "action"}, {"ingested", "original"})
    if "created" in event:
        _bounded_string(event["created"], 64)
        parse_source_timestamp(event["created"])
    if "action" in event:
        _bounded_string(event["action"])
    _bounded_string(event["original"], 1024 * 1024)
    _keys(aegis, {"data_provenance", "raw_event_ref", "time_drift_flag"},
          {"data_provenance", "raw_event_ref"})
    _need(type(aegis["data_provenance"]) is str and
          aegis["data_provenance"] in {"RUNTIME", "SYNTHETIC", "UNKNOWN"},
          "TARGET_FRAGMENT_PROVENANCE_REQUIRED")
    _need(type(aegis["raw_event_ref"]) is str and
          re.fullmatch(r"sha256:[0-9a-f]{64}", aegis["raw_event_ref"]) is not None and
          aegis["raw_event_ref"] == "sha256:" + _sha(event["original"].encode("utf-8")),
          "TARGET_FRAGMENT_ORIGINAL_DIGEST_DIFFERS")
    _need(("created" in event) == ("time_drift_flag" in aegis),
          "TARGET_FRAGMENT_SOURCE_CLOCK_FIELDS_DIFFER")
    if "time_drift_flag" in aegis:
        delta = parse_source_timestamp(event["created"]) - parse_source_timestamp(data["@timestamp"])
        _need(type(aegis["time_drift_flag"]) is bool and
              aegis["time_drift_flag"] == (abs(delta) > timedelta(seconds=5)),
              "TARGET_FRAGMENT_DRIFT_FLAG_DIFFERS")
    for name in ("source", "destination"):
        if name in data:
            _keys(data[name], {"ip", "port"}, {"ip"})
            _bounded_string(data[name]["ip"], 64)
            ip_address(data[name]["ip"])
            if "port" in data[name]:
                value = data[name]["port"]
                _need(type(value) is int and 0 <= value <= 65535, "TARGET_FRAGMENT_PORT_REQUIRED")
    if "network" in data:
        _keys(data["network"], {"transport"}, {"transport"})
        _need(type(data["network"]["transport"]) is str and
              re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", data["network"]["transport"]) is not None,
              "TARGET_FRAGMENT_TRANSPORT_REQUIRED")
    if "rule" in data:
        _keys(data["rule"], {"id"}, {"id"})
        _bounded_string(data["rule"]["id"])
