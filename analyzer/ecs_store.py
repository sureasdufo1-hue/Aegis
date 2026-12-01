"""Create-only ECS fragment storage with an injected, reviewed transport.

OpenSearch document APIs: Index Document / Get Document:
https://docs.opensearch.org/latest/api-reference/document-apis/index-document/
https://docs.opensearch.org/latest/api-reference/document-apis/get-documents/

Only an existing alias is accepted by require_alias=true. This module creates
no alias/template/index, performs no update/delete/retry and does not certify
the server's mapping, transport TLS/credentials or complete SIEM/E2E acceptance.
Any failure after the create request can leave a created document: preserve it
and the failure receipt; do not blindly retry or delete it.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
import json
import re
from types import MappingProxyType
from typing import Any, Protocol
from urllib.parse import urlsplit

from analyzer.ecs import ECSFragment
from analyzer.evidence import decode_json_object, same_json_values
from analyzer.parsers.coordinates import parse_source_timestamp

MAX_STORE_BYTES = 2 * 1024 * 1024
StorePolicyGuard = Callable[[str, Mapping[str, Any], bytes | None], bool]
StoreClock = Callable[[], datetime]


@dataclass(frozen=True)
class StoreResponse:
    status: int
    body: bytes = field(repr=False)


class ECSStoreTransport(Protocol):
    """Transport must bound its actual reads; checking returned bytes is later.

    Verified endpoint/TLS, no redirect, authentication and response read bounds
    are transport responsibilities. Test doubles are not runtime evidence.
    """
    def request(self, method: str, path: str, body: bytes | None) -> StoreResponse: ...


class ECSStoreError(ValueError):
    """Content-free error plus independent metadata about possible side effects."""
    def __init__(self, code: str, *, receipt: dict[str, Any] | None = None):
        super().__init__(code)
        self._receipt = _encode(receipt or {})

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._receipt)


class _StoreReject(ValueError):
    """Internal fixed-code rejection; external public errors are not trusted."""


@dataclass(frozen=True)
class StoreReceipt:
    """Metadata commitment only; raw document/response bytes are not retained."""
    requested_alias: str
    actual_index: str
    document_id: str
    raw_event_ref: str
    document_sha256: str
    document_bytes: int
    original_sha256: str
    original_bytes: int
    create_acknowledged_at: str
    readback_observed_at: str
    clock_producer: str
    endpoint_reference: str | None
    _fragment_metadata: bytes = field(repr=False)
    schema_contract: str | None = None
    target_layout: str = "REGULAR_ALIAS"

    def metadata_receipt(self) -> dict[str, Any]:
        return {
            "scope": "TRANSPORT_SUPPLIED_CREATE_ACK_AND_EXACT_READBACK_ONLY",
            "requested_alias": self.requested_alias, "actual_index": self.actual_index,
            "target_layout": self.target_layout,
            "document_id": self.document_id, "raw_event_ref": self.raw_event_ref,
            "document_sha256": self.document_sha256, "document_bytes": self.document_bytes,
            "original_sha256": self.original_sha256, "original_bytes": self.original_bytes,
            "document_hash_scope": "SENT_DOCUMENT_JSON_BYTES",
            "original_hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING",
            "create_status": 201, "create_result": "created", "create_acknowledged": True,
            "readback_status": 200, "readback_equal": True,
            "comparison": "EXACT_JSON_TYPES_AND_VALUES_INCLUDING_ORIGINAL_UTF8",
            "create_acknowledged_at": self.create_acknowledged_at,
            "readback_observed_at": self.readback_observed_at,
            "response_observation_producer": self.clock_producer,
            "server_internal_commit_time": "NOT VERIFIED",
            "endpoint_reference": self.endpoint_reference,
            "endpoint_reference_basis": "CALLER_SUPPLIED_LABEL_NOT_TRANSPORT_ATTESTATION",
            "transport_identity_or_tls_verified_by_store": False,
            "fragment_metadata": decode_json_object(self._fragment_metadata),
            "complete_schema_validated": self.schema_contract is not None,
            "schema_contract": self.schema_contract, "runtime_verified": False,
            "siem_e2e_acceptance": "NOT VERIFIED",
        }


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise _StoreReject(code) from None


def _encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8", errors="strict")


def _name(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"soc-(?:events|alerts)-[a-z0-9][a-z0-9._-]{0,79}", value) is not None,
          "APPROVED_STORE_NAMESPACE_REQUIRED")
    return value


def _document_id(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value) is not None,
          "EXPLICIT_SAFE_DOCUMENT_ID_REQUIRED")
    return value


def _endpoint(value: Any) -> str | None:
    if value is None:
        return None
    _need(type(value) is str and 0 < len(value) <= 256 and value.isascii() and
          not any(ord(char) < 33 for char in value), "SAFE_ENDPOINT_REFERENCE_REQUIRED")
    parsed = urlsplit(value)
    _need(parsed.scheme == "https" and bool(parsed.hostname) and parsed.username is None and
          parsed.password is None and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
          "HTTPS_ORIGIN_REFERENCE_ONLY")
    _need(parsed.port is None or 0 < parsed.port <= 65535, "VALID_ENDPOINT_PORT_REQUIRED")
    return value


def _observed_now(clock: StoreClock | None) -> str:
    try:
        value = datetime.now(UTC) if clock is None else clock()
    except Exception:
        raise _StoreReject("STORE_CLOCK_FAILED") from None
    _need(isinstance(value, datetime) and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "UTC_RESPONSE_OBSERVATION_REQUIRED")
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _response(value: Any, limit: int) -> StoreResponse:
    _need(type(value) is StoreResponse and type(value.status) is int and 100 <= value.status <= 599 and
          type(value.body) is bytes and len(value.body) <= limit, "BOUNDED_TYPED_STORE_RESPONSE_REQUIRED")
    return value


def _request(transport: ECSStoreTransport, method: str, path: str, body: bytes | None, limit: int) -> StoreResponse:
    try:
        response = transport.request(method, path, body)
    except Exception:
        raise _StoreReject("STORE_TRANSPORT_FAILED") from None
    return _response(response, limit)


def _authorize(guard: StorePolicyGuard, action: str, metadata: dict[str, Any], raw: bytes | None) -> None:
    # A fresh metadata copy prevents callback changes from altering our snapshot.
    supplied = MappingProxyType(decode_json_object(_encode(metadata)))
    try:
        allowed = guard(action, supplied, raw)
    except Exception:
        raise _StoreReject("STORE_POLICY_GUARD_FAILED") from None
    _need(allowed is True, "STORE_POLICY_DENIED")


def _snapshot(fragment: ECSFragment, metadata: dict[str, Any], limit: int):
    _need(fragment.has_original is True, "ORIGINAL_REQUIRED_FOR_CREATE")
    fields = fragment.wire_fields(include_original=True)
    _need(type(fields) is dict and type(fields.get("event")) is dict and type(fields.get("aegis")) is dict,
          "EXPLICIT_ECS_WIRE_FRAGMENT_REQUIRED")
    event, aegis = fields["event"], fields["aegis"]
    original, reference = event.get("original"), aegis.get("raw_event_ref")
    _need(type(original) is str and type(reference) is str and
          re.fullmatch(r"sha256:[0-9a-f]{64}", reference) is not None, "EXACT_ORIGINAL_DIGEST_REQUIRED")
    raw = original.encode("utf-8", errors="strict")
    _need(0 < len(raw) <= 1024 * 1024 and hashlib.sha256(raw).hexdigest() == reference[7:],
          "ORIGINAL_UTF8_DIGEST_DIFFERS")
    # ADR-016 fields and provenance must also agree with the adapter's independent
    # metadata, not merely with a mutable caller dictionary.
    _need(type(fields.get("@timestamp")) is str and type(event.get("ingested")) is str and
          same_json_values(fields["@timestamp"], metadata.get("source_timestamp")) and
          same_json_values(event["ingested"], metadata.get("received_at")) and
          same_json_values(reference, metadata.get("raw_event_ref")) and
          metadata.get("original_present") is True and
          type(aegis.get("data_provenance")) is str and
          aegis["data_provenance"] in {"SYNTHETIC", "RUNTIME", "UNKNOWN"} and
          same_json_values(aegis["data_provenance"], metadata.get("data_provenance")),
          "ECS_WIRE_AND_METADATA_DIFFER")
    parse_source_timestamp(fields["@timestamp"])
    parse_source_timestamp(event["ingested"])
    created = metadata.get("source_created")
    _need((created is None and "created" not in event) or
          (type(created) is str and same_json_values(created, event.get("created"))),
          "SOURCE_CREATED_FIELD_DIFFERS")
    if created is not None:
        parse_source_timestamp(created)
    encoded = _encode(fields)
    _need(0 < len(encoded) <= limit, "STORE_DOCUMENT_BYTE_BOUND")
    # Parsed immutable byte snapshot is the comparison input, not fields retained
    # by the fragment/caller or policy callbacks.
    return encoded, decode_json_object(encoded), raw, reference


def create_and_verify_event(
    fragment: ECSFragment, *, index: str, document_id: str, transport: ECSStoreTransport,
    policy_guard: StorePolicyGuard, clock: StoreClock | None = None,
    endpoint_reference: str | None = None, max_response_bytes: int = MAX_STORE_BYTES,
    max_document_bytes: int = MAX_STORE_BYTES,
    unified_additions: Mapping[str, Any] | None = None,
    target_layout: str = "REGULAR_ALIAS", expected_backing_index: str | None = None,
) -> StoreReceipt:
    """One create acknowledgement followed by one exact concrete-index GET.

    policy actions/bytes: EXPORT_ORIGINAL(None) before original access;
    CREATE(actual document JSON bytes) before request; READBACK(None) before GET;
    VERIFY_READBACK(verified original UTF-8 bytes) after exact match. Callbacks are
    trusted external policy decisions, not this module's implemented DLP/RBAC.
    Responses must already be bounded by the injected transport. A 409 is kept
    as a conflict: no overwrite, fallback ID, retry, update or deletion follows.
    """
    state: dict[str, Any] = {"scope": "STORE_ATTEMPT_METADATA_ONLY_NOT_E2E_ACCEPTANCE",
                             "create_request_attempted": False, "create_acknowledged": False,
                             "document_may_exist": False, "readback_equal": None,
                             "runtime_verified": False}
    try:
        requested_alias, selected_id = _name(index), _document_id(document_id)
        _need(type(target_layout) is str and target_layout in {"REGULAR_ALIAS", "DATA_STREAM"},
              "EXPLICIT_STORE_LAYOUT_REQUIRED")
        if target_layout == "DATA_STREAM":
            _need(type(expected_backing_index) is str and expected_backing_index not in {".", ".."} and
                  re.fullmatch(r"[a-z0-9.][a-z0-9._-]{0,254}", expected_backing_index) is not None,
                  "EXACT_OBSERVED_DATA_STREAM_BACKING_REQUIRED")
        else:
            _need(expected_backing_index is None, "REGULAR_ALIAS_BACKING_PROFILE_DIFFERS")
        endpoint = _endpoint(endpoint_reference)
        _need(type(fragment) is ECSFragment and callable(getattr(transport, "request", None)) and
              callable(policy_guard) and (clock is None or callable(clock)), "EXPLICIT_STORE_DEPENDENCIES_REQUIRED")
        _need(type(max_response_bytes) is int and 0 < max_response_bytes <= MAX_STORE_BYTES and
              type(max_document_bytes) is int and 0 < max_document_bytes <= MAX_STORE_BYTES,
              "BOUNDED_STORE_LIMITS_REQUIRED")
        state.update(requested_alias=requested_alias, document_id=selected_id, endpoint_reference=endpoint)
        state["target_layout"] = target_layout
        fragment_metadata_bytes = _encode(fragment.metadata_receipt())
        _need(0 < len(fragment_metadata_bytes) <= MAX_STORE_BYTES, "FRAGMENT_METADATA_BYTE_BOUND")
        metadata = decode_json_object(fragment_metadata_bytes)
        policy_metadata = {**state, "fragment_metadata": metadata}
        _authorize(policy_guard, "EXPORT_ORIGINAL", policy_metadata, None)
        document, expected, original, raw_ref = _snapshot(fragment, metadata, max_document_bytes)
        schema_contract = None
        if unified_additions is not None:
            # The approved full contract is optional and never guessed from a
            # partial source. No existing source/original field may be replaced.
            from analyzer.unified_event import compose_unified_event
            unified = compose_unified_event(expected, unified_additions)
            expected = unified.wire_fields(include_original=True)
            document = _encode(expected)
            _need(0 < len(document) <= max_document_bytes, "STORE_DOCUMENT_BYTE_BOUND")
            schema_contract = "ADR-017-A"
        policy_metadata["schema_contract"] = schema_contract
        document_sha = hashlib.sha256(document).hexdigest()
        policy_metadata.update(raw_event_ref=raw_ref, original_sha256=raw_ref[7:], original_bytes=len(original),
                               document_sha256=document_sha, document_bytes=len(document))
        _authorize(policy_guard, "CREATE", policy_metadata, document)
        state.update(raw_event_ref=raw_ref, document_sha256=document_sha, document_bytes=len(document),
                     create_request_attempted=True, document_may_exist=True)
        required_target = "require_data_stream=true" if target_layout == "DATA_STREAM" else "require_alias=true"
        created = _request(transport, "PUT", f"/{requested_alias}/_create/{selected_id}?{required_target}",
                           document, max_response_bytes)
        state["create_status"] = created.status
        _need(created.status != 409, "DOCUMENT_ALREADY_EXISTS")
        _need(created.status == 201, "CREATE_ACKNOWLEDGEMENT_REQUIRED")
        create_observed = _observed_now(clock)
        state.update(create_response_observed_at=create_observed,
                     response_observation_producer="STORE_CLIENT_UTC_CLOCK" if clock is None
                     else "CALLER_SUPPLIED_CLOCK_NOT_ATTESTED")
        ack = decode_json_object(created.body)
        state["create_response_sha256"] = hashlib.sha256(created.body).hexdigest()
        if (type(ack.get("_index")) is str and ack["_index"] not in {".", ".."} and
                re.fullmatch(r"[a-z0-9.][a-z0-9._-]{0,254}", ack["_index"]) is not None):
            state["returned_backing_index"] = ack["_index"]
        if target_layout == "DATA_STREAM":
            _need(type(ack.get("_index")) is str and ack["_index"] == expected_backing_index,
                  "DATA_STREAM_WRITE_BACKING_DIFFERS")
            actual_index = expected_backing_index
        else:
            actual_index = _name(ack.get("_index"))
        family_prefix = "soc-events-" if requested_alias.startswith("soc-events-") else "soc-alerts-"
        _need(ack.get("_id") == selected_id and type(ack.get("_id")) is str and
              ack.get("result") == "created" and
              (target_layout == "DATA_STREAM" or actual_index.startswith(family_prefix)),
              "CREATE_ACK_IDENTITY_OR_RESULT_DIFFERS")
        shards = ack.get("_shards")
        _need(type(shards) is dict and type(shards.get("failed")) is int and shards["failed"] == 0 and
              type(shards.get("successful")) is int and shards["successful"] >= 1 and
              type(shards.get("total")) is int and shards["total"] >= shards["successful"],
              "CREATE_PRIMARY_SHARD_ACK_REQUIRED")
        state.update(actual_index=actual_index, create_acknowledged=True, create_acknowledged_at=create_observed)
        policy_metadata.update(actual_index=actual_index, create_acknowledged_at=create_observed)
        _authorize(policy_guard, "READBACK", policy_metadata, None)
        response = _request(transport, "GET", f"/{actual_index}/_doc/{selected_id}", None, max_response_bytes)
        state["readback_status"] = response.status
        _need(response.status == 200, "READBACK_RESPONSE_REQUIRED")
        readback_observed = _observed_now(clock)
        state["readback_response_observed_at"] = readback_observed
        found = decode_json_object(response.body)
        _need(found.get("found") is True and found.get("_index") == actual_index and
              found.get("_id") == selected_id and type(found.get("_source")) is dict,
              "READBACK_DOCUMENT_IDENTITY_DIFFERS")
        for key in ("_version", "_seq_no", "_primary_term"):
            if key in ack or key in found:
                minimum = 0 if key == "_seq_no" else 1
                _need(key in ack and key in found and type(ack[key]) is int and ack[key] >= minimum and
                      same_json_values(ack[key], found[key]), "READBACK_REVISION_DIFFERS")
        state["readback_equal"] = same_json_values(expected, found["_source"])
        _need(state["readback_equal"], "EXACT_STORED_DOCUMENT_DIFFERS")
        returned_original = found["_source"]["event"]["original"].encode("utf-8", errors="strict")
        _need(returned_original == original and hashlib.sha256(returned_original).hexdigest() == raw_ref[7:],
              "READBACK_ORIGINAL_UTF8_DIFFERS")
        _authorize(policy_guard, "VERIFY_READBACK", policy_metadata, returned_original)
        return StoreReceipt(requested_alias, actual_index, selected_id, raw_ref, document_sha, len(document),
                            raw_ref[7:], len(original), create_observed, readback_observed,
                            "STORE_CLIENT_UTC_CLOCK" if clock is None else "CALLER_SUPPLIED_CLOCK_NOT_ATTESTED",
                            endpoint, fragment_metadata_bytes, schema_contract, target_layout)
    except _StoreReject as error:
        raise ECSStoreError(str(error), receipt=state) from None
    except Exception:  # noqa: BLE001 - No server/source/policy/transport content in exceptions.
        raise ECSStoreError("ECS_CREATE_OR_READBACK_FAILED", receipt=state) from None
