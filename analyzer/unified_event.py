"""Approved ADR-017-A common event contract; pure, optional, no runtime I/O.

Source-derived fragments are composed only with explicit caller additions. This
module generates no identifiers, clocks, addresses, scores or outcomes. Raw
original export is explicit and is NOT authorization: the archive/policy caller
must still bind the manifest, enforce classification and validate destination.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
import hashlib
import ipaddress
import json
import re
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, field_validator, model_validator

from analyzer.evidence import decode_json_object, same_json_values
from analyzer.parsers.coordinates import parse_source_timestamp

UNIFIED_EVENT_CONTRACT = "ADR-017-A"
MAX_UNIFIED_EVENT_BYTES = 2 * 1024 * 1024
MAX_ORIGINAL_BYTES = 1024 * 1024
DOMAINS = (
    "NETWORK", "HOST_ENDPOINT", "AI_SECURITY", "IDENTITY", "APPLICATION",
    "CLOUD", "DATA_SECURITY", "ORCHESTRATION",
)
EventDomain = Literal[
    "NETWORK", "HOST_ENDPOINT", "AI_SECURITY", "IDENTITY", "APPLICATION",
    "CLOUD", "DATA_SECURITY", "ORCHESTRATION",
]


class UnifiedEventError(ValueError):
    """Fixed error code only; never retains a raw document or validation input."""


def _need(condition: bool, code: str = "UNIFIED_EVENT_INVALID") -> None:
    if not condition:
        raise UnifiedEventError(code) from None


def _encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8", errors="strict")


def _snapshot(value: Any) -> Any:
    """Internal complete values, including excluded raw; never log or publish."""
    if isinstance(value, _StrictFrozen):
        return {
            spec.alias or name: _snapshot(getattr(value, name))
            for name, spec in type(value).model_fields.items()
            if getattr(value, name) is not None
        }
    if type(value) in (tuple, list):
        return [_snapshot(item) for item in value]
    if type(value) is dict:
        return {key: _snapshot(item) for key, item in value.items()}
    return deepcopy(value)


class _StrictFrozen(BaseModel):
    model_config = ConfigDict(
        frozen=True, extra="forbid", strict=True, hide_input_in_errors=True,
        revalidate_instances="always", populate_by_name=False, allow_inf_nan=False,
    )

    def __init__(self, **data: Any):
        try:
            super().__init__(**data)
        except Exception:
            raise UnifiedEventError("UNIFIED_EVENT_INVALID") from None

    @classmethod
    def model_validate(cls, obj: Any, *args: Any, **kwargs: Any):
        try:
            _need(not args and set(kwargs) <= {"strict", "context", "from_attributes"})
            _need(kwargs.get("strict") is not False and kwargs.get("context") is None
                  and kwargs.get("from_attributes") in (None, False))
            return super().model_validate(_snapshot(obj) if isinstance(obj, _StrictFrozen) else obj,
                                          strict=True, from_attributes=False)
        except Exception:
            raise UnifiedEventError("UNIFIED_EVENT_INVALID") from None

    @classmethod
    def model_validate_json(cls, json_data: Any, *args: Any, **kwargs: Any):
        try:
            raw = json_data.encode("utf-8", errors="strict") if type(json_data) is str else json_data
            _need(type(raw) is bytes and 0 < len(raw) <= MAX_UNIFIED_EVENT_BYTES)
            return cls.model_validate(decode_json_object(raw), *args, **kwargs)
        except Exception:
            raise UnifiedEventError("UNIFIED_EVENT_INVALID") from None

    @classmethod
    def model_construct(cls, _fields_set: Any = None, **values: Any):
        raise UnifiedEventError("UNVALIDATED_UNIFIED_CONSTRUCTION_FORBIDDEN") from None

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False):
        try:
            _need(update is None or type(update) is dict)
            values = _snapshot(self)
            for key, value in (update or {}).items():
                spec = type(self).model_fields.get(key)
                values[(spec.alias or key) if spec is not None else key] = _snapshot(value)
            return type(self).model_validate(values)
        except Exception:
            raise UnifiedEventError("UNIFIED_EVENT_COPY_REJECTED") from None


def _text(value: str, limit: int = 256) -> str:
    _need(type(value) is str and 0 < len(value) <= limit and value == value.strip()
          and not any(ord(char) < 32 or ord(char) == 127 for char in value))
    return value


def _uuid4(value: str) -> str:
    _need(type(value) is str)
    parsed = UUID(value)
    _need(parsed.version == 4 and str(parsed) == value)
    return value


def _utc(value: str) -> str:
    _need(type(value) is str and len(value) <= 40)
    parsed = parse_source_timestamp(value)
    # Parsing does not authorize inventing a source timezone. The full wire
    # contract receives UTC already converted by its reviewed source adapter.
    _need(value.endswith("Z") or value.endswith("+00:00"))
    _need(parsed.utcoffset() == timedelta(0))
    return value


class ECSVersion(_StrictFrozen):
    version: Literal["8.11.0"]


class ECSEvent(_StrictFrozen):
    id: StrictStr = Field(min_length=1, max_length=128)
    domain: EventDomain
    category: tuple[StrictStr, ...]
    type: StrictStr = Field(min_length=1, max_length=128)
    action: StrictStr = Field(min_length=1, max_length=128)
    kind: Literal["alert", "event", "metric", "state", "pipeline_error", "enrichment", "asset", "signal"]
    severity: StrictInt = Field(ge=1, le=10)
    risk_score: StrictInt = Field(ge=0, le=100)
    outcome: Literal["success", "failure", "unknown"]
    ingested: StrictStr
    created: StrictStr | None = None
    original: StrictStr = Field(exclude=True, repr=False)

    @field_validator("id", "type", "action")
    @classmethod
    def explicit_text(cls, value: str) -> str:
        return _text(value, 128)

    @field_validator("category", mode="before")
    @classmethod
    def explicit_array(cls, value: Any):
        _need(type(value) is list and 0 < len(value) <= 32)
        _need(all(type(item) is str and _text(item, 64) == item for item in value))
        _need(len(set(value)) == len(value))
        return tuple(value)

    @field_validator("ingested", "created")
    @classmethod
    def explicit_utc(cls, value: str | None):
        return None if value is None else _utc(value)

    @field_validator("original")
    @classmethod
    def bounded_original(cls, value: str):
        raw = value.encode("utf-8", errors="strict")
        _need(0 < len(raw) <= MAX_ORIGINAL_BYTES)
        return value


class Endpoint(_StrictFrozen):
    ip: StrictStr
    port: StrictInt | None = Field(default=None, ge=0, le=65535)

    @field_validator("ip")
    @classmethod
    def real_address_shape(cls, value: str):
        _need(type(value) is str and "%" not in value and len(value) <= 45)
        ipaddress.ip_address(value)
        return value


class Network(_StrictFrozen):
    transport: Literal["tcp", "udp", "icmp", "icmpv6", "sctp"]


class Rule(_StrictFrozen):
    id: StrictStr
    name: StrictStr

    @field_validator("id", "name")
    @classmethod
    def explicit_text(cls, value: str):
        return _text(value)


class Host(_StrictFrozen):
    name: StrictStr

    @field_validator("name")
    @classmethod
    def explicit_text(cls, value: str):
        return _text(value)


class User(_StrictFrozen):
    id: StrictStr

    @field_validator("id")
    @classmethod
    def explicit_text(cls, value: str):
        return _text(value)


class Technique(_StrictFrozen):
    id: StrictStr

    @field_validator("id")
    @classmethod
    def explicit_text(cls, value: str):
        return _text(value, 64)


class Threat(_StrictFrozen):
    framework: StrictStr
    technique: Technique

    @field_validator("framework")
    @classmethod
    def explicit_text(cls, value: str):
        return _text(value, 64)


class Aegis(_StrictFrozen):
    trace_id: StrictStr
    confidence: StrictFloat = Field(ge=0.0, le=1.0)
    raw_event_ref: StrictStr = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    data_provenance: Literal["UNKNOWN", "SYNTHETIC", "RUNTIME"]
    time_drift_flag: StrictBool | None = None

    @field_validator("trace_id")
    @classmethod
    def explicit_uuid4(cls, value: str):
        return _uuid4(value)

    @field_validator("confidence", mode="before")
    @classmethod
    def explicit_float(cls, value: Any):
        _need(type(value) is float)
        return value


class UnifiedSecurityEvent(_StrictFrozen):
    timestamp: StrictStr = Field(alias="@timestamp")
    ecs: ECSVersion
    event: ECSEvent
    aegis: Aegis
    rule: Rule
    source: Endpoint | None = None
    destination: Endpoint | None = None
    network: Network | None = None
    host: Host | None = None
    user: User | None = None
    threat: Threat | None = None

    @field_validator("timestamp")
    @classmethod
    def source_utc(cls, value: str):
        return _utc(value)

    @model_validator(mode="after")
    def source_commitments(self):
        raw = self.event.original.encode("utf-8", errors="strict")
        _need(self.aegis.raw_event_ref == "sha256:" + hashlib.sha256(raw).hexdigest())
        if self.aegis.time_drift_flag is not None:
            _need(self.event.created is not None)
            delta = parse_source_timestamp(self.event.created) - parse_source_timestamp(self.timestamp)
            _need(self.aegis.time_drift_flag is (abs(delta) > timedelta(seconds=5)))
        return self

    def wire_fields(self, *, include_original: bool = False) -> dict[str, Any]:
        """Independent revalidated values; raw opt-in does not grant access."""
        _need(type(include_original) is bool, "EXPLICIT_ORIGINAL_EXPORT_CHOICE_REQUIRED")
        checked = type(self).model_validate(_snapshot(self))
        wire = _snapshot(checked)
        if not include_original:
            wire["event"].pop("original", None)
        return wire

    def metadata_receipt(self) -> dict[str, Any]:
        checked = type(self).model_validate(_snapshot(self))
        raw = checked.event.original.encode("utf-8", errors="strict")
        return {
            "schema_contract": UNIFIED_EVENT_CONTRACT,
            "scope": "COMMON_EVENT_CONTRACT_AND_RAW_HASH_ONLY",
            "complete_schema_validated": True,
            "runtime_verified": False,
            "archive_manifest_verified_by_schema": False,
            "source_mapping_authority_verified_by_schema": False,
            "online_window_verified_by_schema": False,
            "raw_event_ref": checked.aegis.raw_event_ref,
            "original_bytes": len(raw), "original_sha256": hashlib.sha256(raw).hexdigest(),
            "mapping_sha256": unified_event_mapping_sha256(),
        }


def validate_unified_event_bytes(document: bytes) -> UnifiedSecurityEvent:
    try:
        _need(type(document) is bytes and 0 < len(document) <= MAX_UNIFIED_EVENT_BYTES)
        return UnifiedSecurityEvent.model_validate(decode_json_object(document))
    except Exception:
        raise UnifiedEventError("UNIFIED_EVENT_DOCUMENT_REJECTED") from None


def _merge(base: dict[str, Any], additions: dict[str, Any], path: tuple[str, ...] = ()) -> dict[str, Any]:
    result = deepcopy(base)
    for key, value in additions.items():
        _need(type(key) is str, "UNIFIED_ADDITIONS_REJECTED")
        here = path + (key,)
        _need(here != ("event", "original"), "ORIGINAL_MUST_COME_FROM_SOURCE")
        protected = here in {
            ("@timestamp",), ("event", "created"), ("event", "ingested"),
            ("aegis", "raw_event_ref"), ("aegis", "data_provenance"),
            ("aegis", "time_drift_flag"),
        } or here[0] in {"source", "destination", "network"}
        if protected:
            _need(key in result, "MISSING_SOURCE_FIELD_CANNOT_BE_ADDED")
            if type(result[key]) is dict and type(value) is dict:
                result[key] = _merge(result[key], value, here)
            else:
                _need(same_json_values(result[key], value), "SOURCE_FIELD_OVERRIDE_FORBIDDEN")
            continue
        if key not in result:
            # Scan new objects too: raw original cannot enter via a new event.
            result[key] = _merge({}, value, here) if type(value) is dict else deepcopy(value)
        elif type(result[key]) is dict and type(value) is dict:
            result[key] = _merge(result[key], value, here)
        else:
            _need(same_json_values(result[key], value), "SOURCE_FIELD_OVERRIDE_FORBIDDEN")
    return result


def compose_unified_event(base_fields: dict[str, Any], additions: dict[str, Any]) -> UnifiedSecurityEvent:
    """No source overwrite, no raw injection, no automatically filled fields."""
    try:
        _need(type(base_fields) is dict and type(additions) is dict)
        _need(type(base_fields.get("event")) is dict and type(base_fields["event"].get("original")) is str,
              "SOURCE_ORIGINAL_REQUIRED")
        # Serializing/re-reading both inputs rejects non-JSON types and binds
        # strict bool/int/float equality before any Pydantic interpretation.
        base = decode_json_object(_encode(base_fields))
        extra = decode_json_object(_encode(additions))
        _need(same_json_values(base_fields, base) and same_json_values(additions, extra))
        combined = _merge(base, extra)
        return validate_unified_event_bytes(_encode(combined))
    except UnifiedEventError:
        raise
    except Exception:
        raise UnifiedEventError("UNIFIED_EVENT_COMPOSITION_REJECTED") from None


def _object(properties: dict[str, Any]) -> dict[str, Any]:
    return {"dynamic": "strict", "properties": properties}


def unified_event_mapping() -> dict[str, Any]:
    """Fresh common-field mapping; no template/index/alias or product I/O."""
    keyword = {"type": "keyword"}
    endpoint = _object({"ip": {"type": "ip", "ignore_malformed": False},
                        "port": {"type": "long", "coerce": False}})
    mapping = _object({
        "@timestamp": {"type": "date", "format": "strict_date_optional_time", "ignore_malformed": False},
        "ecs": _object({"version": keyword}),
        "event": _object({
            **{key: keyword for key in ("id", "domain", "category", "type", "action", "kind", "outcome")},
            "severity": {"type": "long", "coerce": False},
            "risk_score": {"type": "integer", "coerce": False},
            "created": {"type": "date", "format": "strict_date_optional_time", "ignore_malformed": False},
            "ingested": {"type": "date", "format": "strict_date_optional_time", "ignore_malformed": False},
            "original": {"type": "keyword", "index": False, "doc_values": False},
        }),
        "source": deepcopy(endpoint), "destination": deepcopy(endpoint),
        "network": _object({"transport": keyword}),
        "rule": _object({"id": keyword, "name": keyword}),
        "host": _object({"name": keyword}), "user": _object({"id": keyword}),
        "threat": _object({"framework": keyword, "technique": _object({"id": keyword})}),
        "aegis": _object({
            "trace_id": keyword, "confidence": {"type": "float", "coerce": False},
            "raw_event_ref": keyword, "data_provenance": keyword,
            "time_drift_flag": {"type": "boolean"},
        }),
    })
    mapping["_source"] = {"enabled": True}
    mapping["_meta"] = {"schema_contract": UNIFIED_EVENT_CONTRACT,
                         "ecs_profile": "8.11.0_PROJECT_COMMON_PROFILE"}
    return mapping


def unified_event_mapping_sha256() -> str:
    return hashlib.sha256(_encode(unified_event_mapping())).hexdigest()
