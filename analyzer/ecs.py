"""ADR-016 field fragments with explicit source/receiver clock semantics.

This module never observes a clock, opens files, indexes documents or authorizes
raw export. The trusted caller supplies the actual receiver observation and, if
needed, an already reviewed RawArchive.export_event result. Complete schema,
policy, storage and runtime acceptance remain separate gates.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, PrivateAttr, field_validator

from analyzer.investigation import _source_summary
from analyzer.models import NormalizedAlert
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.parsers.host_observation import SourceObservation


class ECSAdapterError(ValueError):
    """Fixed codes; a deliberate metadata receipt contains no original content."""

    def __init__(self, code: str, *, receipt: dict[str, Any] | None = None):
        super().__init__(code)
        self._receipt = deepcopy(receipt or {})

    def metadata_receipt(self) -> dict[str, Any]:
        return deepcopy(self._receipt)


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise ECSAdapterError(code) from None


class IngestMode(StrEnum):
    ONLINE = "ONLINE"
    OFFLINE_REPLAY = "OFFLINE_REPLAY"


class IngestContext(BaseModel):
    """Required caller observation, never a module-generated current timestamp."""
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True,
                              hide_input_in_errors=True, revalidate_instances="always")
    mode: IngestMode
    received_at: datetime

    @field_validator("received_at")
    @classmethod
    def actual_utc_observation(cls, value: datetime) -> datetime:
        _need(isinstance(value, datetime) and value.tzinfo is not None
              and value.utcoffset() == timedelta(0), "EXPLICIT_UTC_RECEIVER_OBSERVATION_REQUIRED")
        return value.astimezone(UTC)

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False):
        values = {"mode": self.mode, "received_at": self.received_at}
        values.update(update or {})
        return type(self).model_validate(deepcopy(values) if deep else values)


class ECSFragment(BaseModel):
    """Raw-bearing wire data is private and excluded from repr/model_dump.

    wire_fields() returns an independent metadata-only copy by default. Raw
    release requires the caller's explicit include_original=True after its
    existing access/policy checks; this flag is not an authorization control.
    """
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    scope: Literal["ECS_FIELD_FRAGMENT_NOT_UNIFIED_EVENT_OR_STORAGE_ACCEPTANCE"] = "ECS_FIELD_FRAGMENT_NOT_UNIFIED_EVENT_OR_STORAGE_ACCEPTANCE"
    runtime_verified: Literal[False] = False
    complete_schema_validated: Literal[False] = False
    _wire: dict[str, Any] = PrivateAttr(default_factory=dict)
    _receipt: dict[str, Any] = PrivateAttr(default_factory=dict)

    @property
    def has_original(self) -> bool:
        return "original" in self._wire.get("event", {})

    def wire_fields(self, *, include_original: bool = False) -> dict[str, Any]:
        _need(type(include_original) is bool, "EXPLICIT_ORIGINAL_EXPORT_CHOICE_REQUIRED")
        result = deepcopy(self._wire)
        if not include_original:
            result.get("event", {}).pop("original", None)
        return result

    def metadata_receipt(self) -> dict[str, Any]:
        return deepcopy(self._receipt)

    def model_copy(self, *, update: dict[str, Any] | None = None, deep: bool = False):
        values = {name: getattr(self, name) for name in type(self).model_fields}
        values.update(update or {})
        result = type(self).model_validate(values)
        result.__pydantic_private__["_wire"] = deepcopy(self._wire)
        result.__pydantic_private__["_receipt"] = deepcopy(self._receipt)
        return result


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _microseconds(delta: timedelta) -> int:
    # Avoid float rounding around the exact +/-600 second acceptance boundary.
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def _source(source: NormalizedAlert | SourceObservation):
    if isinstance(source, NormalizedAlert):
        selected = source.model_copy(deep=True)
        row = _source_summary(selected)
        fields: dict[str, Any] = {"source": {"ip": row.src_ip}, "destination": {"ip": row.dst_ip}}
        if row.src_port is not None:
            fields["source"]["port"] = row.src_port
        if row.dst_port is not None:
            fields["destination"]["port"] = row.dst_port
        if row.protocol is not None:
            fields["network"] = {"transport": row.protocol.lower()}
        if row.rule.sid is not None:
            fields["rule"] = {"id": str(row.rule.sid)}
        return (row.source_timestamp, row.engine.value.lower(), row.id,
                row.data_provenance.value, fields, selected.raw_data, selected.raw_evidence)
    _need(isinstance(source, SourceObservation), "TYPED_SECURITY_SOURCE_REQUIRED")
    # Explicitly revalidate excluded/private fields too; model_dump omits them.
    values = {name: deepcopy(getattr(source, name)) for name in type(source).model_fields}
    observed = SourceObservation.model_validate(values)
    fields = {}
    if observed.source_ip is not None:
        fields["source"] = {"ip": observed.source_ip}
    if observed.destination_ip is not None:
        fields["destination"] = {"ip": observed.destination_ip}
    if observed.rule_id is not None:
        fields["rule"] = {"id": observed.rule_id}
    if observed.action is not None:
        fields["event"] = {"action": observed.action}
    # Arbitrary audit/vendor outcomes are not silently reinterpreted as ECS
    # success/failure, nor are connection counts treated as authentication.
    return (observed.source_timestamp, observed.source_type.value, observed.source_event_id,
            observed.data_provenance.value, fields, observed.raw_data, observed.raw_evidence)


def _created(record: dict[str, Any]) -> datetime | None:
    """Current producer profile: only the explicit source event.created field.

    Other vendor fields require a separate explicit producer mapping; timestamps
    named generated/received/etc. are never guessed to be creation timestamps.
    """
    if "event" not in record:
        return None
    _need(type(record["event"]) is dict, "SOURCE_EVENT_OBJECT_REQUIRED")
    if "created" not in record["event"]:
        return None
    return parse_source_timestamp(record["event"]["created"])


def _reviewed_raw_export(raw_export: Mapping[str, Any] | None, evidence):
    if raw_export is None:
        return None, None
    _need(isinstance(raw_export, Mapping) and len(raw_export) == 3,
          "EXPLICIT_REVIEWED_ARCHIVE_EXPORT_REQUIRED")
    selected = deepcopy(dict(raw_export))
    _need(set(selected) == {"ecs_field_fragment", "retained_evidence_receipt", "scope"}
          and selected["scope"] == "EXPLICIT_RAW_FIELD_EXPORT_NOT_UNIFIED_EVENT_OR_ELK_ACCEPTANCE",
          "EXPLICIT_REVIEWED_ARCHIVE_EXPORT_REQUIRED")
    _need(evidence is not None, "SOURCE_READER_EVIDENCE_REQUIRED_FOR_EXPORT_BINDING")
    evidence.validate_bytes_and_reference()
    fragment, receipt = selected["ecs_field_fragment"], selected["retained_evidence_receipt"]
    _need(type(fragment) is dict and set(fragment) <= {"aegis", "event"}
          and type(fragment.get("aegis")) is dict
          and fragment["aegis"] == {"raw_event_ref": "sha256:" + evidence.sha256},
          "ARCHIVE_EXPORT_DIGEST_DIFFERS")
    _need(type(receipt) is dict and type(receipt.get("run_id")) is str
          and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", receipt["run_id"]) is not None
          and all(type(receipt.get(key)) is str and re.fullmatch(r"[0-9a-f]{64}", receipt[key])
                  for key in ("manifest_sha256", "seal_sha256"))
          and type(receipt.get("observation_id")) is str
          and re.fullmatch(re.escape(receipt["run_id"]) + r":[0-9]{6}", receipt["observation_id"]) is not None,
          "BOUNDED_ARCHIVE_COMMITMENT_REQUIRED")
    retained = receipt.get("retained_artifact")
    _need(type(retained) is dict and retained.get("sha256") == evidence.sha256
          and type(retained.get("byte_length")) is int and retained["byte_length"] == evidence.byte_length,
          "RETAINED_RECORD_COMMITMENT_DIFFERS")
    original = None
    if "event" in fragment:
        _need(type(fragment["event"]) is dict and set(fragment["event"]) == {"original"}
              and type(fragment["event"]["original"]) is str, "EXACT_RAW_EVENT_EXPORT_REQUIRED")
        original = fragment["event"]["original"]
        raw = original.encode("utf-8", errors="strict")
        _need(len(raw) == evidence.byte_length and hashlib.sha256(raw).hexdigest() == evidence.sha256
              and raw == evidence.original.encode("utf-8", errors="strict"), "EXPORTED_ORIGINAL_BYTES_DIFFER")
    safe_receipt = {key: receipt[key] for key in
                    ("run_id", "manifest_sha256", "seal_sha256", "observation_id")}
    safe_receipt["basis"] = "CALLER_SUPPLIED_REVIEWED_EXPORT_NOT_INDEPENDENT_POLICY_ATTESTATION"
    return original, safe_receipt


def build_ecs_fragment(
    source: NormalizedAlert | SourceObservation, context: IngestContext, *,
    raw_export: Mapping[str, Any] | None = None,
) -> ECSFragment:
    """Prepare independent wire fields and clock/evidence metadata only.

    ONLINE uses the caller-observed received_at versus source occurrence with an
    inclusive +/-600 second window. OFFLINE_REPLAY preserves historical time.
    Rejections preserve caller input; this module does not write/drop a DLQ.
    """
    try:
        _need(isinstance(context, IngestContext), "EXPLICIT_INGEST_CONTEXT_REQUIRED")
        checked = IngestContext.model_validate({"mode": context.mode, "received_at": context.received_at})
        occurred, source_type, source_id, provenance, fields, record, evidence = _source(source)
        _need(occurred.tzinfo is not None and occurred.utcoffset() == timedelta(0), "UTC_SOURCE_TIME_REQUIRED")
        _need(type(record) is dict, "SOURCE_RECORD_OBJECT_REQUIRED")
        created = _created(record)
        delta_us = _microseconds(checked.received_at - occurred)
        receipt = {
            "scope": "CLOCK_AND_READER_FIELD_FRAGMENT_NOT_RUNTIME_OR_STORAGE_ACCEPTANCE",
            "mode": checked.mode.value, "received_at": _iso(checked.received_at),
            "receiver_observation_basis": "TRUSTED_CALLER_SUPPLIED_ACTUAL_OBSERVATION_NOT_MEASURED_BY_THIS_MODULE",
            "source_timestamp": _iso(occurred), "source_type": source_type, "source_id": source_id,
            "data_provenance": provenance, "received_minus_source_microseconds": delta_us,
            "online_window_seconds": 600 if checked.mode == IngestMode.ONLINE else None,
            "online_window_status": "WITHIN_BOUND" if checked.mode == IngestMode.ONLINE else "NOT_APPLICABLE_OFFLINE_REPLAY",
            "source_created": _iso(created) if created is not None else None,
            "created_source_field": "event.created" if created is not None else None,
            "source_created_minus_occurred_microseconds": _microseconds(created - occurred) if created is not None else None,
            "drift_comparison_basis": "SOURCE_OCCURRED_VS_EXPLICIT_SOURCE_CREATED_ONLY_NOT_CLOCK_SKEW_OR_LATENCY" if created is not None else "NOT MEASURED_NO_EXPLICIT_SOURCE_CREATED",
            "raw_event_ref": "sha256:" + evidence.sha256 if evidence is not None else None,
            "raw_hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING" if evidence is not None else None,
            "runtime_verified": False, "complete_schema_validated": False,
        }
        if checked.mode == IngestMode.ONLINE and abs(delta_us) > 600_000_000:
            receipt["online_window_status"] = "REJECTED_OUTSIDE_BOUND"
            raise ECSAdapterError("ONLINE_TIME_WINDOW_EXCEEDED", receipt=receipt) from None
        original, archive_receipt = _reviewed_raw_export(raw_export, evidence)
        fields = deepcopy(fields)
        fields["@timestamp"] = _iso(occurred)
        event = fields.setdefault("event", {})
        event["ingested"] = _iso(checked.received_at)
        if created is not None:
            event["created"] = _iso(created)
        if original is not None:
            event["original"] = original
        aegis = {"data_provenance": provenance}
        if evidence is not None:
            aegis["raw_event_ref"] = "sha256:" + evidence.sha256
        if created is not None:
            aegis["time_drift_flag"] = abs(_microseconds(created - occurred)) > 5_000_000
        fields["aegis"] = aegis
        receipt["archive_export_commitment"] = archive_receipt
        receipt["original_present"] = original is not None
        result = ECSFragment()
        result.__pydantic_private__["_wire"] = fields
        result.__pydantic_private__["_receipt"] = receipt
        return result
    except ECSAdapterError:
        raise
    except Exception:  # noqa: BLE001 - Original/context/validation content stays private.
        raise ECSAdapterError("ECS_SOURCE_FRAGMENT_REJECTED") from None
