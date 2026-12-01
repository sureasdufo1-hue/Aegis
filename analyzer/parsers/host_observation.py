"""Explicit offline host observations, not ECS documents or runtime acceptance.

Profiles: Wazuh alert JSON, a caller-supplied gateway JSON envelope containing
timestamp/message, and structured audit JSON containing timestamp/action plus
outcome or the existing audit result. Native syslog/PAM/kernel text is not
guessed. Source descriptions, kernel messages, actors and raw evidence stay
private by default. This module neither performs DLP nor authorizes raw export.
"""
from __future__ import annotations

import copy
import os
import re
import stat
from collections.abc import Iterator
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path, PureWindowsPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, field_validator, model_validator

from analyzer.evidence import RawEventEvidence
from analyzer.models import DataProvenance, classify_data_provenance
from analyzer.parsers.coordinates import parse_source_timestamp, required_ip
from analyzer.parsers.raw_json import ErrorHandler, RawJSONError, stream_raw_json


class HostObservationError(ValueError):
    """Fixed error codes; original input must never appear in an exception."""


class HostSourceType(StrEnum):
    WAZUH_ALERT = "wazuh_alert"
    GATEWAY_NFTABLES = "gateway_nftables"
    AUDIT = "audit"


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise HostObservationError(code) from None


class SourceObservation(BaseModel):
    """Source-declared metadata; no invented network coordinates or signatures.

    A runtime provenance declaration is not a measured gate. The timestamp is
    the source value in UTC; no ECS @timestamp meaning is chosen. Frozen fields
    do not make the excluded internal dictionary a filesystem/WORM commitment.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)

    source_type: HostSourceType
    source_timestamp: datetime
    source_event_id: StrictStr | None = Field(default=None, max_length=256)
    data_provenance: DataProvenance = DataProvenance.UNKNOWN
    runtime_verified: Literal[False] = False
    rule_id: StrictStr | None = Field(default=None, max_length=64)
    rule_level: StrictInt | None = Field(default=None, ge=0, le=255)
    agent_id: StrictStr | None = Field(default=None, max_length=64)
    decoder_name: StrictStr | None = Field(default=None, max_length=128)
    groups: tuple[StrictStr, ...] = Field(default=(), max_length=64)
    authentication_outcome: Literal["success", "failure"] | None = None
    authentication_basis: Literal["WAZUH_DECLARED_GROUP_ONLY"] | None = None
    action: StrictStr | None = Field(default=None, max_length=256)
    outcome: StrictStr | None = Field(default=None, max_length=128)
    source_ip: StrictStr | None = None
    destination_ip: StrictStr | None = None
    raw_event_ref: StrictStr | None = Field(default=None, pattern=r"^sha256:[0-9a-f]{64}$")
    reference_basis: Literal["READER_INPUT_BYTES_ONLY", "NOT VERIFIED"] = "NOT VERIFIED"
    description: StrictStr | None = Field(default=None, max_length=2048, exclude=True, repr=False)
    message: StrictStr | None = Field(default=None, max_length=16384, exclude=True, repr=False)
    actor: StrictStr | None = Field(default=None, max_length=256, exclude=True, repr=False)
    source_path: StrictStr | None = Field(default=None, max_length=4096, exclude=True, repr=False)
    raw_data: dict[str, Any] = Field(default_factory=dict, exclude=True, repr=False)
    raw_evidence: RawEventEvidence | None = Field(default=None, exclude=True, repr=False)

    @field_validator("source_timestamp")
    @classmethod
    def utc_source_time(cls, value: datetime) -> datetime:
        _need(value.tzinfo is not None and value.utcoffset() == timedelta(0),
              "UTC_SOURCE_TIMESTAMP_REQUIRED")
        return value

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def literal_ip(cls, value: str | None) -> str | None:
        return None if value is None else required_ip({"ip": value}, "ip")

    @field_validator("groups")
    @classmethod
    def bounded_groups(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        _need(all(0 < len(value) <= 128 for value in values), "BOUNDED_GROUP_STRINGS_REQUIRED")
        return values

    @model_validator(mode="after")
    def evidence_and_auth_basis(self) -> SourceObservation:
        _need(self.runtime_verified is False, "RUNTIME_ATTESTATION_NOT_PROVIDED")
        if self.source_type == HostSourceType.WAZUH_ALERT:
            _need(bool(self.rule_id) and bool(self.agent_id) and bool(self.description),
                  "EXPLICIT_WAZUH_RULE_AGENT_DESCRIPTION_REQUIRED")
        elif self.source_type == HostSourceType.GATEWAY_NFTABLES:
            _need(bool(self.message), "EXPLICIT_GATEWAY_MESSAGE_REQUIRED")
        else:
            _need(bool(self.action) and bool(self.outcome), "EXPLICIT_AUDIT_ACTION_OUTCOME_REQUIRED")
        evidence = self.raw_evidence
        if evidence is None:
            _need(self.raw_event_ref is None and self.reference_basis == "NOT VERIFIED",
                  "READER_EVIDENCE_REQUIRED_FOR_REFERENCE")
        else:
            evidence.assert_record(self.raw_data)
            _need(evidence.byte_length <= 1024 * 1024 and
                  self.raw_event_ref == "sha256:" + evidence.sha256 and
                  self.source_path == evidence.source_path and
                  self.reference_basis == "READER_INPUT_BYTES_ONLY",
                  "HOST_OBSERVATION_EVIDENCE_DIFFERS")
            # Recompute only the source profile without an evidence envelope.
            # That nested observation has no raw_evidence and does not recurse.
            # Copied normalized fields cannot silently diverge from bound input.
            parser = {HostSourceType.WAZUH_ALERT: parse_wazuh_alert,
                      HostSourceType.GATEWAY_NFTABLES: parse_gateway_observation,
                      HostSourceType.AUDIT: parse_audit_observation}[self.source_type]
            expected = parser(self.raw_data, source_path=self.source_path)
            for name in ("source_timestamp", "source_event_id", "data_provenance", "rule_id",
                         "rule_level", "agent_id", "decoder_name", "groups", "action", "outcome",
                         "source_ip", "destination_ip", "description", "message", "actor"):
                _need(getattr(self, name) == getattr(expected, name),
                      "NORMALIZED_HOST_FIELDS_AND_RAW_DIFFER")
        failed, succeeded = "authentication_failed" in self.groups, "authentication_success" in self.groups
        _need(not (failed and succeeded), "CONFLICTING_AUTHENTICATION_GROUPS")
        expected = "failure" if failed else "success" if succeeded else None
        if self.source_type == HostSourceType.WAZUH_ALERT:
            _need(self.authentication_outcome == expected and
                  self.authentication_basis == ("WAZUH_DECLARED_GROUP_ONLY" if expected else None),
                  "AUTHENTICATION_SOURCE_BASIS_DIFFERS")
        else:
            _need(self.authentication_outcome is None and self.authentication_basis is None,
                  "AUTHENTICATION_OUTCOME_NOT_OBSERVED")
        return self

    def model_copy(self, *, update: dict[str, Any] | None = None,
                   deep: bool = False) -> SourceObservation:
        # Normal Pydantic trusted updates bypass validation; do not use that
        # shortcut for evidence bindings, classification or source coordinates.
        values = {name: getattr(self, name) for name in type(self).model_fields}
        if deep:
            values = copy.deepcopy(values)
        values.update(update or {})
        return type(self).model_validate(values)


def _text(value: Any, *, limit: int, required: bool = False) -> str | None:
    if value is None and not required:
        return None
    _need(type(value) is str and bool(value.strip()) and len(value) <= limit and "\x00" not in value,
          "BOUNDED_EXPLICIT_TEXT_REQUIRED")
    return value


def _object(value: Any) -> dict[str, Any]:
    _need(type(value) is dict, "SOURCE_OBJECT_REQUIRED")
    return value


def _base(record: dict[str, Any], source_type: HostSourceType, source_path: str | None,
          raw_evidence: RawEventEvidence | None) -> dict[str, Any]:
    _object(record)
    _need(len(record) <= 128, "SOURCE_FIELD_COUNT_BOUND")
    if raw_evidence is not None:
        _need(isinstance(raw_evidence, RawEventEvidence), "RAW_READER_EVIDENCE_REQUIRED")
        raw_evidence.assert_record(record)
        _need(raw_evidence.byte_length <= 1024 * 1024, "SOURCE_RECORD_BYTE_BOUND")
        _need(source_path is None or source_path == raw_evidence.source_path,
              "SOURCE_PATH_AND_EVIDENCE_DIFFER")
        source_path = raw_evidence.source_path
    return {
        "source_type": source_type,
        "source_timestamp": parse_source_timestamp(record.get("timestamp")),
        "source_event_id": _text(record.get("id"), limit=256),
        "data_provenance": classify_data_provenance(record),
        "source_path": _text(source_path, limit=4096),
        "raw_evidence": raw_evidence,
        "raw_data": copy.deepcopy(record) if raw_evidence is not None else {},
        "raw_event_ref": "sha256:" + raw_evidence.sha256 if raw_evidence else None,
        "reference_basis": "READER_INPUT_BYTES_ONLY" if raw_evidence else "NOT VERIFIED",
    }


def _optional_ip(record: dict[str, Any], key: str) -> str | None:
    return None if key not in record else required_ip(record, key)


def parse_wazuh_alert(record: dict[str, Any], *, source_path: str | None = None,
                      raw_evidence: RawEventEvidence | None = None) -> SourceObservation:
    """Preserve Wazuh's declared rule/agent/group values, not auth attempt counts.

    Only exact authentication_failed/authentication_success groups classify the
    declared outcome. Decoder names, description/full_log and SSH connection
    counts never establish a success/failure or attacker identity here.
    """
    try:
        values = _base(record, HostSourceType.WAZUH_ALERT, source_path, raw_evidence)
        rule, agent = _object(record.get("rule")), _object(record.get("agent"))
        groups = rule.get("groups", [])
        _need(type(groups) is list and len(groups) <= 64, "BOUNDED_WAZUH_GROUPS_REQUIRED")
        group_values = tuple(_text(value, limit=128, required=True) for value in groups)
        failed, succeeded = "authentication_failed" in group_values, "authentication_success" in group_values
        _need(not (failed and succeeded), "CONFLICTING_AUTHENTICATION_GROUPS")
        outcome = "failure" if failed else "success" if succeeded else None
        decoder = _object(record["decoder"]) if "decoder" in record else {}
        data = _object(record["data"]) if "data" in record else {}
        level = rule.get("level")
        _need(level is None or type(level) is int and 0 <= level <= 255, "INVALID_WAZUH_LEVEL")
        return SourceObservation(**values,
            rule_id=_text(rule.get("id"), limit=64, required=True), rule_level=level,
            agent_id=_text(agent.get("id"), limit=64, required=True),
            description=_text(rule.get("description"), limit=2048, required=True),
            decoder_name=_text(decoder.get("name"), limit=128), groups=group_values,
            authentication_outcome=outcome,
            authentication_basis="WAZUH_DECLARED_GROUP_ONLY" if outcome else None,
            source_ip=_optional_ip(data, "srcip"), destination_ip=_optional_ip(data, "dstip"))
    except HostObservationError:
        raise
    except Exception:  # noqa: BLE001 - Private source values must not enter tracebacks.
        raise HostObservationError("WAZUH_OBSERVATION_REJECTED") from None


def parse_gateway_observation(record: dict[str, Any], *, source_path: str | None = None,
                              raw_evidence: RawEventEvidence | None = None) -> SourceObservation:
    """Read the explicit JSON envelope, retaining kernel text privately.

    No nftables verdict, action, addresses or packet count is parsed from message.
    Explicit envelope src_ip/dst_ip/action/outcome are source declarations only.
    """
    try:
        values = _base(record, HostSourceType.GATEWAY_NFTABLES, source_path, raw_evidence)
        return SourceObservation(**values,
            message=_text(record.get("message"), limit=16384, required=True),
            action=_text(record.get("action"), limit=256),
            outcome=_text(record.get("outcome"), limit=128),
            source_ip=_optional_ip(record, "src_ip"), destination_ip=_optional_ip(record, "dst_ip"))
    except HostObservationError:
        raise
    except Exception:  # noqa: BLE001
        raise HostObservationError("GATEWAY_OBSERVATION_REJECTED") from None


def parse_audit_observation(record: dict[str, Any], *, source_path: str | None = None,
                            raw_evidence: RawEventEvidence | None = None) -> SourceObservation:
    """Preserve explicit action and outcome/result; never synthesize SUCCESS."""
    try:
        values = _base(record, HostSourceType.AUDIT, source_path, raw_evidence)
        _need("outcome" in record or "result" in record, "EXPLICIT_AUDIT_OUTCOME_REQUIRED")
        if "outcome" in record and "result" in record:
            _need(type(record["outcome"]) is str and record["outcome"] == record["result"],
                  "CONFLICTING_AUDIT_OUTCOMES")
        return SourceObservation(**values,
            action=_text(record.get("action"), limit=256, required=True),
            outcome=_text(record.get("outcome", record.get("result")), limit=128, required=True),
            actor=_text(record.get("actor"), limit=256))
    except HostObservationError:
        raise
    except Exception:  # noqa: BLE001
        raise HostObservationError("AUDIT_OBSERVATION_REJECTED") from None


def _local_source_path(value: Path | str) -> Path:
    # Lexical checks precede lstat. Drive syntax does not prove local volume use.
    _need(isinstance(value, (str, Path)), "EXPLICIT_LOCAL_SOURCE_REQUIRED")
    if os.name == "nt":
        lexical = PureWindowsPath(value)
        _need((not lexical.drive and not lexical.root) or
              (re.fullmatch(r"[A-Za-z]:", lexical.drive) is not None and lexical.root == "\\"),
              "WINDOWS_LOCAL_SOURCE_SYNTAX_REQUIRED")
        components = lexical.parts[1:] if lexical.drive else lexical.parts
        _need(".." not in lexical.parts and not any(":" in part for part in components),
              "WINDOWS_SOURCE_ALIAS_REFUSED")
    path = Path(value)
    _need(".." not in path.parts, "PARENT_SOURCE_SEGMENT_REFUSED")
    absolute = path.absolute()
    for current in (*reversed(absolute.parents), absolute):
        value_stat = current.lstat()
        _need(not stat.S_ISLNK(value_stat.st_mode) and
              not getattr(value_stat, "st_file_attributes", 0) & 0x400,
              "SOURCE_REPARSE_PATH_REFUSED")
        expected = stat.S_ISREG if current == absolute else stat.S_ISDIR
        _need(expected(value_stat.st_mode), "REGULAR_SOURCE_PATH_REQUIRED")
    return path


def stream_host_observations(file_path: Path | str, *, source_type: HostSourceType | str,
                             on_error: ErrorHandler | None = None,
                             max_records: int = 128) -> Iterator[SourceObservation]:
    """Explicit fail-closed JSON-line profile; no live watcher or durable DLQ.

    The bound counts parsed observations, not every scanned byte/CPU unit. Errors
    may follow an already yielded prefix; caller must not call that prefix a
    complete batch. Optional callbacks receive private RawJSONError envelopes.
    Local volume mappings/permissions and policy review remain caller duties.
    Ancestry checks are observations, not a race-free path snapshot.
    """
    try:
        selected = HostSourceType(source_type)
        _need(type(max_records) is int and 0 < max_records <= 4096, "BOUNDED_HOST_RECORDS_REQUIRED")
        _need(on_error is None or callable(on_error), "EXPLICIT_ERROR_HANDLER_REQUIRED")
        path = _local_source_path(file_path)
        parser = {HostSourceType.WAZUH_ALERT: parse_wazuh_alert,
                  HostSourceType.GATEWAY_NFTABLES: parse_gateway_observation,
                  HostSourceType.AUDIT: parse_audit_observation}[selected]

        def reject(error: RawJSONError) -> None:
            if on_error is not None:
                try:
                    on_error(error)
                except Exception:
                    raise HostObservationError("HOST_ERROR_HANDLER_FAILED") from None
            raise HostObservationError("HOST_SOURCE_RECORD_REJECTED") from None

        count = 0
        for raw in stream_raw_json(path, on_error=reject):
            _need(count < max_records, "HOST_OBSERVATION_RECORD_BOUND")
            try:
                observation = parser(raw.data, raw_evidence=raw.evidence)
            except Exception:
                reject(RawJSONError(str(path), raw.evidence.byte_offset or 0,
                                    raw.evidence.byte_length, raw.evidence.sha256,
                                    "HOST_NORMALIZATION_REJECTED"))
            count += 1
            yield observation
    except HostObservationError:
        raise
    except Exception:  # noqa: BLE001
        raise HostObservationError("HOST_SOURCE_STREAM_REJECTED") from None
