"""Explicit pinned source/packet joins for a caller-reviewed console admission.

The external manifest pin and actual-source review are trusted caller inputs.
Neither a RUNTIME label, a matching hash, nor this verifier authenticates an
upstream source. No network, credential, index, clock, public endpoint or case
registration is created. Only classic Ethernet/IPv4/TCP captures are supported.
Original EVE retention, same-event metadata joins and Manager original fidelity
are distinct claims. This module cannot accept ECS storage or an E2E gate.
"""
from __future__ import annotations

import base64
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
from typing import Any

from analyzer.evidence import RawEventEvidence, decode_json_object
from analyzer.ingestion import _checked_path
from analyzer.models import DataProvenance, classify_data_provenance
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.raw_archive import _same_named_fd
from dashboard.console_live import EventCommitment, event_metadata_sha256
from dashboard.pcap_carver import PcapCarverEngine
from dashboard.wazuh_reader_profile import CORE_FIELDS, SOURCE_FILTER

MAX_ARTIFACT_BYTES = 2 * 1024 * 1024
MAX_RECORDS = 4096
REVIEW_BASIS = "EXPLICIT_REVIEWED_ACTUAL_SOURCE_AND_PAIRED_CAPTURE"
_HASH = re.compile(r"[0-9a-f]{64}")


class SourceAdmissionError(ValueError):
    """Fixed codes only; no raw content, paths or source exception text."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise SourceAdmissionError(code)


def _utc(value: Any) -> datetime:
    _need(type(value) is datetime and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "SOURCE_EXPLICIT_UTC_REQUIRED")
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _encode(value: dict) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8", errors="strict")


@dataclass(frozen=True)
class ArtifactPin:
    relative_path: str
    byte_length: int
    sha256: str

    def __post_init__(self) -> None:
        _need(type(self.relative_path) is str and 0 < len(self.relative_path) <= 256 and
              re.fullmatch(r"[A-Za-z0-9_.\-/]+", self.relative_path) is not None and
              not PurePosixPath(self.relative_path).is_absolute() and
              all(part not in {"", ".", ".."} for part in self.relative_path.split("/")),
              "SOURCE_RELATIVE_ARTIFACT_PATH_REQUIRED")
        _need(type(self.byte_length) is int and 0 < self.byte_length <= MAX_ARTIFACT_BYTES and
              type(self.sha256) is str and _HASH.fullmatch(self.sha256) is not None,
              "SOURCE_BOUNDED_ARTIFACT_PIN_REQUIRED")


@dataclass(frozen=True)
class SourceAdmission:
    commitment: EventCommitment
    _detail: bytes = field(repr=False)

    def detail(self) -> dict[str, Any]:
        """Copy only sanitized metadata; never return EVE, payload or local paths."""
        return decode_json_object(self._detail)


def _identity(observed: os.stat_result) -> tuple:
    return tuple(getattr(observed, name, None) for name in (
        "st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns",
        "st_nlink", "st_uid", "st_gid", "st_birthtime_ns", "st_file_attributes"))


def _read(root: Path, pin: ArtifactPin) -> bytes:
    _need(type(pin) is ArtifactPin, "SOURCE_TYPED_PIN_REQUIRED")
    _need(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts,
          "SOURCE_EXPLICIT_ABSOLUTE_ROOT_REQUIRED")
    # Revalidate trusted dataclasses too; model/object mutation is not authority.
    ArtifactPin(pin.relative_path, pin.byte_length, pin.sha256)
    base = _checked_path(root, "directory")
    path = base.joinpath(*pin.relative_path.split("/"))
    _need(path.is_relative_to(base), "SOURCE_ARTIFACT_OUTSIDE_APPROVED_ROOT")
    _checked_path(path, "file")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        before = os.fstat(stream.fileno())
        _need(stat.S_ISREG(before.st_mode) and before.st_size == pin.byte_length,
              "SOURCE_ARTIFACT_SIZE_DIFFERS")
        raw = stream.read(pin.byte_length + 1)
        after, named = os.fstat(stream.fileno()), path.lstat()
        _need(_identity(before) == _identity(after) and _same_named_fd(after, named) and
              len(raw) == pin.byte_length and _sha(raw) == pin.sha256,
              "SOURCE_ARTIFACT_IDENTITY_OR_BYTES_DIFFER")
    _checked_path(base, "directory")
    _checked_path(path, "file")
    return raw


def _pin(value: Any) -> ArtifactPin:
    _need(type(value) is dict and set(value) == {"relative_path", "byte_length", "sha256"},
          "SOURCE_MANIFEST_ARTIFACT_SHAPE_REQUIRED")
    return ArtifactPin(**value)


def _checksum(raw: bytes) -> int:
    if len(raw) % 2:
        raw += b"\0"
    total = sum(struct.unpack("!" + "H" * (len(raw) // 2), raw))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return (~total) & 0xffff


def _frame(raw: bytes) -> dict[str, Any]:
    _need(len(raw) >= 54 and raw[12:14] == b"\x08\x00", "SOURCE_ETHERNET_IPV4_TCP_ONLY")
    ip = raw[14:]
    ihl = (ip[0] & 15) * 4
    total = int.from_bytes(ip[2:4], "big")
    _need(ip[0] >> 4 == 4 and 20 <= ihl <= total <= len(ip) and
          ip[9] == 6 and (int.from_bytes(ip[6:8], "big") & ~0x4000) == 0,
          "SOURCE_UNFRAGMENTED_IPV4_TCP_REQUIRED")
    _need(_checksum(ip[:ihl]) == 0, "SOURCE_IPV4_CHECKSUM_DIFFERS")
    tcp = ip[ihl:total]
    _need(len(tcp) >= 20 and 20 <= (tcp[12] >> 4) * 4 <= len(tcp), "SOURCE_TCP_HEADER_INVALID")
    pseudo = ip[12:20] + b"\0\x06" + struct.pack("!H", len(tcp))
    _need(_checksum(pseudo + tcp) == 0, "SOURCE_TCP_CHECKSUM_DIFFERS")
    return {"src_ip": str(ipaddress.IPv4Address(ip[12:16])),
            "dst_ip": str(ipaddress.IPv4Address(ip[16:20])),
            "src_port": int.from_bytes(tcp[:2], "big"), "dst_port": int.from_bytes(tcp[2:4], "big"),
            "proto": "TCP", "tcp_flags": tcp[13], "payload_bytes": len(tcp) - (tcp[12] >> 4) * 4}


def _pcap(raw: bytes) -> list[tuple[bytes, datetime, dict[str, Any]]]:
    # Reuse existing whole-container EOF/length validation; ignore its float time.
    _, records = PcapCarverEngine._read_records(raw)
    _need(0 < len(records) <= MAX_RECORDS, "SOURCE_PCAP_RECORD_BOUND")
    endian, precision = {
        b"\xd4\xc3\xb2\xa1": ("<", 1_000_000), b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
        b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
    }[raw[:4]]
    result = []
    for header, frame, _unused_float in records:
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", header)
        _need(captured == original, "SOURCE_TRUNCATED_FRAME_REFUSED")
        # datetime/EVE source supports microseconds: never silently round nanos.
        _need(precision == 1_000_000 or fraction % 1000 == 0, "SOURCE_SUBMICROSECOND_TIME_UNSUPPORTED")
        micros = fraction if precision == 1_000_000 else fraction // 1000
        timestamp = datetime(1970, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds, microseconds=micros)
        result.append((frame, timestamp, _frame(frame)))
    return result


def _integer(value: Any, *, maximum: int = 2**64 - 1) -> int:
    if type(value) is str:
        match = re.fullmatch(r"(0|[1-9][0-9]{0,19})(?:\.0+)?", value)
        _need(match is not None, "SOURCE_EXACT_INTEGER_REQUIRED")
        value = int(match.group(1))
    _need(type(value) is int and 0 <= value <= maximum, "SOURCE_EXACT_INTEGER_REQUIRED")
    return value


def _source_markers(eve: dict) -> None:
    # Absence is not proof. Explicit conflicting/unknown source labels still
    # override a caller's review, as do markers omitted by the narrow SIEM FLS.
    for name in ("data_provenance", "data_origin"):
        if name in eve:
            _need(type(eve[name]) is str and eve[name].upper() == "RUNTIME", "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
    if "provenance" in eve:
        marker = eve["provenance"]
        if type(marker) is str:
            _need(marker.upper() == "RUNTIME", "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
        else:
            _need(type(marker) is dict and bool(marker) and set(marker) <= {"kind", "type"} and
                  all(type(value) is str and value.upper() == "RUNTIME" for value in marker.values()),
                  "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
    for name in ("synthetic", "simulation", "simulated"):
        if name in eve:
            _need(eve[name] is False, "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
    _need(not eve.get("scenario_id") and not eve.get("scenario"), "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
    for name in ("source", "generator"):
        if name in eve:
            _need(type(eve[name]) is str and not any(word in eve[name].lower() for word in ("synthetic", "simulator")),
                  "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")
    _need(classify_data_provenance(eve) != DataProvenance.SYNTHETIC, "SOURCE_NEGATIVE_OR_UNKNOWN_MARKER")


def _same_metadata(eve: dict, row: dict, expected: str, timestamp: datetime) -> dict:
    _need(type(row) is dict and type(expected) is str and _HASH.fullmatch(expected) is not None and
          event_metadata_sha256(row) == expected, "SOURCE_PROJECTED_METADATA_PIN_DIFFERS")
    _need(row.get("synthetic_marker_present") is False and row.get("unknown_marker_present") is False and
          row.get("provenance_status") == "NOT_ADMITTED", "SOURCE_PROJECTED_MARKER_REFUSED")
    metadata = row.get("metadata")
    _need(type(metadata) is dict and set(metadata) <= set(CORE_FIELDS) and
          all(metadata.get(key) == value and type(metadata.get(key)) is str for key, value in SOURCE_FILTER.items()),
          "SOURCE_REVIEWED_WAZUH_SENSOR_IDENTITY_REQUIRED")
    _need(metadata.get("timestamp") == row.get("manager_timestamp") and
          metadata.get("id") == row.get("manager_alert_id") and
          re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", row.get("manager_alert_id", "")) is not None,
          "SOURCE_MANAGER_IDENTITY_DIFFERS")
    parse_source_timestamp(row["manager_timestamp"])
    _need(parse_source_timestamp(metadata.get("data.timestamp")) == timestamp,
          "SOURCE_WAZUH_OCCURRED_TIME_DIFFERS")
    for source, stored in (("src_ip", "data.src_ip"), ("dest_ip", "data.dest_ip"), ("proto", "data.proto")):
        _need(type(metadata.get(stored)) is str and metadata[stored] == eve[source], "SOURCE_WAZUH_COORDINATES_DIFFER")
    for source, stored in (("src_port", "data.src_port"), ("dest_port", "data.dest_port"), ("flow_id", "data.flow_id")):
        _need(_integer(metadata.get(stored)) == eve[source], "SOURCE_WAZUH_COORDINATES_DIFFER")
    for key in ("signature_id", "rev", "severity"):
        _need(_integer(metadata.get("data.alert." + key)) == eve["alert"][key], "SOURCE_WAZUH_SIGNATURE_DIFFERS")
    _need(type(metadata.get("data.alert.signature")) is str and
          metadata["data.alert.signature"] == eve["alert"]["signature"], "SOURCE_WAZUH_SIGNATURE_DIFFERS")
    return metadata


def build_source_admission(*, root: Path, manifest_pin: ArtifactPin, projected_row: dict,
                           expected_metadata_sha256: str, evidence_id: str,
                           observed_at: datetime) -> SourceAdmission:
    """Read externally pinned artifacts and join one event, without publishing it.

    The caller must independently review actual capture/source observations and
    authorize this local root. A manifest assembled by the same untrusted input
    does not establish measured provenance. ONLINE receiver time is observed by
    the caller; OFFLINE_REPLAY remains ineligible for current console admission.
    """
    try:
        observed = _utc(observed_at)
        manifest_raw = _read(root, manifest_pin)
        manifest = decode_json_object(manifest_raw)
        _need(set(manifest) == {"schema_version", "evidence_id", "review_basis", "ingest_mode",
                                "source_received_at", "artifacts"} and
              type(manifest["schema_version"]) is int and manifest["schema_version"] == 1 and
              manifest["evidence_id"] == evidence_id and manifest["review_basis"] == REVIEW_BASIS and
              type(manifest["ingest_mode"]) is str and manifest["ingest_mode"] in {"ONLINE", "OFFLINE_REPLAY"},
              "SOURCE_EXPLICIT_REVIEWED_MANIFEST_REQUIRED")
        received = parse_source_timestamp(manifest["source_received_at"])
        _need(received <= observed, "SOURCE_RECEIVER_OBSERVATION_IN_FUTURE")
        artifacts = manifest["artifacts"]
        _need(type(artifacts) is dict and set(artifacts) == {"eve", "sensor_pcap", "victim_pcap"},
              "SOURCE_EXACT_THREE_ARTIFACTS_REQUIRED")
        pins = {key: _pin(value) for key, value in artifacts.items()}
        _need(len({pin.relative_path for pin in pins.values()} | {manifest_pin.relative_path}) == 4,
              "SOURCE_DISTINCT_ARTIFACT_PATHS_REQUIRED")
        raw = {key: _read(root, pin) for key, pin in pins.items()}
        _need(len(raw["eve"]) <= 64 * 1024 and len(raw["eve"].splitlines(keepends=True)) == 1,
              "SOURCE_ONE_EXACT_EVE_RECORD_REQUIRED")
        evidence = RawEventEvidence.from_bytes(raw["eve"])
        eve = decode_json_object(raw["eve"])
        evidence.assert_record(eve)
        _source_markers(eve)
        _need(eve.get("event_type") == "alert" and eve.get("src_ip") == "10.77.20.20" and
              eve.get("dest_ip") == "10.77.30.20" and eve.get("proto") == "TCP",
              "SOURCE_REVIEWED_LAB_TCP_ALERT_REQUIRED")
        _need(type(eve.get("flow_id")) is int and 0 <= eve["flow_id"] <= 2**64 - 1 and
              all(type(eve.get(key)) is int and 0 <= eve[key] <= 65535 for key in ("src_port", "dest_port")),
              "SOURCE_NATIVE_FLOW_AND_PORTS_REQUIRED")
        alert = eve.get("alert")
        _need(type(alert) is dict and
              all(type(alert.get(key)) is int and 1 <= alert[key] <= 2**32 - 1 for key in ("signature_id", "rev")) and
              type(alert.get("severity")) is int and 1 <= alert["severity"] <= 4 and
              type(alert.get("signature")) is str and 0 < len(alert["signature"]) <= 512,
              "SOURCE_NATIVE_SIGNATURE_REQUIRED")
        timestamp = parse_source_timestamp(eve.get("timestamp"))
        if manifest["ingest_mode"] == "ONLINE":
            _need(abs((received - timestamp).total_seconds()) <= 600, "SOURCE_ONLINE_600_SECOND_BOUND")
        _need(type(eve.get("packet")) is str and 0 < len(eve["packet"]) <= 128 * 1024,
              "SOURCE_EXACT_EVE_PACKET_REQUIRED")
        packet = base64.b64decode(eve["packet"], validate=True)
        packet_metadata = _frame(packet)
        _need(all(packet_metadata[key] == eve[source] for key, source in (
            ("src_ip", "src_ip"), ("dst_ip", "dest_ip"), ("src_port", "src_port"), ("dst_port", "dest_port"),
            ("proto", "proto"))), "SOURCE_EVE_PACKET_COORDINATES_DIFFER")
        captures = {key: _pcap(raw[key]) for key in ("sensor_pcap", "victim_pcap")}
        matches = {key: [(ordinal, time) for ordinal, (frame, time, _) in enumerate(rows, 1) if frame == packet]
                   for key, rows in captures.items()}
        _need(all(len(rows) == 1 for rows in matches.values()), "SOURCE_PACKET_MATCH_MISSING_OR_AMBIGUOUS")
        _need(matches["sensor_pcap"][0][1] == timestamp, "SOURCE_SENSOR_PACKET_TIME_DIFFERS")
        def request_frames(rows):
            return Counter(frame for frame, _time, info in rows if
                           info["src_ip"] == eve["src_ip"] and info["dst_ip"] == eve["dest_ip"] and
                           info["src_port"] == eve["src_port"] and info["dst_port"] == eve["dest_port"])
        sensor, victim = (request_frames(captures[key]) for key in ("sensor_pcap", "victim_pcap"))
        _need(bool(victim) and not (victim - sensor), "SOURCE_VICTIM_REQUEST_FRAMES_NOT_VISIBLE")
        metadata = _same_metadata(eve, projected_row, expected_metadata_sha256, timestamp)
        commitment = EventCommitment(projected_row["index"], projected_row["document_id"],
            expected_metadata_sha256, timestamp, "sha256:" + evidence.sha256, evidence_id,
            manifest_pin.sha256, manifest["ingest_mode"])
        detail = {"evidence_id": evidence_id, "evidence_manifest_sha256": manifest_pin.sha256,
            "raw_event_ref": commitment.raw_event_ref, "original_record_bytes": evidence.byte_length,
            "original_hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING",
            "original_retained_artifact_integrity": "PASS", "same_event_metadata_join": "PASS",
            "source_review_basis": "EXTERNAL_CALLER_PIN_AND_EXPLICIT_ACTUAL_SOURCE_REVIEW_REQUIRED",
            "ingest_mode": manifest["ingest_mode"], "source_timestamp": _iso(timestamp),
            "source_received_at": _iso(received), "admission_observed_at": _iso(observed),
            "online_freshness_basis": "SOURCE_RECEIVER_OBSERVATION_ONLY_NOT_NTP_OR_QUERY_TIME",
            "source": {"src_ip": eve["src_ip"], "dst_ip": eve["dest_ip"], "src_port": eve["src_port"],
                       "dst_port": eve["dest_port"], "protocol": "TCP"},
            "rule": {"sid": alert["signature_id"], "rev": alert["rev"], "signature": alert["signature"]},
            "siem": {"index": commitment.index, "document_id": commitment.document_id,
                     "manager_alert_id": projected_row["manager_alert_id"], "manager_timestamp": metadata["timestamp"]},
            "packet": {"sha256": _sha(packet), "bytes": len(packet), "tcp_flags": packet_metadata["tcp_flags"],
                       "payload_bytes": packet_metadata["payload_bytes"],
                       "scope": "MATCHED_ALERT_PACKET_MAY_BE_ACK_NOT_COMPLETE_REQUEST"},
            "captures": {key: {"sha256": pins[key].sha256, "bytes": pins[key].byte_length,
                "records": len(captures[key]), "matched_record_ordinal": matches[key][0][0],
                "matched_record_timestamp": _iso(matches[key][0][1])} for key in captures},
            "visibility": {"victim_request_frame_count": sum(victim.values()),
                           "sensor_request_frame_count": sum(sensor.values()),
                           "victim_request_frames_visible": "PASS", "clock_synchronization": "NOT VERIFIED"},
            "manager_original_utf8_equal": "NOT VERIFIED", "ecs_event_original_storage": "NOT VERIFIED",
            "verdict": "UNRESOLVED", "investigation_available": False,
            "runtime_verified": False, "global_gates": "BLOCKED"}
        return SourceAdmission(commitment, _encode(detail))
    except Exception:
        raise SourceAdmissionError("SOURCE_ADMISSION_REJECTED") from None
