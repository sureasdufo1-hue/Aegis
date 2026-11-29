"""Bounded, unreviewed reader metadata through the existing 900-second engine.

No source query, persistent store, model, work registration or action occurs.
The received public row and its source-context commitment remain unchanged.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime
from ipaddress import ip_address

from analyzer.detection.correlation_engine import CorrelationEngine, MetadataCorrelationAlert
from analyzer.models import DataProvenance, EngineType
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.parsers.eve_parser import parse_suricata_severity
from dashboard.collection_logs import _safe
from dashboard.received_observations import SCOPE as RECEIVED_SCOPE
from dashboard.received_observations import _digest, project_received
from dashboard.wazuh_reader_profile import SOURCE_FILTER

SCOPE = "CURRENT_READER_CORRELATION_CANDIDATES_ONLY"
MAX_ROWS = 100
EXCLUSION_REASONS = frozenset({"SOURCE_TIMESTAMP_MISSING", "SOURCE_TIMESTAMP_INVALID",
    "SOURCE_TIMESTAMP_IN_FUTURE", "SOURCE_ADDRESS_MISSING", "SOURCE_SID_MISSING", "SOURCE_INPUT_INVALID"})
LIMITATIONS = [
    "같은 완결 reader 조회의 미검토 metadata만 기존 900초 엔진으로 비교한 후보입니다.",
    "원천 발생 시각만 사용합니다. Manager 수신 조회창·현재 시각을 사건 시각으로 대체하지 않습니다.",
    "합성 표식은 SYNTHETIC, 그 밖은 UNKNOWN입니다. 조회·해시·표식 미관찰은 실측 승인이 아닙니다.",
    "단계·파생 심각도는 규칙 분류이며 실제 행위·침해·같은 자산 신원·점수95의 증거가 아닙니다.",
    "진단과 무해 volume은 기존 목록에 남고 공격 단계에서 제외됩니다. 미제공 심각도는 생성하지 않습니다.",
    "명시 선택한 원관측만 기존 업무로 접수할 수 있습니다. 자동 접수·AI·조치·승인·새 인프라는 없습니다.",
]


def _base(status, observed_at, reader_scope_sha256):
    return {"schema_version": 1, "scope": SCOPE, "status": status,
        "observed_at": observed_at, "expires_at": None, "reader_scope_sha256": reader_scope_sha256,
        "window_seconds": 900, "source_time_basis": "SOURCE_EVENT_TIMESTAMP_ONLY",
        "candidates": [], "excluded": [], "model_calls": 0, "actions_created": 0,
        "approval_requests": [], "runtime_verified": False, "limitations": list(LIMITATIONS)}


def empty_current_correlation(status, *, observed_at=None, reader_scope_sha256=None):
    """Fixed non-current projection for missing, failed, expired or reset readers."""
    if status not in {"NOT_VERIFIED", "UNAVAILABLE", "STALE"}:
        raise ValueError("CURRENT_CORRELATION_STATUS_INVALID")
    if observed_at is not None:
        parse_source_timestamp(observed_at)
    if reader_scope_sha256 is not None and not re.fullmatch(r"[a-f0-9]{64}", reader_scope_sha256):
        raise ValueError("CURRENT_CORRELATION_SCOPE_INVALID")
    return _base(status, observed_at, reader_scope_sha256)


def _number(value, low, high):
    if type(value) is str and re.fullmatch(r"[0-9]{1,10}", value):
        value = int(value)
    if type(value) is not int or not low <= value <= high:
        raise ValueError("SOURCE_INPUT_INVALID")
    return value


def _input(row, public, now):
    metadata = row["metadata"]
    if not all(metadata.get(key) == value for key, value in SOURCE_FILTER.items()):
        raise ValueError("SOURCE_INPUT_INVALID")
    # Only these four coordinates are required by the actual window/key/stage
    # algorithm. Optional protocol/revision/ports/category are NOT defaulted or
    # reasons to discard useful metadata; they remain on the existing row.
    stamp = metadata.get("data.timestamp")
    if stamp is None:
        raise ValueError("SOURCE_TIMESTAMP_MISSING")
    try:
        occurred = parse_source_timestamp(stamp)
    except (ValueError, TypeError, OverflowError) as error:
        raise ValueError("SOURCE_TIMESTAMP_INVALID") from error
    if occurred > now:
        raise ValueError("SOURCE_TIMESTAMP_IN_FUTURE")
    src, dst = metadata.get("data.src_ip"), metadata.get("data.dest_ip")
    if src is None or dst is None:
        raise ValueError("SOURCE_ADDRESS_MISSING")
    if not all(type(value) is str and str(ip_address(value)) == value for value in (src, dst)):
        raise ValueError("SOURCE_INPUT_INVALID")
    sid = metadata.get("data.alert.signature_id")
    if sid is None:
        raise ValueError("SOURCE_SID_MISSING")
    sid = _number(sid, 1, 2**32 - 1)
    native_severity = metadata.get("data.alert.severity")
    if native_severity is not None:
        native_severity = _number(native_severity, 1, 4)
    signature = _safe(metadata.get("data.alert.signature"), 2048)
    if signature is not None and signature != signature.strip():
        signature = None
    for key in ("synthetic_marker_present", "unknown_marker_present"):
        if type(row.get(key)) is not bool:
            raise ValueError("SOURCE_INPUT_INVALID")
    provenance = DataProvenance.SYNTHETIC if row["synthetic_marker_present"] else DataProvenance.UNKNOWN
    # Source-filtered Suricata producer is a reader selection, not runtime
    # attestation. GID/MITRE are absent in this projection, never inferred.
    return MetadataCorrelationAlert(id=public["id"], timestamp=occurred,
        engine=EngineType.SURICATA, data_provenance=provenance, signature=signature, sid=sid,
        gid=None, mitre_technique=None,
        severity=None if native_severity is None else parse_suricata_severity(native_severity, signature or ""),
        src_ip=src, dst_ip=dst)


def build_current_correlation(validated_rows, *, received, reader_scope_sha256, now):
    """Project one complete cache receipt; no accumulated cross-query sessions.

    Reader identity belongs to the trusted adapter, never an HTTP parameter.
    Separate engines by provenance and destination; the existing engine retains
    its source-IP key. Rebuilding at each snapshot bounds memory/duplicates and
    cannot revive old candidates after a failed/expired/reconfigured reader.
    """
    observed = received.get("observed_at")
    status = received.get("status")
    if status != "CONNECTED":
        return empty_current_correlation(status if status in {"STALE", "NOT_VERIFIED"} else "UNAVAILABLE",
            observed_at=observed, reader_scope_sha256=reader_scope_sha256)
    unavailable = _base("UNAVAILABLE", observed, reader_scope_sha256)
    try:
        if (type(now) is not datetime or now.tzinfo is None or now.utcoffset() is None or
                received.get("scope") != RECEIVED_SCOPE or not re.fullmatch(r"[a-f0-9]{64}", reader_scope_sha256)):
            return unavailable
        now = now.astimezone(UTC)
        start, expiry = parse_source_timestamp(observed), parse_source_timestamp(received["expires_at"])
        if not start <= now < expiry:
            return _base("STALE", observed, reader_scope_sha256)
        query = received["query"]
        if (type(validated_rows) not in (list, tuple) or not 0 <= len(validated_rows) <= MAX_ROWS or
                query.get("partial") is not False or query.get("returned_count") != len(validated_rows) or
                query.get("total_count") != len(validated_rows)):
            return unavailable
        published = received["rows"]
        if type(published) is not list or len(published) != len(validated_rows):
            return unavailable
        public_by_id = {row["id"]: row for row in published}
        if len(public_by_id) != len(published):
            return unavailable
        inputs, excluded, seen = [], [], set()
        for row in validated_rows:
            public = project_received(row)
            identity = public["id"]
            if identity in seen or public_by_id.get(identity) != public:
                return unavailable
            seen.add(identity)
            try:
                inputs.append(_input(row, public, now))
            except (ValueError, TypeError, KeyError, OverflowError) as error:
                code = str(error) if str(error) in EXCLUSION_REASONS else "SOURCE_INPUT_INVALID"
                excluded.append({"observation_id": identity, "reason_code": code})
        engines, latest = {}, {}
        for alert in sorted(inputs, key=lambda item: (item.timestamp, item.id)):
            partition = (alert.data_provenance, alert.dst_ip)
            engine = engines.setdefault(partition, CorrelationEngine())
            # None replaces a prior candidate when later events expire its
            # contributing stages. A last-success candidate is never restored.
            latest[(alert.data_provenance, alert.src_ip, alert.dst_ip)] = engine.process_metadata(alert)
        candidates = []
        for key, candidate in latest.items():
            if candidate is None:
                continue
            members = sorted(candidate["alerts"], key=lambda item: (item.timestamp, item.id))
            identities = [item.id for item in members]
            first, last = members[0], members[-1]
            start_text, end_text = public_by_id[first.id]["timestamp"], public_by_id[last.id]["timestamp"]
            value = {"data_provenance": key[0].value, "src_ip": key[1], "dst_ip": key[2],
                "source_time_start": start_text, "source_time_end": end_text,
                "stages": candidate["attack_stages"],
                "highest_severity": candidate["highest_severity"].value if candidate["highest_severity"] is not None else None,
                "member_observation_ids": identities, "source_review": "NOT_VERIFIED",
                "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED",
                "activity_status": "SUSPICIOUS_ATTEMPT"}
            basis = {"reader_scope_sha256": reader_scope_sha256, "candidate": value,
                     "member_contexts": [{"id": identity, "sha256": _digest({"scope": RECEIVED_SCOPE,
                         "row": public_by_id[identity]})} for identity in identities]}
            candidates.append({"candidate_id": "corr-" + _digest(basis), **value})
        result = _base("CONNECTED", observed, reader_scope_sha256)
        result.update(expires_at=received["expires_at"], candidates=sorted(candidates, key=lambda item: item["candidate_id"]),
                      excluded=sorted(excluded, key=lambda item: item["observation_id"]))
        return result
    except (ValueError, TypeError, KeyError, OverflowError, AttributeError):
        return unavailable  # Partial feature failure; never reflect row/error text.
