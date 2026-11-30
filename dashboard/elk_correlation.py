"""One complete ELK receipt, grouped without promoting its source or verdict.

The existing engine owns stage/window rules. No cross-reader accumulation,
queries, model calls, source acceptance, work writes or response actions.
"""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

from analyzer.detection.correlation_engine import CorrelationEngine, MetadataCorrelationAlert
from analyzer.models import DataProvenance, EngineType
from analyzer.parsers.coordinates import parse_source_timestamp
from dashboard.elk_observations import COORDINATE_CONTRACT, _digest, _project, validate_elk_native
from dashboard.elk_observations import SCOPE as SOURCE_SCOPE

SCOPE = "CURRENT_ELK_OBSERVATION_GROUPS_AND_CORRELATION_CANDIDATES"
EXCLUSIONS = frozenset({"SOURCE_COORDINATES_MISSING", "SOURCE_TIMESTAMP_MISSING",
    "SOURCE_TIMESTAMP_INVALID", "SOURCE_TIMESTAMP_PRECISION_UNSUPPORTED", "SOURCE_TIMESTAMP_OUTSIDE_CURRENT_WINDOW",
    "SOURCE_ADDRESS_MISSING", "SOURCE_SID_MISSING"})
LIMITATIONS = [
    "같은 완결 ELK 조회에서 원천 시각이 조회 당시 최근 900초 안인 관측만 묶습니다.",
    "같은 주소·수집 범위는 같은 사건·현재 자산 신원·침해의 증거가 아닙니다.",
    "관측 묶음과 기존 엔진의 다단계 후보는 별개입니다. UA·진단·무해 volume은 공격 단계로 세지 않습니다.",
    "선언 출처·Agent·Manager·source binding·profile·목적지를 분리합니다. 합성 이외 분석 출처는 UNKNOWN입니다.",
    "Manager/수신 시각·Wazuh level을 발생 시각·원천 심각도로 대체하지 않습니다.",
    "자동 접수·AI·판정·조치·승인이 없습니다. 구성원 원관측만 명시적으로 조사 접수할 수 있습니다.",
    "엔진은 마이크로초를 사용합니다. 9자리 시각의 끝 세 자리가 0일 때만 정확히 변환하며 그 밖은 제외합니다.",
]


def empty_elk_correlation(reason="READER_UNAVAILABLE"):
    return {"schema_version": 1, "scope": SCOPE, "status": "UNAVAILABLE", "reason_code": reason,
        "observed_at": None, "expires_at": None, "snapshot_sha256": None,
        "window_seconds": 900, "source_time_basis": "SOURCE_EVENT_TIMESTAMP_ONLY",
        "activity_groups": [], "candidates": [], "excluded": [], "model_calls": 0,
        "actions_created": 0, "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
        "incident_verdict": "UNRESOLVED", "runtime_verified": False, "limitations": list(LIMITATIONS)}


def _input(row, now):
    if row.get("detection_coordinates_contract") != COORDINATE_CONTRACT:
        raise ValueError("SOURCE_COORDINATES_MISSING")
    if row["timestamp"] is None:
        raise ValueError("SOURCE_TIMESTAMP_MISSING")
    stamp = row["timestamp"]
    padded = re.fullmatch(r"(.+\.[0-9]{6})([0-9]{3})Z", stamp)
    if padded:
        if padded[2] != "000":
            raise ValueError("SOURCE_TIMESTAMP_PRECISION_UNSUPPORTED")
        stamp = padded[1] + "Z"  # Exact removal of zero padding, never rounding.
    try:
        occurred = parse_source_timestamp(stamp)
    except (ValueError, TypeError, OverflowError) as error:
        raise ValueError("SOURCE_TIMESTAMP_INVALID") from error
    if not now - timedelta(seconds=900) <= occurred <= now:
        raise ValueError("SOURCE_TIMESTAMP_OUTSIDE_CURRENT_WINDOW")
    if row["src_ip"] is None or row["dst_ip"] is None:
        raise ValueError("SOURCE_ADDRESS_MISSING")
    if row["sid"] is None:
        raise ValueError("SOURCE_SID_MISSING")
    provenance = DataProvenance.SYNTHETIC if row["source_declared_provenance"] == "SYNTHETIC" else DataProvenance.UNKNOWN
    return MetadataCorrelationAlert(id=row["id"], timestamp=occurred, engine=EngineType.SURICATA,
        data_provenance=provenance, signature=None, sid=row["sid"], gid=None, severity=None,
        src_ip=row["src_ip"], dst_ip=row["dst_ip"], mitre_technique=None)


def build_elk_correlation(result, *, now):
    output = empty_elk_correlation("SNAPSHOT_INVALID")
    try:
        if type(now) is not datetime or now.tzinfo is None or now.utcoffset() != timedelta(0):
            return output
        now = now.astimezone(UTC)
        receipt, events = result["investigation_observations"], result["rows"]
        if (result["status"] != "CONNECTED" or receipt["scope"] != SOURCE_SCOPE or
                receipt["status"] != "CONNECTED" or type(events) is not list or len(events) > 100 or
                type(result["total"]) is not int or result["total"] != len(events) or
                receipt["omitted_unbound_rows"] != 0 or len(receipt["rows"]) != len(events)):
            return empty_elk_correlation("INCOMPLETE_QUERY_OR_BINDING")
        observed = parse_source_timestamp(receipt["observed_at"])
        expiry = parse_source_timestamp(receipt["expires_at"])
        if not observed <= now < expiry:
            return empty_elk_correlation("SNAPSHOT_EXPIRED")
        if result["observed_at_utc"] != receipt["observed_at"]:
            return output
        rows = {_project(event)["id"]: _project(event) for event in events}
        if len(rows) != len(events) or rows != {row["id"]: row for row in receipt["rows"]}:
            return output
        for row in rows.values():
            validate_elk_native({k: v for k, v in row.items() if k != "id"})
        scope_hash = _digest({"scope": SCOPE, "query": result["query"], "rows": receipt["rows"]})
        partitions, excluded = {}, []
        for row in rows.values():
            try:
                alert = _input(row, observed)
            except ValueError as error:
                if str(error) not in EXCLUSIONS:
                    raise
                excluded.append({"observation_id": row["id"], "reason_code": str(error)})
                continue
            key = tuple(row[k] for k in ("source_declared_provenance", "source_binding_id", "profile_sha256",
                "agent_id", "manager_name", "src_ip", "dst_ip"))
            partitions.setdefault(key, []).append(alert)
        groups, candidates = [], []
        for key, inputs in partitions.items():
            members = sorted(inputs, key=lambda item: (item.timestamp, item.id))
            engine, candidate = CorrelationEngine(), None
            for alert in members:
                candidate = engine.process_metadata(alert)
            identifiers = [item.id for item in members]
            group = {"src_ip": key[-2], "dst_ip": key[-1], "source_declared_provenance": key[0],
                "data_provenance": members[0].data_provenance.value, "agent_id": key[3],
                "source_binding_id": key[1], "profile_sha256": key[2], "manager_name": key[4],
                "source_time_start": rows[members[0].id]["timestamp"],
                "source_time_end": rows[members[-1].id]["timestamp"], "member_observation_ids": identifiers,
                "candidate_ids": [], "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                "incident_verdict": "UNRESOLVED"}
            group_id = "elk-group-" + _digest({"snapshot": scope_hash, "group": group})
            if candidate is not None:
                candidate_members = sorted(candidate["alerts"], key=lambda item: (item.timestamp, item.id))
                value = {"group_id": group_id, "src_ip": key[-2], "dst_ip": key[-1],
                    "data_provenance": members[0].data_provenance.value, "stages": candidate["attack_stages"],
                    "highest_severity": None, "source_time_start": rows[candidate_members[0].id]["timestamp"],
                    "source_time_end": rows[candidate_members[-1].id]["timestamp"],
                    "member_observation_ids": [item.id for item in candidate_members],
                    "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                    "incident_verdict": "UNRESOLVED", "activity_status": "SUSPICIOUS_ATTEMPT"}
                identity = "elk-corr-" + _digest({"snapshot": scope_hash, "candidate": value})
                group["candidate_ids"] = [identity]
                candidates.append({"candidate_id": identity, **value})
            groups.append({"group_id": group_id, **group})
        output.update(status="CONNECTED", reason_code=None, observed_at=receipt["observed_at"],
            expires_at=receipt["expires_at"], snapshot_sha256=scope_hash,
            activity_groups=sorted(groups, key=lambda item: item["group_id"]),
            candidates=sorted(candidates, key=lambda item: item["candidate_id"]),
            excluded=sorted(excluded, key=lambda item: item["observation_id"]))
        return output
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
        return output
