"""Safe, unreviewed metadata selected by the existing bounded Wazuh reader.

Native identifiers deduplicate observations; neither these hashes nor a query
response attest source provenance, compromise, evidence acceptance or approval.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime

from analyzer.parsers.coordinates import parse_source_timestamp
from dashboard.collection_logs import _safe

SCOPE = "CURRENT_UNREVIEWED_METADATA_ONLY"


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def project_received(row):
    """Input is already validated by validate_search_response, never HTTP facts."""
    metadata = row["metadata"]
    identity = {key: row[key] for key in ("index", "document_id", "manager_alert_id")}
    for value in identity.values():
        if (type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value) or
                _safe(value, 128) != value):
            raise ValueError("RECEIVED_IDENTITY_NOT_PUBLIC_SAFE")
    original_signature = metadata.get("data.alert.signature", metadata.get("rule.description"))
    signature = _safe(original_signature, 2048)
    if signature is not None and signature != signature.strip():
        signature = None
    return {"id": "obs-" + _digest(identity), **identity,
            "timestamp": metadata.get("data.timestamp"), "manager_timestamp": row["manager_timestamp"],
            "agent_id": metadata["agent.id"], "agent_name": metadata["agent.name"],
            "rule_id": metadata["rule.id"], "native_level": metadata["rule.level"],
            "signature": signature, "signature_withheld": original_signature is not None and signature is None,
            "sid": metadata.get("data.alert.signature_id"), "rev": metadata.get("data.alert.rev"),
            "src_ip": metadata.get("data.src_ip"), "dst_ip": metadata.get("data.dest_ip"),
            "src_port": metadata.get("data.src_port"), "dst_port": metadata.get("data.dest_port"),
            "protocol": metadata.get("data.proto"), "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False,
            "synthetic_marker_present": row["synthetic_marker_present"],
            "unknown_marker_present": row["unknown_marker_present"]}


def received_snapshot(*, status, rows=(), query=None, observed_at=None, expires_at=None):
    connected = status == "QUERY_CONNECTED"
    public_status = {"QUERY_CONNECTED": "CONNECTED", "QUERY_FAILED": "UNAVAILABLE",
                     "STALE": "STALE", "NOT_VERIFIED": "NOT_VERIFIED"}[status]
    return {"schema_version": 1, "scope": SCOPE, "status": public_status,
            "query": ({"start": query["start"], "end": query["end"],
                       "limit": query["limit"], "returned_count": query["returned_count"],
                       "total_count": query["total"], "partial": False} if connected else None),
            "observed_at": observed_at, "expires_at": expires_at if connected else None,
            "rows": list(rows) if connected else [],
            "limitations": ["수신 기록은 원천 미검토 metadata이며 실측 승인 경보·사건·침해 집계가 아닙니다.",
                            "같은 Manager 수신 시각 조회창의 Sensor Suricata alert만 표시합니다. 모든 서비스 로그가 아닙니다.",
                            "표시 건수는 이 정확한 조회 범위뿐입니다. 불완전·한도 초과 응답은 표시하지 않습니다.",
                            "합성 표식의 미관찰은 실측 증명이 아닙니다. 원문·payload와 조치 권한을 제공하지 않습니다."]}


def observation_context(received, subject_id, *, now=None):
    """Cache-only source callback. Freshness/reader-review bounds must hold now."""
    if (not re.fullmatch(r"obs-[a-f0-9]{64}", subject_id) or
            received.get("scope") != SCOPE or received.get("status") != "CONNECTED"):
        raise ValueError("RECEIVED_OBSERVATION_UNAVAILABLE")
    now = datetime.now(UTC) if now is None else now
    observed = parse_source_timestamp(received["observed_at"])
    expires = parse_source_timestamp(received["expires_at"])
    if not observed <= now < expires:
        raise ValueError("RECEIVED_OBSERVATION_EXPIRED")
    selected = [row for row in received["rows"] if row["id"] == subject_id]
    if len(selected) != 1:
        raise ValueError("RECEIVED_OBSERVATION_NOT_FOUND")
    row = selected[0]
    if row["source_review"] != "NOT_VERIFIED" or row["counts_as_accepted_alert"] is not False:
        raise ValueError("RECEIVED_OBSERVATION_BOUNDARY_INVALID")
    # Only source identity and projected facts bind duplicate work. A later read
    # of the same event must not create a new task merely because its clock moved.
    digest = _digest({"scope": SCOPE, "row": row})
    native = {key: value for key, value in row.items() if key != "id"}
    if type(native.get("signature")) is str and len(native["signature"]) > 2048:
        native.update(signature=None, signature_withheld=True)
    return {"subject_type": "observation", "subject_id": subject_id,
            "origin": "unverified", "source_origin": "NOT_VERIFIED",
            "title": "수신 관측 조사 · 규칙 " + row["rule_id"],
            "source_context_sha256": digest, "evidence_refs": [subject_id],
            "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                             "observed_at_utc": received["observed_at"], "observation": native,
                             "incident_verdict": "UNRESOLVED"},
            "signals": [], "observed_at": row["timestamp"] or row["manager_timestamp"]}
