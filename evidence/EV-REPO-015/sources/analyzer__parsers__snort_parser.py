import copy
import uuid
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzer.evidence import RawEventEvidence
from analyzer.models import (
    DataProvenance,
    EngineType,
    EventType,
    NormalizedAlert,
    Severity,
    classify_data_provenance,
)
from analyzer.parsers.raw_json import ErrorHandler, RawJSONError, report_error, stream_raw_json


def parse_snort_severity(msg: str) -> Severity:
    msg_upper = msg.upper()
    if any(k in msg_upper for k in ["CRITICAL", "RCE", "LOG4J", "REVERSE SHELL", "ROOT"]):
        return Severity.CRITICAL
    if any(k in msg_upper for k in ["SQL INJECTION", "EXPLOIT", "BRUTE", "HIGH"]):
        return Severity.HIGH
    if any(k in msg_upper for k in ["XSS", "TRAVERSAL", "SCAN", "MEDIUM"]):
        return Severity.MEDIUM
    if any(k in msg_upper for k in ["INFO", "PING"]):
        return Severity.INFO
    return Severity.MEDIUM


def parse_snort_record(record: dict[str, Any], *, source_path: str | None = None,
                       raw_evidence: RawEventEvidence | None = None) -> NormalizedAlert | None:
    if raw_evidence is not None:
        raw_evidence.assert_record(record)
        if source_path is not None and source_path != raw_evidence.source_path:
            raise ValueError("SOURCE_PATH_AND_EVIDENCE_DIFFER")
        source_path = raw_evidence.source_path
    # Timestamp parsing
    ts_raw = record.get("timestamp")
    try:
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00")) if ts_raw else datetime.now(UTC)
    except Exception:
        ts = datetime.now(UTC)

    msg = record.get("msg", "Unknown Snort Alert")
    sid = record.get("sid", 0)
    rev = record.get("rev", 1)
    gid = record.get("gid", 1)
    category = record.get("class", "Generic Security Event")

    src_ip = record.get("src_addr", "0.0.0.0")
    src_port = record.get("src_port")
    dst_ip = record.get("dst_addr", "0.0.0.0")
    dst_port = record.get("dst_port")
    proto = record.get("proto", "TCP")

    return NormalizedAlert(
        id=str(uuid.uuid4()),
        timestamp=ts,
        engine=EngineType.SNORT,
        event_type=EventType.ALERT,
        data_provenance=classify_data_provenance(record),
        source_path=source_path,
        signature=msg,
        sid=sid,
        rev=rev,
        gid=gid,
        category=category,
        severity=parse_snort_severity(msg),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        protocol=proto,
        raw_data=copy.deepcopy(record),
        raw_evidence=raw_evidence,
    )


def stream_snort_log(file_path: Path | str, *, on_error: ErrorHandler | None = None) -> Generator[NormalizedAlert, None, None]:
    path = Path(file_path)
    for raw in stream_raw_json(path, on_error=on_error):
        try:
            alert = parse_snort_record(raw.data, raw_evidence=raw.evidence)
        except (ValueError, TypeError, AttributeError) as error:
            report_error(RawJSONError(str(path), raw.evidence.byte_offset or 0,
                                      raw.evidence.byte_length, raw.evidence.sha256,
                                      "NORMALIZATION_" + type(error).__name__,
                                      raw.evidence.original.encode("utf-8")), on_error)
            continue
        if alert:
            if "synthetic" in (part.lower() for part in path.parts):
                alert.data_provenance = DataProvenance.SYNTHETIC
            yield alert
