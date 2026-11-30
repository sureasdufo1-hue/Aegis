"""Finite, cache-only ELK metadata intake into the existing unverified work.

No new source, query, model, work write, verdict or approval is performed here.
Elasticsearch document identity is never substituted for a Manager alert ID.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
from copy import deepcopy
from datetime import UTC, datetime, timedelta

from analyzer.investigation import _md
from dashboard.collection_logs import _safe

SCOPE = "ELK_WAZUH_ALERT_METADATA_ONLY"
IDENTITY = "ELASTICSEARCH_DOCUMENT_AND_SOURCE_RECORD_HASH"
COORDINATE_CONTRACT = "SURICATA_ALERT_COORDINATES_V1"
_PROVENANCE = {"LIVE_MEASURED", "HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED"}
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_INDEX = re.compile(r"\.ds-logs-wazuh\.alert-default-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{6}\Z")
_NATIVE_KEYS = frozenset({"source_scope", "identity_basis", "index", "document_id", "event_id", "source_binding_id",
    "profile_sha256", "source_record_sha256", "source_declared_provenance", "ingest_mode", "timestamp",
    "manager_timestamp", "elk_ingested_at", "manager_alert_id", "agent_id", "agent_name", "manager_name", "rule_id",
    "native_level", "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "sid", "rev", "signature",
    "signature_withheld", "source_review", "counts_as_accepted_alert", "incident_verdict"})


class ElkObservationUnavailable(ValueError):
    def __init__(self):
        super().__init__("ELK_OBSERVATION_UNAVAILABLE")


def _need(condition):
    if not condition:
        raise ElkObservationUnavailable()


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _time(value):
    _need(type(value) is str and 0 < len(value) <= 40)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() == timedelta(0))
    return parsed.astimezone(UTC)


def _now(value):
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0))
    return value.astimezone(UTC)


def _text(value, maximum=128, *, optional=False):
    if value is None and optional:
        return None
    _need(type(value) is str and 0 < len(value) <= maximum and _safe(value, maximum) == value and value == value.strip())
    return value


def _hash(value):
    _need(type(value) is str and _HASH.fullmatch(value) is not None)
    return value


def _address(value):
    if value is None:
        return None
    _need(type(value) is str and str(ipaddress.IPv4Address(value)) == value)
    return value


def _port(value):
    _need(value is None or type(value) is int and 0 <= value <= 65535)
    return value


def validate_elk_native(value):
    """Validate only the explicit ELK branch; old observation hashes stay intact."""
    _need(type(value) is dict and set(value) in (_NATIVE_KEYS, _NATIVE_KEYS | {"detection_coordinates_contract"}) and value.get("source_scope") == SCOPE and
          value.get("identity_basis") == IDENTITY and value.get("source_review") == "NOT_VERIFIED" and
          value.get("counts_as_accepted_alert") is False and value.get("incident_verdict") == "UNRESOLVED")
    _need(type(value.get("index")) is str and _INDEX.fullmatch(value["index"]) is not None)
    _need(_hash(value.get("document_id")) == _hash(value.get("event_id")))
    _hash(value.get("source_record_sha256")); _hash(value.get("profile_sha256"))
    _need(type(value.get("source_binding_id")) is str and
          re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value["source_binding_id"]) is not None)
    _text(value["source_binding_id"])
    _need(value.get("source_declared_provenance") in _PROVENANCE and value.get("ingest_mode") in {"ONLINE", "OFFLINE_REPLAY"})
    _time(value.get("manager_timestamp")); _time(value.get("elk_ingested_at"))
    _need(value.get("manager_alert_id") is None and value.get("signature") is None and value.get("signature_withheld") is False)
    if "detection_coordinates_contract" in value:
        _need(value["detection_coordinates_contract"] == COORDINATE_CONTRACT and
              any(value.get(key) is not None for key in ("timestamp", "sid", "rev")))
        if value.get("timestamp") is not None:
            _time(value["timestamp"])
        for key in ("sid", "rev"):
            _need(value.get(key) is None or type(value[key]) is int and 1 <= value[key] <= 2**32 - 1)
    else:
        _need(all(value.get(key) is None for key in ("timestamp", "sid", "rev")))
    _need(type(value.get("agent_id")) is str and re.fullmatch(r"[0-9]{1,8}", value["agent_id"]) is not None and
          type(value.get("rule_id")) is str and re.fullmatch(r"[0-9]{1,10}", value["rule_id"]) is not None and
          type(value.get("native_level")) is int and 0 <= value["native_level"] <= 16)
    _text(value.get("agent_name"), optional=True); _text(value.get("manager_name"))
    _text(value.get("protocol"), 16, optional=True)
    _address(value.get("src_ip")); _address(value.get("dst_ip"))
    _port(value.get("src_port")); _port(value.get("dst_port"))
    return deepcopy(value)


def _project(row):
    _need(type(row) is dict and row.get("source_review") == "NOT_VERIFIED" and
          row.get("counts_as_accepted_alert") is False and row.get("incident_verdict") == "UNRESOLVED")
    native = {"source_scope": SCOPE, "identity_basis": IDENTITY, "index": row.get("index"),
        "document_id": row.get("id"), "event_id": row.get("event_id"),
        "source_binding_id": row.get("source_binding_id"), "profile_sha256": row.get("profile_sha256"),
        "source_record_sha256": row.get("source_record_sha256"),
        "source_declared_provenance": row.get("provenance"), "ingest_mode": row.get("ingest_mode"),
        "timestamp": None, "manager_timestamp": row.get("timestamp"), "elk_ingested_at": row.get("received_at"),
        "manager_alert_id": None, "agent_id": row.get("agent_id"), "agent_name": row.get("agent_name"),
        "manager_name": row.get("manager_name"), "rule_id": row.get("rule_id"), "native_level": row.get("native_level"),
        "src_ip": row.get("source_ip"), "dst_ip": row.get("destination_ip"),
        "src_port": row.get("source_port"), "dst_port": row.get("destination_port"), "protocol": row.get("protocol"),
        "sid": None, "rev": None, "signature": None, "signature_withheld": False,
        "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    coordinates = row.get("suricata")
    if coordinates is not None:
        _need(type(coordinates) is dict and set(coordinates) == {"contract", "timestamp", "sid", "rev"} and
              coordinates["contract"] == COORDINATE_CONTRACT)
        native.update(detection_coordinates_contract=coordinates["contract"], timestamp=coordinates["timestamp"],
                      sid=coordinates["sid"], rev=coordinates["rev"])
    validate_elk_native(native)
    # Query clocks/profile expiry do not create a different subject on refresh.
    identity = {key: native[key] for key in ("source_scope", "index", "document_id", "event_id",
                "source_binding_id", "profile_sha256", "source_record_sha256", "source_declared_provenance")}
    return {"id": "obs-" + _digest(identity), **native}


class ElkObservationCache:
    """One reader-owned, process-local selection; never persisted or auto-work."""
    def __init__(self):
        self._lock = threading.RLock()
        self._snapshot = None
        self._deadline = None

    def clear(self):
        with self._lock:
            self._snapshot = None
            self._deadline = None

    def publish(self, rows, *, observed_at, review_expires_at):
        with self._lock:
            self._snapshot = None
            self._deadline = None
            current, review = _now(observed_at), _now(review_expires_at)
            _need(type(rows) is list and len(rows) <= 100 and current < review)
            selected, omitted = {}, 0
            for row in rows:
                try:
                    projected = _project(row)
                except (ValueError, TypeError, KeyError, OverflowError):
                    omitted += 1
                    continue
                _need(projected["id"] not in selected)
                selected[projected["id"]] = projected
            self._snapshot = {"schema_version": 1, "scope": SCOPE, "status": "CONNECTED",
                "observed_at": current.isoformat().replace("+00:00", "Z"),
                "expires_at": min(current + timedelta(seconds=60), review).isoformat().replace("+00:00", "Z"),
                "rows": list(selected.values()), "omitted_unbound_rows": omitted,
                "model_calls": 0, "actions_created": 0}
            self._deadline = time.monotonic() + min(60, (review - current).total_seconds())
            return deepcopy(self._snapshot)

    def context(self, subject_id, *, now):
        with self._lock:
            current = _now(now)
            snapshot = self._snapshot
            _need(snapshot is not None and type(subject_id) is str and re.fullmatch(r"obs-[a-f0-9]{64}", subject_id))
            if (not _time(snapshot["observed_at"]) <= current < _time(snapshot["expires_at"]) or
                    self._deadline is None or time.monotonic() >= self._deadline):
                self._snapshot = None
                self._deadline = None
                raise ElkObservationUnavailable()
            selected = [row for row in snapshot["rows"] if row["id"] == subject_id]
            _need(len(selected) == 1)
            row = selected[0]
            native = validate_elk_native({key: value for key, value in row.items() if key != "id"})
            return {"subject_type": "observation", "subject_id": subject_id, "origin": "unverified",
                "source_origin": "NOT_VERIFIED", "title": "ELK 선택 수신 조사 · Wazuh 규칙 " + native["rule_id"],
                "source_context_sha256": _digest({"scope": SCOPE, "row": row}), "evidence_refs": [subject_id],
                "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                    "incident_verdict": "UNRESOLVED", "observed_at_utc": snapshot["observed_at"], "observation": native},
                "signals": [], "observed_at": native["timestamp"]}


def append_elk_observation_markdown(markdown, work):
    context = work["context"]
    native = context.get("native_facts", {}).get("observation", {})
    if native.get("source_scope") != SCOPE:
        return markdown
    validate_elk_native(native)
    lines = [markdown.rstrip(), "", "## ELK 선택 수신 자료의 범위", "",
        "Elasticsearch metadata 사본입니다. Wazuh Indexer 문서·원 사건·실측 승인·현재 침해 판정으로 승격하지 않습니다.",
        "- Manager 경보 기록 시각: " + _md(native["manager_timestamp"]),
        "- ELK 수신 시각: " + _md(native["elk_ingested_at"]),
        "- 접수 조회 시각: " + _md(context["native_facts"]["observed_at_utc"]),
        "- 선언 출처: " + _md(native["source_declared_provenance"]),
        "- backing index / 문서 ID: " + _md(native["index"] + " / " + native["document_id"]),
        "- 원 레코드 SHA-256: " + native["source_record_sha256"],
        "- source binding: " + _md(native["source_binding_id"]),
        *( ["- EVE 원천 기록 시각: " + _md(native["timestamp"] or "미제공"),
             "- 원천 탐지 SID/rev: " + _md(str(native["sid"]) if native["sid"] is not None else "미제공") + " / " +
             _md(str(native["rev"]) if native["rev"] is not None else "미제공"),
             "- 좌표는 선택 metadata이며 원 패킷·현재 신원·실측 승인을 인증하지 않습니다.",
             "- Manager alert ID·원문·서명·PCAP: 미제공"] if "detection_coordinates_contract" in native else
           ["- 실제 네트워크 발생시각·Manager alert ID·원문·탐지 SID/rev·서명·PCAP: 미제공"]),
        "- 원천 검토·침해: NOT_VERIFIED / UNRESOLVED. AI 검토·조치 승인·실제 조치를 생성하지 않았습니다.", ""]
    return "\n".join(lines) + "\n"
