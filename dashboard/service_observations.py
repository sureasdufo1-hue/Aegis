"""Cache-only intake of bounded Manager web-access metadata, without Indexer IDs.

The Manager's ID and source identity distinguish observations; they are not
source authentication or raw-event hashes. No source/model/command is invoked.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text

SCOPE = "MANAGER_WEB_ACCESS_METADATA_ONLY"
IDENTITY_BASIS = "MANAGER_EVENT_AND_SOURCE_IDENTITY"
RAW_KEYS = frozenset({"manager_name", "manager_alert_id", "agent_id", "agent_name", "agent_ip", "location",
                      "decoder", "rule_id", "native_level", "http_method", "http_status", "src_ip", "manager_timestamp"})
PUBLIC_KEYS = RAW_KEYS | {"id", "source_scope", "identity_basis", "timestamp", "index", "document_id",
                          "source_review", "counts_as_accepted_alert", "incident_verdict"}
_LIMITATIONS = [
    "Manager alerts.json의 마지막64KiB 안에서 완결된 마지막20행만 선택합니다. 전체 로그·전체 관측창이 아닙니다.",
    "접수 범위는 조회 시각 전15분의 Manager 수신 시각입니다. 원 서비스 발생 시각·PCAP·Indexer 문서 연결은 제공되지 않았습니다.",
    "신원은 Manager event/source metadata 기준이며 원천 실측 승인·현재 자산 신원·침해 판정이 아닙니다.",
]


class ServiceObservationUnavailable(ValueError):
    """Fixed error without raw source values."""


def _need(value):
    if not value:
        raise ServiceObservationUnavailable("SERVICE_OBSERVATION_UNAVAILABLE")


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _utc(value):
    _need(type(value) is str and 0 < len(value) <= 64)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() is not None)
    return parsed.astimezone(UTC)


def _iso(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _address(value, *, optional=False):
    if optional and value is None:
        return None
    _need(type(value) is str)
    return str(IPv4Address(value))


def _project(raw, observed):
    _need(type(raw) is dict and set(raw) == RAW_KEYS)
    _need(raw["manager_name"] == "soc-wazuh-manager" and raw["agent_id"] == "002" and
          raw["agent_name"] == "soc-victim" and raw["location"] == "journald" and
          raw["decoder"] == "soc-lab-python-http" and raw["rule_id"] == "100130" and
          type(raw["native_level"]) is int and raw["native_level"] == 3)
    identity = raw["manager_alert_id"]
    _need(type(identity) is str and re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", identity))
    _need(raw["http_method"] in {"GET", "HEAD"})
    status = raw["http_status"]
    _need(type(status) is int or type(status) is str and re.fullmatch(r"[1-5][0-9]{2}", status))
    _need(100 <= int(status) <= 599)
    stamp = _utc(raw["manager_timestamp"])
    projected = {**raw, "agent_ip": _address(raw["agent_ip"], optional=True), "src_ip": _address(raw["src_ip"]),
                 "manager_timestamp": _iso(stamp), "http_status": int(status)}
    for value in projected.values():
        if type(value) is str:
            clean = bounded_analysis_text(value, max_chars=128)
            _need(clean != WITHHELD_TEXT and not any(ord(char) < 32 for char in clean))
    if not timedelta(0) <= observed - stamp <= timedelta(minutes=15):
        return None
    basis = {key: projected[key] for key in ("manager_name", "manager_alert_id", "agent_id", "agent_name", "location", "decoder")}
    return {"id": "obs-" + _digest({"scope": SCOPE, **basis}), **projected,
            "source_scope": SCOPE, "identity_basis": IDENTITY_BASIS, "timestamp": None,
            "index": None, "document_id": None, "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}


def build_service_observations(raw_rows, *, observed_at: datetime, source_available: bool) -> dict:
    """Select only recent fixed-source metadata from one completed manual read."""
    _need(type(observed_at) is datetime and observed_at.tzinfo is not None and observed_at.utcoffset() is not None)
    observed = observed_at.astimezone(UTC)
    rows, available = [], source_available is True
    if available:
        try:
            _need(type(raw_rows) is list and len(raw_rows) <= 20)
            seen = {}
            for raw in raw_rows:
                row = _project(raw, observed)
                if row is None:
                    continue
                _need(row["id"] not in seen or seen[row["id"]] == row)
                if row["id"] not in seen:
                    rows.append(row)
                    seen[row["id"]] = row
        except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
            rows, available = [], False
    return {"schema_version": 1, "scope": SCOPE, "status": "CONNECTED" if available else "UNAVAILABLE",
            "observed_at": _iso(observed), "expires_at": _iso(observed + timedelta(seconds=60)) if available else None,
            "rows": rows, "limitations": list(_LIMITATIONS), "model_calls": 0, "actions_created": 0}


def service_observation_context(snapshot, subject_id, *, now=None):
    """Admit a fresh server-owned snapshot only; never fetch or refresh a source."""
    try:
        _need(type(snapshot) is dict and type(snapshot.get("schema_version")) is int and snapshot["schema_version"] == 1 and
              snapshot.get("scope") == SCOPE and snapshot.get("status") == "CONNECTED" and
              type(snapshot.get("model_calls")) is int and snapshot["model_calls"] == 0 and
              type(snapshot.get("actions_created")) is int and snapshot["actions_created"] == 0 and type(subject_id) is str and
              re.fullmatch(r"obs-[a-f0-9]{64}", subject_id))
        current = datetime.now(UTC) if now is None else now
        _need(type(current) is datetime and current.tzinfo is not None and current.utcoffset() is not None)
        observed, expires = _utc(snapshot["observed_at"]), _utc(snapshot["expires_at"])
        _need(expires - observed == timedelta(seconds=60) and observed <= current.astimezone(UTC) < expires)
        supplied = snapshot["rows"]
        _need(type(supplied) is list and len(supplied) <= 20)
        validated = []
        for row in supplied:
            _need(type(row) is dict and set(row) == PUBLIC_KEYS)
            _need(row["source_review"] == "NOT_VERIFIED" and row["counts_as_accepted_alert"] is False and
                  row["incident_verdict"] == "UNRESOLVED")
            projected = _project({key: row[key] for key in RAW_KEYS}, observed)
            _need(projected is not None and projected == row)
            validated.append(row)
        selected = [row for row in validated if row["id"] == subject_id]
        _need(len(selected) == 1)
        row = selected[0]
        native = {key: value for key, value in row.items() if key != "id"}
        return {"subject_type": "observation", "subject_id": subject_id, "origin": "unverified",
                "source_origin": "NOT_VERIFIED", "title": "웹 요청 관측 · " + row["http_method"] + " " + str(row["http_status"]),
                "source_context_sha256": _digest({"scope": SCOPE, "row": row}), "evidence_refs": [subject_id],
                "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                                 "observed_at_utc": snapshot["observed_at"], "incident_verdict": "UNRESOLVED",
                                 "observation": native}, "signals": [], "observed_at": None}
    except (ValueError, TypeError, KeyError, UnicodeError, OverflowError):
        raise ServiceObservationUnavailable("SERVICE_OBSERVATION_UNAVAILABLE") from None
