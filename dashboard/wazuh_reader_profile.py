"""Pure metadata-only Wazuh reader profiles, queries and bounded validation.

No files, clocks, credentials, network or security APIs are used here. Role
bodies are proposals; matching authinfo/JSON is not independent RBAC/TLS proof.
Projected provenance is negative evidence only. No row is admitted as RUNTIME
without the caller's separate source/evidence binding.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
from ipaddress import ip_address
import json
import re
from types import MappingProxyType
from typing import Any
from urllib.parse import quote

from analyzer.evidence import decode_json_object

MAX_RESPONSE_BYTES = 512 * 1024
MAX_WINDOW_SECONDS = 3600
MAX_HITS = 100

CORE_FIELDS = (
    "timestamp", "id", "agent.id", "agent.name", "manager.name", "decoder.name", "location",
    "rule.id", "rule.level", "rule.description", "data.timestamp", "data.event_type",
    "data.src_ip", "data.dest_ip", "data.src_port", "data.dest_port", "data.proto",
    "data.alert.signature_id", "data.alert.rev", "data.alert.signature",
    "data.alert.category", "data.alert.severity", "data.flow_id",
)
_MARKER_NAMES = (
    "data_provenance", "data_origin", "provenance.kind", "provenance.type",
    "synthetic", "simulation", "simulated", "scenario_id",
)
PROVENANCE_FIELDS = tuple(prefix + name for prefix in ("", "data.") for name in _MARKER_NAMES) + (
    "http.http_user_agent", "data.http.http_user_agent",
)
# Free-form provenance/source/scenario/generator parents are deliberately not
# granted: an object grant could expose arbitrary descendants. This projection
# cannot establish marker absence; source admission must inspect independent
# originals. The operator must verify actual scalar-leaf mappings before apply.
_FIELDS = tuple(dict.fromkeys(CORE_FIELDS + PROVENANCE_FIELDS))
_PREFIXES = frozenset(".".join(name.split(".")[:count])
                      for name in _FIELDS for count in range(1, len(name.split(".")) + 1))
_RESERVED = frozenset({"admin", "administrator", "root", "elastic", "kibanaserver", "wazuh", "wazuh_wui"})
SOURCE_FILTER = MappingProxyType({
    "agent.id": "001", "agent.name": "soc-sensor", "manager.name": "soc-wazuh-manager",
    "decoder.name": "json", "location": "/var/log/suricata/eve.json", "data.event_type": "alert",
})


class ReaderProfileError(ValueError):
    """Fixed errors only; no response bodies, markers or credential content."""


def _need(condition: bool, code: str = "READER_PROFILE_REJECTED") -> None:
    if not condition:
        raise ReaderProfileError(code) from None


def _encoded(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8", errors="strict")


def _text(value: Any, limit: int = 512) -> str:
    _need(type(value) is str and 0 < len(value) <= limit and
          not any(ord(char) < 32 or ord(char) == 127 for char in value))
    return value


def _identifier(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"[a-z][a-z0-9_]{2,63}", value) is not None and
          value not in _RESERVED and not ({"admin", "administrator", "root", "elastic"} & set(value.split("_"))))
    return value


def _index(value: Any) -> str:
    _need(type(value) is str and re.fullmatch(r"wazuh-alerts-4\.x-\d{4}\.\d{2}\.\d{2}", value) is not None,
          "EXACT_OBSERVED_WAZUH_INDEX_REQUIRED")
    datetime.strptime(value.removeprefix("wazuh-alerts-4.x-"), "%Y.%m.%d")
    return value


def _utc(value: Any) -> datetime:
    _need(type(value) is datetime and value.tzinfo is not None and
          value.utcoffset() == timedelta(0), "READER_EXPLICIT_UTC_REQUIRED")
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _timestamp(value: Any) -> datetime:
    _text(value, 40)
    _need(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:?\d{2})", value) is not None,
          "READER_SOURCE_TIMESTAMP_REQUIRED")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    _need(parsed.tzinfo is not None, "READER_SOURCE_TIMESTAMP_REQUIRED")
    return parsed.astimezone(UTC)


@dataclass(frozen=True)
class ReaderProfile:
    username: str
    role_name: str
    indices: tuple[str, ...]
    max_hits: int = MAX_HITS

    def __post_init__(self) -> None:
        try:
            _identifier(self.username)
            _identifier(self.role_name)
            _need(self.username != self.role_name and type(self.indices) is tuple and
                  1 <= len(self.indices) <= 32 and len(set(self.indices)) == len(self.indices))
            for name in self.indices:
                _index(name)
            _need(type(self.max_hits) is int and 1 <= self.max_hits <= MAX_HITS)
        except Exception:
            raise ReaderProfileError("READER_PROFILE_REJECTED") from None


@dataclass(frozen=True)
class QueryWindow:
    start: datetime
    end: datetime
    queried_at: datetime
    limit: int

    def __post_init__(self) -> None:
        try:
            _utc(self.start)
            _utc(self.end)
            _utc(self.queried_at)
            _need(self.start < self.end <= self.queried_at and
                  self.end - self.start <= timedelta(seconds=MAX_WINDOW_SECONDS) and
                  self.start.microsecond % 1000 == 0 and self.end.microsecond % 1000 == 0,
                  "READER_EXPLICIT_BOUNDED_WINDOW_REQUIRED")
            _need(type(self.limit) is int and 1 <= self.limit <= MAX_HITS,
                  "READER_BOUNDED_LIMIT_REQUIRED")
        except ReaderProfileError:
            raise
        except Exception:
            raise ReaderProfileError("READER_QUERY_WINDOW_REJECTED") from None


def _check(profile: ReaderProfile, window: QueryWindow | None = None) -> None:
    _need(type(profile) is ReaderProfile)
    profile.__post_init__()
    if window is not None:
        _need(type(window) is QueryWindow)
        window.__post_init__()
        _need(window.limit <= profile.max_hits, "READER_PROFILE_LIMIT_EXCEEDED")


def projection_fields() -> tuple[str, ...]:
    return _FIELDS


def build_role(profile: ReaderProfile) -> dict[str, Any]:
    """Exact indices and include-only FLS; actual effective roles need testing."""
    _check(profile)
    return {"cluster_permissions": [], "tenant_permissions": [], "index_permissions": [
        {"index_patterns": list(profile.indices), "allowed_actions": ["indices:data/read/get", "indices:data/read/search"],
         "fls": list(_FIELDS),
         "dls": _encoded({"bool": {"filter": [{"term": {name: value}} for name, value in SOURCE_FILTER.items()]}}).decode("utf-8")}]}


def build_role_mapping(profile: ReaderProfile) -> dict[str, Any]:
    _check(profile)
    return {"backend_roles": [], "and_backend_roles": [], "users": [profile.username], "hosts": []}


def _object(value: bytes | dict[str, Any]) -> tuple[dict[str, Any], bytes]:
    if type(value) is bytes:
        raw = value
    else:
        _need(type(value) is dict)
        raw = _encoded(value)
    _need(0 < len(raw) <= MAX_RESPONSE_BYTES, "READER_RESPONSE_BYTE_BOUND")
    return decode_json_object(raw), raw


def validate_authinfo(profile: ReaderProfile, response: bytes | dict[str, Any]) -> dict[str, Any]:
    """A sole role is mandatory; inherited own_index/write roles are rejected."""
    try:
        _check(profile)
        body, raw = _object(response)
        _need(body.get("user_name") == profile.username and type(body.get("user_name")) is str and
              type(body.get("roles")) is list and body["roles"] == [profile.role_name] and
              type(body.get("backend_roles")) is list and body["backend_roles"] == [],
              "READER_EFFECTIVE_IDENTITY_OR_ROLES_DIFFER")
        _need(body.get("principal") in (None, "") and body.get("user_requested_tenant") in (None, ""),
              "READER_CERTIFICATE_OR_TENANT_CONTEXT_REFUSED")
        for key in ("proxy_user", "proxied_user", "impersonated_user", "impersonation", "is_proxy", "is_impersonated"):
            if key in body:
                value = body[key]
                _need(value is None or value is False or type(value) is str and value == "",
                      "READER_PROXY_CONTEXT_REFUSED")
        return {"scope": "CALLER_SUPPLIED_AUTHINFO_VALIDATION_ONLY", "username": profile.username,
                "effective_roles": [profile.role_name], "backend_roles": [],
                "authinfo_sha256": hashlib.sha256(raw).hexdigest(), "runtime_verified": False,
                "backend_fls_or_negative_privileges_verified": False}
    except ReaderProfileError:
        raise
    except Exception:
        raise ReaderProfileError("READER_AUTHINFO_REJECTED") from None


def search_path(profile: ReaderProfile) -> str:
    _check(profile)
    return "/" + ",".join(profile.indices) + "/_search?allow_no_indices=false&ignore_unavailable=false"


def document_path(profile: ReaderProfile, index: str, document_id: str) -> str:
    _check(profile)
    _need(index in profile.indices)
    _text(document_id, 512)
    return "/" + index + "/_doc/" + quote(document_id, safe="")


def _millis(value: datetime) -> int:
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    delta = _utc(value) - epoch
    return (delta.days * 86400 + delta.seconds) * 1000 + delta.microseconds // 1000


def build_search_query(profile: ReaderProfile, window: QueryWindow) -> dict[str, Any]:
    _check(profile, window)
    filters = [{"term": {name: value}} for name, value in SOURCE_FILTER.items()]
    filters.append({"range": {"timestamp": {"gte": _millis(window.start), "lte": _millis(window.end), "format": "epoch_millis"}}})
    return {"size": window.limit, "track_total_hits": True, "timeout": "2s", "_source": list(_FIELDS),
            "query": {"bool": {"filter": filters}}, "sort": [{"timestamp": {"order": "asc"}}]}


def _flatten(source: Any) -> dict[str, Any]:
    _need(type(source) is dict, "READER_SOURCE_OBJECT_REQUIRED")
    result: dict[str, Any] = {}
    work = [(source, "", 0)]
    count = 0
    while work:
        value, prefix, depth = work.pop()
        count += 1
        _need(depth <= 8 and count <= 256, "READER_SOURCE_STRUCTURE_BOUND")
        if type(value) is dict:
            _need(prefix == "" or prefix in _PREFIXES, "READER_UNPROJECTED_SOURCE_FIELD")
            if not value and prefix in PROVENANCE_FIELDS:
                result[prefix] = None  # Explicit empty provenance is not marker absence.
            for name, item in value.items():
                _need(type(name) is str and 0 < len(name) <= 64 and "." not in name,
                      "READER_SOURCE_FIELD_SHAPE_REFUSED")
                nested = name if not prefix else prefix + "." + name
                _need(nested in _PREFIXES, "READER_UNPROJECTED_SOURCE_FIELD")
                work.append((item, nested, depth + 1))
        else:
            _need(prefix in _FIELDS and type(value) in (str, bool, int, type(None)),
                  "READER_UNPROJECTED_SOURCE_VALUE")
            if type(value) is str:
                _need(len(value) <= 4096 and not any(ord(char) < 32 or ord(char) == 127 for char in value),
                      "READER_SOURCE_TEXT_BOUND")
            result[prefix] = value
    return result


def _number(value: Any, low: int, high: int) -> None:
    if type(value) is str:
        _need(re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is not None)
        number = int(value)
    else:
        _need(type(value) is int)
        number = value
    _need(low <= number <= high)


def _flow(value: Any) -> None:
    """Wazuh may store a uint64 flow as 'digits.000000'; never round a float."""
    if type(value) is str:
        _need(len(value) <= 64, "READER_FLOW_ID_SHAPE")
        match = re.fullmatch(r"(0|[1-9][0-9]{0,19})(?:\.0+)?", value)
        _need(match is not None and int(match.group(1)) <= 2**64 - 1, "READER_FLOW_ID_SHAPE")
    else:
        _number(value, 0, 2**64 - 1)


def _markers(flat: dict[str, Any]) -> tuple[bool, bool, bool]:
    synthetic, runtime_claim, unknown = False, False, False
    for prefix in ("", "data."):
        for field_name in ("data_provenance", "data_origin", "provenance.kind", "provenance.type"):
            value = flat.get(prefix + field_name)
            if prefix + field_name in flat:
                if value is None:
                    unknown = True
                    continue
                _need(type(value) is str and 0 < len(value) <= 128, "READER_PROVENANCE_MARKER_SHAPE")
                synthetic |= value.upper() == "SYNTHETIC"
                runtime_claim |= value.upper() == "RUNTIME"
                unknown |= value.upper() not in {"SYNTHETIC", "RUNTIME"}
        for field_name in ("synthetic", "simulation", "simulated"):
            if prefix + field_name in flat:
                value = flat[prefix + field_name]
                _need(type(value) is bool, "READER_SYNTHETIC_BOOLEAN_REQUIRED")
                synthetic |= value is True
        for field_name in ("scenario_id",):
            value = flat.get(prefix + field_name)
            if value is not None:
                _need(type(value) is str, "READER_SCENARIO_MARKER_SHAPE")
                synthetic |= bool(value)
    for field_name in ("http.http_user_agent", "data.http.http_user_agent"):
        value = flat.get(field_name)
        if value is not None:
            _need(type(value) is str, "READER_USER_AGENT_MARKER_SHAPE")
            synthetic |= "Aegis-RedTeam-Simulator" in value
    return synthetic, runtime_claim, unknown


def _row(profile: ReaderProfile, window: QueryWindow, hit: Any) -> dict[str, Any]:
    _need(type(hit) is dict and set(hit) <= {"_index", "_id", "_source", "_score", "sort", "_type"},
          "READER_HIT_SHAPE_REFUSED")
    index, document_id = hit.get("_index"), hit.get("_id")
    _need(type(index) is str and index in profile.indices, "READER_UNAPPROVED_INDEX")
    _text(document_id, 512)
    _need(hit.get("_type", "_doc") == "_doc", "READER_DOCUMENT_TYPE_REFUSED")
    flat = _flatten(hit.get("_source"))
    for name, expected in SOURCE_FILTER.items():
        _need(type(flat.get(name)) is str and flat[name] == expected, "READER_SOURCE_IDENTITY_DIFFERS")
    manager_time = _timestamp(flat.get("timestamp"))
    _need(window.start <= manager_time <= window.end, "READER_EVENT_OUTSIDE_WINDOW")
    if "sort" in hit:
        _need(type(hit["sort"]) is list and len(hit["sort"]) == 1 and
              type(hit["sort"][0]) is int and hit["sort"][0] == _millis(manager_time),
              "READER_SORT_COORDINATE_DIFFERS")
    if "_score" in hit:
        _need(hit["_score"] is None or type(hit["_score"]) in (int, float), "READER_SCORE_SHAPE_REFUSED")
    manager_id = flat.get("id")
    _need(type(manager_id) is str and re.fullmatch(r"[0-9]{1,20}\.[0-9]{1,20}", manager_id) is not None,
          "READER_MANAGER_ALERT_ID_REQUIRED")
    _need(type(flat.get("rule.id")) is str and re.fullmatch(r"[0-9]{1,16}", flat["rule.id"]) is not None)
    _need(type(flat.get("rule.level")) is int and 0 <= flat["rule.level"] <= 16)
    for name in ("rule.description", "data.alert.signature", "data.alert.category"):
        if name in flat:
            _text(flat[name], 4096)
    if "data.timestamp" in flat:
        _timestamp(flat["data.timestamp"])
    for name in ("data.src_ip", "data.dest_ip"):
        if name in flat:
            _text(flat[name], 64)
            _need(str(ip_address(flat[name])) == flat[name], "READER_NATIVE_IP_SHAPE")
    for name in ("data.src_port", "data.dest_port"):
        if name in flat:
            _number(flat[name], 0, 65535)
    if "data.proto" in flat:
        _need(type(flat["data.proto"]) is str and flat["data.proto"] in {"TCP", "UDP", "ICMP", "ICMPv6", "SCTP"})
    for name in ("data.alert.signature_id", "data.alert.rev"):
        if name in flat:
            _number(flat[name], 1, 2**32 - 1)
    if "data.alert.severity" in flat:
        _number(flat["data.alert.severity"], 1, 4)
    if "data.flow_id" in flat:
        _flow(flat["data.flow_id"])
    synthetic, runtime_claim, unknown = _markers(flat)
    # Marker payloads can contain arbitrary source strings/paths. Keep only
    # classification flags, never forward those strings in the public metadata.
    metadata = {name: value for name, value in flat.items() if name in CORE_FIELDS}
    return {"index": index, "document_id": document_id, "manager_alert_id": manager_id,
            "manager_timestamp": flat["timestamp"], "metadata": metadata,
            "declared_provenance": "SYNTHETIC" if synthetic else "UNKNOWN",
            "source_runtime_claim": runtime_claim, "synthetic_marker_present": synthetic,
            "unknown_marker_present": unknown,
            "provenance_status": "NOT_ADMITTED"}


@dataclass(frozen=True)
class ReaderSnapshot:
    _rows: bytes = field(repr=False)
    _receipt: bytes = field(repr=False)

    def rows(self) -> list[dict[str, Any]]:
        return decode_json_object(self._rows)["rows"]

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._receipt)


def validate_search_response(profile: ReaderProfile, window: QueryWindow, response: bytes) -> ReaderSnapshot:
    """One complete bounded response. No truncation, hidden paging or RUNTIME."""
    try:
        _check(profile, window)
        _need(type(response) is bytes, "READER_RESPONSE_BYTES_REQUIRED")
        body, raw = _object(response)
        _need(body.get("timed_out") is False and body.get("terminated_early", False) is False and
              "error" not in body, "READER_QUERY_INCOMPLETE")
        shards = body.get("_shards")
        _need(type(shards) is dict and type(shards.get("total")) is int and shards["total"] >= 1 and
              type(shards.get("successful")) is int and shards["successful"] == shards["total"] and
              type(shards.get("failed")) is int and shards["failed"] == 0 and
              ("skipped" not in shards or type(shards["skipped"]) is int and 0 <= shards["skipped"] <= shards["total"]),
              "READER_SHARD_COVERAGE_INCOMPLETE")
        hits = body.get("hits")
        _need(type(hits) is dict and type(hits.get("total")) is dict and
              hits["total"].get("relation") == "eq" and type(hits["total"].get("value")) is int and
              type(hits.get("hits")) is list, "READER_EXACT_TOTAL_REQUIRED")
        total, selected = hits["total"]["value"], hits["hits"]
        _need(0 <= total == len(selected) <= window.limit, "READER_RESPONSE_TRUNCATED_OR_OVER_LIMIT")
        rows = [_row(profile, window, hit) for hit in selected]
        identities = [(row["index"], row["document_id"]) for row in rows]
        _need(len(set(identities)) == len(identities), "READER_DUPLICATE_DOCUMENT")
        manager_ids = [row["manager_alert_id"] for row in rows]
        _need(len(set(manager_ids)) == len(manager_ids), "READER_DUPLICATE_MANAGER_EVENT")
        rows.sort(key=lambda row: (_timestamp(row["manager_timestamp"]), row["index"], row["document_id"]))
        receipt = {"scope": "CALLER_SUPPLIED_COMPLETE_METADATA_RESPONSE_ONLY", "username": profile.username,
            "indices": list(profile.indices), "query_start": _iso(window.start), "query_end": _iso(window.end),
            "queried_at": window.queried_at.isoformat(), "time_basis": "WAZUH_MANAGER_TIMESTAMP",
            "reported_total": total, "returned_count": len(rows), "response_window_complete": True,
            "synthetic_marker_count": sum(row["synthetic_marker_present"] for row in rows),
            "unknown_marker_count": sum(row["unknown_marker_present"] for row in rows),
            "runtime_admitted_count": 0, "all_rows_require_independent_admission": True,
            "response_sha256": hashlib.sha256(raw).hexdigest(), "response_bytes": len(raw),
            "runtime_verified": False, "tls_or_rbac_verified_by_validator": False}
        return ReaderSnapshot(_encoded({"rows": rows}), _encoded(receipt))
    except ReaderProfileError:
        raise
    except Exception:
        raise ReaderProfileError("READER_SEARCH_RESPONSE_REJECTED") from None
