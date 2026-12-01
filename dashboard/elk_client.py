"""Explicit TLS metadata reader; no environment credentials or HTTP fallback.

This optional fragment is not raw storage, full UnifiedSecurityEvent admission,
effective-role attestation, current source verification, or incident acceptance.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import ssl
import stat
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import SecretStr

from analyzer.evidence import decode_json_object
from analyzer.ingestion import _checked_path
from analyzer.raw_archive import _plain, _same_named_fd
from dashboard.collection_logs import _safe
from dashboard.elk_observations import ElkObservationCache

STREAM = "logs-wazuh.alert-default"
SOURCE_ID = "wazuh-manager-alerts"
SCOPE = "EXPLICIT_ELK_METADATA_READ_ONLY"
PROVENANCE = frozenset({"LIVE_MEASURED", "HISTORICAL_MEASURED", "SYNTHETIC", "NOT_VERIFIED"})
_INDEX = re.compile(r"\.ds-logs-wazuh\.alert-default-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]{6}\Z")
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_NAME = re.compile(r"[a-z][a-z0-9_-]{2,63}\Z")
FIELDS = ("@timestamp", "event.id", "event.module", "event.dataset", "event.action", "event.ingested",
          "rule.id", "source.ip", "source.port", "destination.ip", "destination.port", "network.transport",
          "wazuh.rule.level", "wazuh.agent.id", "wazuh.agent.name", "wazuh.manager.name",
          "wazuh.suricata.contract", "wazuh.suricata.timestamp", "wazuh.suricata.signature_id", "wazuh.suricata.rev",
          "aegis.source_id", "aegis.provenance", "aegis.source_record_sha256", "aegis.source_record_bytes",
          "aegis.source_binding_id", "aegis.profile_sha256", "aegis.ingest_mode")
_reader = None
_lock = threading.RLock()


class ElkReaderUnavailable(ValueError):
    def __init__(self):
        super().__init__("ELK_READER_UNAVAILABLE")


class _ClusterHealthForbidden(ValueError):
    """Authenticated reader lacks this separate cluster observation privilege."""


def _need(value):
    if not value:
        raise ElkReaderUnavailable()


def _aware(value):
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0))
    return value.astimezone(UTC)


def _utc(value):
    _need(type(value) is str and 0 < len(value) <= 40)
    return _aware(datetime.fromisoformat(value))


def _stamp(value):
    return value.isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ElkReaderConfig:
    endpoint: str
    ca_file: Path
    ca_sha256: str
    username: str
    password: SecretStr = field(repr=False)
    indices: tuple[str, ...]
    expected_roles: frozenset[str]
    review_expires_at: datetime
    provenance: str
    window_seconds: int = 900
    timeout_seconds: int = 5
    time_field: str = "event.ingested"

    def __post_init__(self):
        _need(type(self.endpoint) is str)
        endpoint = urlsplit(self.endpoint)
        _need(endpoint.scheme == "https" and endpoint.hostname in {"127.0.0.1", "localhost"} and
              endpoint.port == 9201 and endpoint.path == "" and not endpoint.query and not endpoint.fragment and
              endpoint.username is None and endpoint.password is None)
        _need(isinstance(self.ca_file, Path) and self.ca_file.is_absolute() and ".." not in self.ca_file.parts and
              type(self.ca_sha256) is str and _HASH.fullmatch(self.ca_sha256) is not None)
        _need(type(self.username) is str and _NAME.fullmatch(self.username) is not None and
              self.username not in {"elastic", "kibana_system", "logstash_system", "logstash_writer"})
        _need(type(self.password) is SecretStr and 0 < len(self.password.get_secret_value()) <= 4096 and
              not self.password.get_secret_value().lower().startswith("changeme"))
        _need(type(self.indices) is tuple and 1 <= len(self.indices) <= 8 and len(set(self.indices)) == len(self.indices) and
              all(type(index) is str and _INDEX.fullmatch(index) is not None for index in self.indices))
        _need(type(self.expected_roles) is frozenset and 1 <= len(self.expected_roles) <= 8 and
              all(type(role) is str and _NAME.fullmatch(role) is not None for role in self.expected_roles) and
              not self.expected_roles & {"superuser", "kibana_system", "logstash_admin", "editor"})
        _aware(self.review_expires_at)
        _need(type(self.provenance) is str and self.provenance in PROVENANCE and
              type(self.window_seconds) is int and 1 <= self.window_seconds <= 900 and
              type(self.timeout_seconds) is int and 1 <= self.timeout_seconds <= 10 and
              self.time_field in {"@timestamp", "event.ingested"})


def _ca_bytes(config):
    path = config.ca_file
    _checked_path(path.parent, "directory")
    named = path.lstat()
    _need(_plain(named) and stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and 0 < named.st_size <= 131072)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        opened = os.fstat(source.fileno())
        _need(_same_named_fd(opened, named))
        raw = source.read(131073)
        after = os.fstat(source.fileno())
    _need(_same_named_fd(after, path.lstat()) and _same_named_fd(opened, after) and
          len(raw) == opened.st_size and hashlib.sha256(raw).hexdigest() == config.ca_sha256)
    return raw


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ElkReaderUnavailable()


class _TlsTransport:
    def __init__(self, config):
        self.config = config
        self.context = ssl.create_default_context(cadata=_ca_bytes(config).decode("ascii"))
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        _need(self.context.check_hostname and self.context.verify_mode == ssl.CERT_REQUIRED)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                                  urllib.request.HTTPSHandler(context=self.context))

    def request(self, method, path, payload=None):
        _ca_bytes(self.config)
        credential = base64.b64encode((self.config.username + ":" + self.config.password.get_secret_value()).encode()).decode()
        body = None if payload is None else json.dumps(payload, allow_nan=False, separators=(",", ":")).encode()
        request = urllib.request.Request(self.config.endpoint + path, data=body, method=method,
            headers={"Authorization": "Basic " + credential, "Content-Type": "application/json"})
        with self.opener.open(request, timeout=self.config.timeout_seconds) as response:
            _need(response.status == 200)
            raw = response.read(2 * 1024**2 + 1)
        _need(0 < len(raw) <= 2 * 1024**2)
        return decode_json_object(raw)


class _Reader:
    def __init__(self, config, transport, clock):
        self.config, self.transport, self.clock = config, transport, clock
        self.last_now = None
        self.lock = threading.RLock()
        self.observations = ElkObservationCache()

    def now(self):
        try:
            current = _aware(self.clock())
        except Exception:  # noqa: BLE001 - An unobserved clock cannot retain intake authority.
            self.observations.clear()
            raise ElkReaderUnavailable() from None
        if (self.last_now is not None and current < self.last_now) or current >= self.config.review_expires_at:
            self.observations.clear()
            raise ElkReaderUnavailable()
        self.last_now = current
        return current

    def request(self, method, path, payload=None, *, health_probe=False):
        self.now()
        _need((method == "GET" and path in {"/_security/_authenticate", "/_cluster/health"} and payload is None) or
              method == "POST" and path == "/" + ",".join(self.config.indices) + "/_search" and type(payload) is dict)
        _need(not health_probe or method == "GET" and path == "/_cluster/health" and payload is None)
        try:
            value = self.transport.request(method, path, payload)
        except urllib.error.HTTPError as error:
            if health_probe and error.code == 403:
                # The health caller has authenticated this exact reader. A
                # missing cluster privilege does not revoke a fresh selection.
                self.now()
                raise _ClusterHealthForbidden() from None
            self.observations.clear()
            raise ElkReaderUnavailable() from None
        except Exception:  # noqa: BLE001 - Invalidate only this reader, never reflect native diagnostics.
            self.observations.clear()
            raise ElkReaderUnavailable() from None
        self.now()
        _need(type(value) is dict)
        return value

    def authenticate(self):
        value = self.request("GET", "/_security/_authenticate")
        roles = value.get("roles")
        if not (value.get("username") == self.config.username and value.get("enabled") is True and
                type(roles) is list and all(type(role) is str for role in roles) and
                len(roles) == len(set(roles)) and frozenset(roles) == self.config.expected_roles):
            self.observations.clear()
            raise ElkReaderUnavailable()


def configure_elk_reader(config=None, *, transport=None, clock=None):
    """Trusted host assembly, without a backend probe or model/service startup."""
    global _reader
    with _lock:
        _reader = None
        if config is None:
            _need(transport is None)
            return
        _need(type(config) is ElkReaderConfig)
        config.__post_init__()
        active = _Reader(config, _TlsTransport(config) if transport is None else transport,
                         clock or (lambda: datetime.now(UTC)))
        active.now()
        _reader = active


def _active():
    with _lock:
        _need(_reader is not None)
        return _reader


def _current(reader):
    with _lock:
        _need(_reader is reader)
    reader.now()


def get_elk_observation_context(subject_id):
    """Existing work callback: use the active reader's cache, never query ES."""
    reader = _active()
    with reader.lock:
        current = reader.now()
        _current(reader)
        context = reader.observations.context(subject_id, now=current)
        _current(reader)
        return context


def _base(status="UNAVAILABLE", *, error="ELK_READER_UNAVAILABLE"):
    return {"scope": SCOPE, "status": status, "error": error, "runtime_verified": False,
            "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "actions_created": 0}


def es_request(path, payload=None, method=None, timeout=5.0):
    """Retired arbitrary query helper; public reads use fixed builders below."""
    return {"error": "ELK_ARBITRARY_REQUEST_DISABLED"}


def kibana_status_check(timeout=3.0):
    # Kibana cannot borrow the Elasticsearch reader's credentials or trust.
    return {"status": "NOT_CONFIGURED", "available": None}


def get_elk_cluster_health():
    result = {**_base(), "elasticsearch": {"status": "UNAVAILABLE"}, "cluster_status": "UNKNOWN",
              "nodes": None, "active_primary_shards": None, "active_shards_percent": None,
              "kibana": kibana_status_check(), "kibana_url": None, "kibana_dashboard_url": None}
    try:
        reader = _active()
        with reader.lock:
            reader.authenticate()
            try:
                value = reader.request("GET", "/_cluster/health", health_probe=True)
            except _ClusterHealthForbidden:
                _current(reader)
                return {**result, "error": "ELK_CLUSTER_HEALTH_FORBIDDEN"}
            _current(reader)
            _need(value.get("status") in {"green", "yellow", "red"})
            result.update(_base("CONNECTED", error=None), cluster_status=value["status"].upper(),
                          elasticsearch={"status": "CONNECTED"}, observed_at_utc=_stamp(reader.now()))
            result["cluster_name"] = _safe(value.get("cluster_name"), 128)
            for public, native in (("nodes", "number_of_nodes"), ("active_primary_shards", "active_primary_shards")):
                number = value.get(native)
                result[public] = number if type(number) is int and number >= 0 else None
            percent = value.get("active_shards_percent_as_number")
            result["active_shards_percent"] = percent if type(percent) in {int, float} and 0 <= percent <= 100 else None
    except Exception:  # noqa: BLE001 - Unknown health is never fabricated RED or zero.
        if "reader" in locals():
            reader.observations.clear()
        return {**result, **_base(), "elasticsearch": {"status": "UNAVAILABLE"},
                "cluster_status": "UNKNOWN", "nodes": None, "active_primary_shards": None,
                "active_shards_percent": None}
    return result


def _leaf(value, path):
    for key in path.split("."):
        if type(value) is not dict:
            return None
        value = value.get(key)
    return value


def _source_fields(value, prefix=""):
    _need(type(value) is dict)
    for key, part in value.items():
        name = prefix + key
        if type(part) is dict:
            _need(any(field.startswith(name + ".") for field in FIELDS))
            _source_fields(part, name + ".")
        else:
            _need(name in FIELDS)


def _window(reader, start, end, provenance, time_field):
    current = reader.now()
    end = current if end is None else _utc(end) if type(end) is str else _aware(end)
    start = (end - timedelta(seconds=reader.config.window_seconds) if start is None else
             _utc(start) if type(start) is str else _aware(start))
    _need(start < end <= current and (end - start).total_seconds() <= reader.config.window_seconds)
    selected = reader.config.provenance if provenance is None else provenance
    selected_field = reader.config.time_field if time_field is None else time_field
    _need(selected in PROVENANCE and selected_field in {"@timestamp", "event.ingested"})
    return start, end, selected, selected_field


def _query(reader, *, limit, start, end, provenance, time_field, module=None, severity=None,
           agent_id=None, rule_id=None, ip=None, stats=False):
    _need(type(limit) is int and 1 <= limit <= 100)
    start, end, provenance, time_field = _window(reader, start, end, provenance, time_field)
    filters = [{"term": {"aegis.source_id": SOURCE_ID}}, {"term": {"aegis.provenance": provenance}},
               {"range": {time_field: {"gte": _stamp(start), "lte": _stamp(end)}}}]
    if module is not None:
        _need(module == "wazuh")
        filters.append({"term": {"event.module": module}})
    if severity is not None:
        _need(type(severity) is int and 0 <= severity <= 16)
        filters.append({"term": {"wazuh.rule.level": severity}})
    for value, name, maximum in ((agent_id, "wazuh.agent.id", 8), (rule_id, "rule.id", 10)):
        if value is not None:
            _need(type(value) is str and re.fullmatch(r"[0-9]{1," + str(maximum) + r"}", value) is not None)
            filters.append({"term": {name: value}})
    if ip is not None:
        _need(type(ip) is str and str(ipaddress.ip_address(ip)) == ip)
        filters.append({"bool": {"should": [{"term": {"source.ip": ip}}, {"term": {"destination.ip": ip}}],
                                 "minimum_should_match": 1}})
    query = {"size": 0 if stats else limit, "track_total_hits": True, "timeout": "3s",
             "_source": list(FIELDS), "query": {"bool": {"filter": filters}},
             "sort": [{time_field: {"order": "asc" if ip is not None else "desc"}}]}
    if stats:
        query["aggs"] = {"by_module": {"terms": {"field": "event.module", "size": 8}},
                         "by_severity": {"terms": {"field": "wazuh.rule.level", "size": 17}}}
    metadata = {"start": _stamp(start), "end": _stamp(end), "time_field": time_field,
                "indices": list(reader.config.indices), "limit": limit, "provenance": provenance}
    for name, value in (("agent_id", agent_id), ("rule_id", rule_id)):
        if value is not None:
            metadata[name] = value
    return query, metadata


def _project(hit):
    source = hit["_source"]
    def text(path, maximum=256):
        return _safe(_leaf(source, path), maximum)
    def address(path):
        value = _leaf(source, path)
        _need(value is None or type(value) is str)
        return str(ipaddress.ip_address(value)) if type(value) is str else None
    def number(path, maximum):
        value = _leaf(source, path)
        _need(value is None or type(value) is int and 0 <= value <= maximum)
        return value
    digest = _leaf(source, "aegis.source_record_sha256")
    _need(digest is None or type(digest) is str and _HASH.fullmatch(digest) is not None)
    profile = _leaf(source, "aegis.profile_sha256")
    _need(profile is None or type(profile) is str and _HASH.fullmatch(profile) is not None)
    for path in ("@timestamp", "event.ingested"):
        value = _leaf(source, path)
        if value is not None:
            _utc(value)
    row = {"id": hit["_id"], "index": hit["_index"], "timestamp": text("@timestamp", 40),
            "received_at": text("event.ingested", 40), "event_id": text("event.id", 128),
            "module": text("event.module"), "dataset": text("event.dataset"), "action": text("event.action"),
            "severity": None, "native_level": number("wazuh.rule.level", 16), "rule_name": None, "rule_id": text("rule.id"),
            "source_ip": address("source.ip"), "source_port": number("source.port", 65535),
            "destination_ip": address("destination.ip"), "destination_port": number("destination.port", 65535),
            "protocol": text("network.transport", 16), "mitre_technique": None, "host": None,
            "agent_id": text("wazuh.agent.id"), "agent_name": text("wazuh.agent.name"),
            "manager_name": text("wazuh.manager.name"), "source_record_sha256": digest,
            "source_record_bytes": number("aegis.source_record_bytes", 2 * 1024**2),
            "source_binding_id": text("aegis.source_binding_id", 128), "profile_sha256": profile,
            "ingest_mode": text("aegis.ingest_mode", 32),
            "provenance": text("aegis.provenance"), "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    coordinates = _leaf(source, "wazuh.suricata")
    if coordinates is not None:
        _need(type(coordinates) is dict and coordinates.get("contract") == "SURICATA_ALERT_COORDINATES_V1")
        stamp = text("wazuh.suricata.timestamp", 40)
        if stamp is not None:
            _utc(stamp)
        sid, rev = number("wazuh.suricata.signature_id", 2**32 - 1), number("wazuh.suricata.rev", 2**32 - 1)
        _need((sid is None or sid >= 1) and (rev is None or rev >= 1) and any(value is not None for value in (stamp, sid, rev)))
        row["suricata"] = {"contract": coordinates["contract"], "timestamp": stamp, "sid": sid, "rev": rev}
    return row


def _search_current(reader, *, limit=50, module=None, severity=None, agent_id=None, rule_id=None, ip=None, stats=False,
                    start=None, end=None, provenance=None, time_field=None):
    with reader.lock:
        query, metadata = _query(reader, limit=limit, start=start, end=end, provenance=provenance,
            time_field=time_field, module=module, severity=severity, agent_id=agent_id, rule_id=rule_id,
            ip=ip, stats=stats)
        reader.authenticate()
        value = reader.request("POST", "/" + ",".join(reader.config.indices) + "/_search", query)
        _current(reader)
        shards = value.get("_shards", {})
        _need(value.get("timed_out") is False and type(shards) is dict and
              type(shards.get("total")) is int and shards["total"] > 0 and
              type(shards.get("successful")) is int and shards["successful"] == shards["total"] and
              type(shards.get("failed")) is int and shards["failed"] == 0)
        container = value.get("hits", {})
        _need(type(container) is dict and type(container.get("total")) is dict)
        total = container["total"]
        _need(type(total.get("value")) is int and total["value"] >= 0 and total.get("relation") == "eq" and
              type(container.get("hits")) is list and len(container["hits"]) <= (0 if stats else limit))
        rows, identities = [], set()
        for hit in container["hits"]:
            _need(type(hit) is dict and hit.get("_index") in reader.config.indices and
                  type(hit.get("_id")) is str and _safe(hit["_id"], 128) == hit["_id"])
            identity = (hit["_index"], hit["_id"])
            _need(identity not in identities)
            identities.add(identity)
            source = hit.get("_source")
            _source_fields(source)
            _need(_leaf(source, "aegis.source_id") == SOURCE_ID and
                  _leaf(source, "aegis.provenance") == metadata["provenance"] and
                  _utc(metadata["start"]) <= _utc(_leaf(source, metadata["time_field"])) <= _utc(metadata["end"]))
            _need((agent_id is None or _leaf(source, "wazuh.agent.id") == agent_id) and
                  (rule_id is None or _leaf(source, "rule.id") == rule_id))
            rows.append(_project(hit))
        _need(total["value"] >= len(rows) and (stats or len(rows) == min(total["value"], limit)))
        finished = reader.now()
        result = {**_base("CONNECTED", error=None), "observed_at_utc": _stamp(finished), "query": metadata,
                  "provenance": metadata["provenance"], "total": total["value"], "rows": rows}
        if not stats:
            result["investigation_observations"] = reader.observations.publish(
                rows, observed_at=finished, review_expires_at=reader.config.review_expires_at)
        _current(reader)
        return result, value


def _search(**kwargs):
    reader = _active()
    try:
        return _search_current(reader, **kwargs)
    except Exception:
        # A failed refresh cannot leave old registration authority usable.
        reader.observations.clear()
        raise


def get_elk_events(limit=50, module=None, severity=None, *, start=None, end=None, provenance=None, time_field=None,
                   agent_id=None, rule_id=None):
    from dashboard.elk_correlation import build_elk_correlation, empty_elk_correlation

    try:
        result, _ = _search(limit=limit, module=module, severity=severity, start=start, end=end,
                            provenance=provenance, time_field=time_field, agent_id=agent_id, rule_id=rule_id)
        result["current_correlation"] = build_elk_correlation(result, now=_active().now())
        result["events"] = result.pop("rows")
        result["count"] = len(result["events"])
        return result
    except Exception:  # noqa: BLE001 - Failed coverage is unknown, never a fabricated zero event total.
        return {**_base(), "total": None, "count": None, "events": [], "query": None,
                "current_correlation": empty_elk_correlation()}


def get_elk_timeline(ip, limit=50, *, start=None, end=None, provenance=None, time_field=None):
    try:
        result, _ = _search(limit=limit, ip=ip, start=start, end=end, provenance=provenance, time_field=time_field)
        rows = result.pop("rows")
        modules = sorted({row["module"] for row in rows if row["module"] is not None})
        return {**result, "ip": ip, "timeline": rows, "modules": modules, "modules_count": len(modules)}
    except Exception:  # noqa: BLE001 - Do not reflect invalid addresses or backend errors.
        return {**_base(), "ip": None, "total": None, "timeline": [], "modules": [], "modules_count": None, "query": None}


def get_elk_stats(*, start=None, end=None, provenance=None, time_field=None):
    try:
        result, value = _search(limit=1, stats=True, start=start, end=end, provenance=provenance, time_field=time_field)
        aggregations = value.get("aggregations")
        _need(type(aggregations) is dict)
        total = result["total"]
        def buckets(name, maximum):
            group = aggregations.get(name)
            _need(type(group) is dict and type(group.get("buckets")) is list and len(group["buckets"]) <= maximum)
            mapped = {}
            for row in group["buckets"]:
                _need(type(row) is dict and type(row.get("doc_count")) is int and 0 <= row["doc_count"] <= total)
                key = row.get("key")
                if name == "by_severity":
                    _need(type(key) is int and 0 <= key <= 16)
                    key = str(key)
                else:
                    _need(type(key) is str and _safe(key, 128) == key)
                _need(key not in mapped)
                mapped[key] = row["doc_count"]
            return mapped
        output = {"modules": buckets("by_module", 8), "severities": buckets("by_severity", 17),
                  "top_techniques": None, "top_techniques_status": "NOT_COLLECTED"}
        result.pop("rows")
        result.pop("total")
        return {**result, **output, "total_documents": total}
    except Exception:  # noqa: BLE001 - Missing aggregations are unavailable, not empty successful statistics.
        return {**_base(), "total_documents": None, "modules": None, "severities": None,
                "top_techniques": None, "top_techniques_status": "NOT_COLLECTED", "query": None}
