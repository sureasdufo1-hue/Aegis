"""Bounded, authenticated, read-only queries of the approved local Wazuh Indexer."""

import base64
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote

from analyzer.ai.schemas.evidence import (
    AlertMetadata, EvidenceSource, NetworkCoordinates, SecurityEvidence, TrustLevel,
)
from analyzer.ai.tools.base import BaseInvestigationTool, ToolResult
from analyzer.models import DataProvenance, Severity, classify_data_provenance

ENDPOINT = "https://127.0.0.1:9200"
SEARCH_PATH = "/wazuh-alerts-4.x-*/_search"
MAX_RESPONSE_BYTES = 512 * 1024
MAX_EVENT_BYTES = 64 * 1024
TOTAL_TIMEOUT_SECONDS = 5.0
MAX_WINDOW = timedelta(hours=24)
SOURCE_FIELDS = ["id", "timestamp", "agent", "manager", "decoder", "location",
                 "data", "full_log", "rule", "data_provenance", "data_origin", "provenance",
                 "synthetic", "simulation", "simulated", "generator", "source", "scenario_id",
                 "scenario", "http"]


class QueryRejected(ValueError):
    """Messages are fixed classifications, never untrusted response/exception text."""


def require(condition: bool, message: str = "SIEM response validation failed.") -> None:
    if not condition:
        raise QueryRejected(message)


def text(value: Any, maximum: int = 4096) -> str:
    require(isinstance(value, str) and 0 < len(value) <= maximum
            and not any(ord(c) < 32 for c in value))
    return value


def integer(value: Any, minimum: int = 0, maximum: int = 2**64 - 1) -> int:
    require(type(value) is int and minimum <= value <= maximum)
    return value


def timestamp(value: Any) -> datetime:
    require(isinstance(value, str) and len(value) <= 40)
    require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:?\d\d)", value) is not None)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(parsed.tzinfo is not None)
    return parsed


def object_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field rejected.")
        result[key] = value
    return result


def load_json(raw: bytes | str):
    def invalid_constant(_):
        raise QueryRejected("Nonfinite JSON number rejected.")
    return json.loads(raw, object_pairs_hook=object_pairs, parse_float=Decimal,
                      parse_constant=invalid_constant)


def decoded_equal(original: Any, decoded: Any) -> bool:
    """Compare the complete EVE object to Wazuh's numeric-string normalization."""
    if isinstance(original, dict):
        return (isinstance(decoded, dict) and set(original) == set(decoded)
                and all(decoded_equal(v, decoded[k]) for k, v in original.items()))
    if isinstance(original, list):
        return (isinstance(decoded, list) and len(original) == len(decoded)
                and all(decoded_equal(a, b) for a, b in zip(original, decoded)))
    if type(original) is int or isinstance(original, Decimal):
        if type(decoded) is int or isinstance(decoded, Decimal):
            return Decimal(original) == Decimal(decoded)
        return (isinstance(decoded, str) and re.fullmatch(r"-?\d+(?:\.\d+)?", decoded) is not None
                and Decimal(original) == Decimal(decoded))
    return type(original) is type(decoded) and original == decoded


class SiemQueryTool(BaseInvestigationTool):
    """Search only; failures return no evidence and never fall back to local logs.

    Construction/registration does no I/O. A trusted caller must separately supply
    a reviewed least-privilege search account, explicit public CA/leaf pins, and
    optional per-document collector origin declarations. These are not LLM args.
    Offline configuration checks cannot certify the account's server-side roles.
    """

    def __init__(self, endpoint: str = ENDPOINT, *, ca_file: Path | str | None = None,
                 ca_sha256: str | None = None, leaf_der_sha256: str | None = None,
                 read_only_username: str | None = None, password: str | None = None,
                 collector_provenance: Mapping[tuple[str, str], DataProvenance] | None = None):
        self.endpoint = endpoint
        self._ca_file = ca_file
        self._ca_sha256 = ca_sha256
        self._leaf_sha256 = leaf_der_sha256
        self._username = read_only_username
        self._password = password
        self._provenance = {}
        for identity, origin in (collector_provenance or {}).items():
            require(isinstance(identity, tuple) and len(identity) == 2
                    and all(isinstance(x, str) and x for x in identity),
                    "Invalid collector declaration configuration.")
            self._provenance[identity] = DataProvenance(origin)

    @property
    def name(self) -> str:
        return "query_siem_alerts"

    @property
    def description(self) -> str:
        return "Read-only local HTTPS Suricata alert search for one IPv4 address and an explicit Manager-time window (at most 24 hours)."

    @property
    def parameter_schema(self) -> dict[str, Any]:
        return {
            "type": "object", "additionalProperties": False,
            "properties": {
                "ip": {"type": "string", "description": "One IPv4 indicator; no CIDR."},
                "start_time": {"type": "string", "description": "Inclusive timezone-aware ISO8601 Manager time, millisecond precision."},
                "end_time": {"type": "string", "description": "Inclusive Manager time; no future end, maximum 24-hour window."},
                "limit": {"type": "integer", "minimum": 1, "maximum": 25, "default": 10},
            },
            "required": ["ip", "start_time", "end_time"],
        }

    def _context(self) -> ssl.SSLContext:
        message = "SIEM HTTPS/CA/leaf/read-only-account configuration is required."
        require(self.endpoint == ENDPOINT, message)
        require(self._ca_file is not None and isinstance(self._ca_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", self._ca_sha256) is not None
                and isinstance(self._leaf_sha256, str)
                and re.fullmatch(r"[0-9a-f]{64}", self._leaf_sha256) is not None, message)
        require(isinstance(self._username, str) and 0 < len(self._username) <= 128
                and self._username.casefold() not in {"admin", "administrator", "root", "kibanaserver"}
                and ":" not in self._username and not any(ord(c) < 32 for c in self._username), message)
        require(isinstance(self._password, str) and 0 < len(self._password) <= 512
                and not any(ord(c) < 32 for c in self._password), message)
        with Path(self._ca_file).open("rb") as stream:
            ca = stream.read(128 * 1024 + 1)
        require(0 < len(ca) <= 128 * 1024 and hashlib.sha256(ca).hexdigest() == self._ca_sha256, message)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cadata=ca.decode("ascii"))
        return context

    def _request(self, query: dict, context: ssl.SSLContext) -> bytes:
        # HTTPSConnection does not use HTTP_PROXY/HTTPS_PROXY or follow redirects.
        connection = http.client.HTTPSConnection("127.0.0.1", 9200, context=context,
                                                  timeout=TOTAL_TIMEOUT_SECONDS)
        connection.set_debuglevel(0)
        expired = threading.Event()
        sockets = []
        response = None

        def expire():
            expired.set()
            for sock in [connection.sock, *sockets]:
                if sock is not None:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    try:
                        sock.close()
                    except OSError:
                        pass

        watchdog = threading.Timer(TOTAL_TIMEOUT_SECONDS, expire)
        watchdog.daemon = True
        deadline = time.perf_counter() + TOTAL_TIMEOUT_SECONDS

        def remaining():
            duration = deadline - time.perf_counter()
            require(duration > 0 and not expired.is_set(), "SIEM query deadline exceeded.")
            return duration

        watchdog.start()
        try:
            connection.connect()  # CA and IP hostname verification precede auth.
            require(connection.sock is not None, "SIEM TLS verification failed.")
            sockets.append(connection.sock)
            peer = connection.sock.getpeercert(binary_form=True)
            require(hashlib.sha256(peer).hexdigest() == self._leaf_sha256,
                    "SIEM TLS verification failed.")
            connection.auto_open = 0  # Never reconnect and resend auth without rechecking the leaf.
            connection.sock.settimeout(remaining())
            auth = base64.b64encode((self._username + ":" + self._password).encode()).decode("ascii")
            connection.request("POST", SEARCH_PATH, body=json.dumps(query).encode(),
                               headers={"Authorization": "Basic " + auth, "Content-Type": "application/json",
                                        "Accept": "application/json", "Accept-Encoding": "identity"})
            sockets[0].settimeout(remaining())
            response = connection.getresponse()
            require(response.status == 200, "SIEM HTTP search rejected.")
            require(response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json")
            require(response.getheader("Content-Encoding", "identity").lower() == "identity")
            length = response.getheader("Content-Length")
            if length is not None:
                require(re.fullmatch(r"\d+", length) is not None and int(length) <= MAX_RESPONSE_BYTES,
                        "SIEM response exceeds size bound.")
            data = bytearray()
            while True:
                sockets[0].settimeout(remaining())
                chunk = response.read1(min(16384, MAX_RESPONSE_BYTES + 1 - len(data)))
                remaining()
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= MAX_RESPONSE_BYTES, "SIEM response exceeds size bound.")
            require(length is None or len(data) == int(length))
            return bytes(data)
        finally:
            watchdog.cancel()
            try:
                if response is not None:
                    response.close()
            finally:
                connection.close()
                watchdog.join(timeout=0.1)

    def _evidence(self, hit: dict, ip: str, start: datetime, end: datetime,
                  queried_at: datetime) -> SecurityEvidence:
        require(isinstance(hit, dict))
        index, doc_id = text(hit.get("_index"), 128), text(hit.get("_id"), 512)
        require(re.fullmatch(r"wazuh-alerts-4\.x-\d{4}\.\d\d\.\d\d", index) is not None)
        datetime.strptime(index.removeprefix("wazuh-alerts-4.x-"), "%Y.%m.%d")
        src = hit.get("_source")
        require(isinstance(src, dict) and isinstance(src.get("data"), dict)
                and isinstance(src.get("rule"), dict))
        require(src.get("location") == "/var/log/suricata/eve.json"
                and src.get("decoder", {}).get("name") == "json"
                and src.get("agent", {}).get("id") == "001"
                and src.get("agent", {}).get("name") == "soc-sensor"
                and src.get("manager", {}).get("name") == "soc-wazuh-manager",
                "Non-Suricata or unapproved source rejected.")
        manager_time = timestamp(src.get("timestamp"))
        require(start <= manager_time <= end, "Response is outside the requested Manager-time window.")
        manager_id = text(src.get("id"), 128)
        require(re.fullmatch(r"\d+\.\d+", manager_id) is not None)
        raw = src.get("full_log")
        require(isinstance(raw, str) and 0 < len(raw.encode("utf-8")) <= MAX_EVENT_BYTES)
        eve = load_json(raw)
        data = src["data"]
        require(isinstance(eve, dict) and eve.get("event_type") == "alert"
                and decoded_equal(eve, data), "Original EVE and decoded data differ.")
        event_time = timestamp(eve.get("timestamp"))
        require(timestamp(data.get("timestamp")) == event_time)
        source_ip, destination_ip = text(eve.get("src_ip"), 64), text(eve.get("dest_ip"), 64)
        require(str(ipaddress.IPv4Address(source_ip)) == source_ip
                and str(ipaddress.IPv4Address(destination_ip)) == destination_ip
                and ip in (source_ip, destination_ip))
        protocol = eve.get("proto")
        require(protocol in {"TCP", "UDP", "ICMP"}, "Unsupported actual event protocol.")
        if protocol in {"TCP", "UDP"}:
            source_port = integer(eve.get("src_port"), maximum=65535)
            destination_port = integer(eve.get("dest_port"), maximum=65535)
        else:
            require("src_port" not in eve and "dest_port" not in eve)
            source_port = destination_port = None
        alert, rule = eve.get("alert"), src["rule"]
        require(isinstance(alert, dict))
        sid = integer(alert.get("signature_id"), 1, 2**32 - 1)
        revision = integer(alert.get("rev"), 1, 2**32 - 1)
        severity = integer(alert.get("severity"), 1, 3)
        signature, category = text(alert.get("signature")), text(alert.get("category"), 512)
        rule_id = text(rule.get("id"), 16)
        require(re.fullmatch(r"\d+", rule_id) is not None)
        level = integer(rule.get("level"), maximum=16)
        mitre_present = "mitre" in rule
        mitre = rule.get("mitre")
        ids = []
        if mitre_present:
            require(isinstance(mitre, dict) and isinstance(mitre.get("id"), list) and mitre["id"])
            ids = mitre["id"]
            require(len(ids) <= 32 and all(isinstance(x, str) and re.fullmatch(r"T\d{4}(?:\.\d{3})?", x) for x in ids)
                    and len(ids) == len(set(ids)))
            require(all(isinstance(v, list) and len(v) <= 32 and all(isinstance(x, str) and len(x) <= 256 for x in v)
                        for v in mitre.values()))
        identity = (index, doc_id)
        origin = self._provenance.get(identity, DataProvenance.UNKNOWN)
        if (classify_data_provenance(eve) is DataProvenance.SYNTHETIC
                or classify_data_provenance(src) is DataProvenance.SYNTHETIC
                or any(str(record.get("data_origin", "")).upper() == "SYNTHETIC" for record in (eve, src))):
            origin = DataProvenance.SYNTHETIC
        digest = hashlib.sha256(json.dumps(identity, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
        facts = {"eve_timestamp": eve["timestamp"], "manager_timestamp": src["timestamp"],
                 "queried_at": queried_at.isoformat(), "query_time_basis": "Manager timestamp",
                 "query_start": start.isoformat(), "query_end": end.isoformat(),
                 "manager_alert_id": manager_id, "rule_id": rule_id, "rule_level": level,
                 "suricata_revision": revision, "mitre_field_present": mitre_present,
                 "mitre_technique_ids": ids, "stored_rule_mitre": mitre,
                 "full_log_utf8_sha256": hashlib.sha256(raw.encode()).hexdigest(),
                 "full_log_bytes": len(raw.encode()), "collector_origin_declared": identity in self._provenance}
        if "flow_id" in eve:
            facts["flow_id"] = integer(eve["flow_id"])
        if "packet" in eve:
            packet = base64.b64decode(eve["packet"], validate=True)
            require(0 < len(packet) <= MAX_EVENT_BYTES)
            facts["packet_sha256"] = hashlib.sha256(packet).hexdigest()
        return SecurityEvidence(
            evidence_id="EV-SIEM-" + digest, timestamp=event_time, data_provenance=origin,
            source=EvidenceSource(system="wazuh-indexer", index_or_path=index, document_or_flow_id=doc_id),
            network=NetworkCoordinates(src_ip=source_ip, dst_ip=destination_ip, src_port=source_port,
                                       dst_port=destination_port, protocol=protocol),
            alert=AlertMetadata(signature=signature, sid=sid, category=category,
                                severity={1: Severity.HIGH, 2: Severity.MEDIUM, 3: Severity.LOW}[severity],
                                mitre_technique=ids[0] if len(ids) == 1 else None),
            raw_reference="indexer://" + quote(index, safe="") + "/" + quote(doc_id, safe=""),
            sha256=facts["full_log_utf8_sha256"], trust_level=TrustLevel.NORMALIZED, observed_facts=facts,
        )

    def execute(self, **kwargs) -> ToolResult:
        began = time.perf_counter()
        try:
            ip = kwargs.get("ip")
            try:
                require(isinstance(ip, str) and str(ipaddress.IPv4Address(ip)) == ip)
            except (ValueError, TypeError):
                raise QueryRejected("Invalid IPv4 address format.") from None
            require(set(kwargs) <= {"ip", "start_time", "end_time", "limit"}, "Invalid SIEM arguments.")
            start, end = timestamp(kwargs.get("start_time")), timestamp(kwargs.get("end_time"))
            queried_at = datetime.now(UTC)
            require(start <= end <= queried_at and end - start <= MAX_WINDOW
                    and start.microsecond % 1000 == end.microsecond % 1000 == 0,
                    "Invalid SIEM Manager-time window.")
            limit = integer(kwargs.get("limit", 10), 1, 25)
            epoch = datetime(1970, 1, 1, tzinfo=UTC)
            query = {"size": limit, "timeout": "2s", "track_total_hits": 1000,
                     "_source": SOURCE_FIELDS, "sort": [{"timestamp": {"order": "desc"}}],
                     "query": {"bool": {"filter": [
                         {"term": {"agent.id": "001"}}, {"term": {"decoder.name": "json"}},
                         {"term": {"location": "/var/log/suricata/eve.json"}},
                         {"range": {"timestamp": {"gte": (start - epoch) // timedelta(milliseconds=1),
                                                   "lte": (end - epoch) // timedelta(milliseconds=1),
                                                   "format": "epoch_millis"}}},
                         {"bool": {"should": [{"term": {"data.src_ip": ip}},
                                                {"term": {"data.dest_ip": ip}}], "minimum_should_match": 1}},
                     ]}}}
            raw = self._request(query, self._context())
            require(len(raw) <= MAX_RESPONSE_BYTES, "SIEM response exceeds size bound.")
            result = load_json(raw)
            require(isinstance(result, dict) and result.get("timed_out") is False
                    and isinstance(result.get("_shards"), dict)
                    and type(result["_shards"].get("failed")) is int and result["_shards"]["failed"] == 0)
            hits = result.get("hits")
            require(isinstance(hits, dict) and isinstance(hits.get("hits"), list)
                    and len(hits["hits"]) <= limit and isinstance(hits.get("total"), dict))
            total = integer(hits["total"].get("value"))
            require(total >= len(hits["hits"]) and hits["total"].get("relation") in {"eq", "gte"})
            require(len(hits["hits"]) == min(total, limit) if hits["total"]["relation"] == "eq"
                    else len(hits["hits"]) == limit, "Incomplete bounded SIEM hit list rejected.")
            evidence = [self._evidence(hit, ip, start, end, queried_at) for hit in hits["hits"]]
            require(len({(x.source.index_or_path, x.source.document_or_flow_id) for x in evidence}) == len(evidence)
                    and len({x.observed_facts["manager_alert_id"] for x in evidence}) == len(evidence),
                    "Duplicate SIEM identities rejected.")
            return ToolResult(success=True, tool_name=self.name, data=[x.model_dump() for x in evidence],
                              records_returned=len(evidence), latency_ms=(time.perf_counter() - began) * 1000)
        except QueryRejected as exc:
            error = str(exc)
        except ssl.SSLCertVerificationError:
            error = "SIEM TLS verification failed."
        except Exception:
            error = "SIEM query failed; no evidence or local fallback returned."
        return ToolResult(success=False, tool_name=self.name, data=[], records_returned=0,
                          error_message=error, latency_ms=(time.perf_counter() - began) * 1000)
