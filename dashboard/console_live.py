"""Opt-in current Wazuh reads; no import-time I/O or inferred event admission.

HTTP query success is distinct from real-event provenance, packet visibility,
service health and SIEM/E2E acceptance. Unknown/synthetic rows are never exposed
as operational alerts. Exact source commitments are reviewed caller inputs,
not authenticity established by a RUNTIME label or this module.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import socket
import ssl
import stat
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.client import HTTPConnection
from pathlib import Path
from typing import Any, Protocol

from pydantic import SecretStr

from analyzer.evidence import decode_json_object
from analyzer.ingestion import _checked_path
from analyzer.parsers.coordinates import parse_source_timestamp
from analyzer.raw_archive import _same_named_fd
from dashboard.current_correlation import build_current_correlation
from dashboard.received_observations import project_received, received_snapshot
from dashboard.wazuh_reader_profile import (
    QueryWindow,
    ReaderProfile,
    build_search_query,
    projection_fields,
    search_path,
    validate_authinfo,
    validate_search_response,
)

LiveQueryWindow = QueryWindow
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
AUTH_PATH = "/_plugins/_security/authinfo"
QUERY_HISTORY_SCOPE = "PROCESS_LOCAL_READER_QUERY_HISTORY_ONLY"


def _empty_query_history() -> dict[str, Any]:
    return {"schema_version": 1, "scope": QUERY_HISTORY_SCOPE, "last_attempt_status": "NOT_VERIFIED",
            "last_attempt_at": None, "last_successful_query_at": None, "last_failure_at": None,
            "last_failure_code": None, "persistence": "PROCESS_MEMORY_ONLY",
            "runtime_verified": False, "current_data_restored": False}


class ConsoleLiveError(ValueError):
    """Fixed codes only; credentials, response bodies and source values stay private."""


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise ConsoleLiveError(code) from None


def _encode(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8", errors="strict")


def _utc(value: Any) -> datetime:
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0),
          "LIVE_EXPLICIT_UTC_OBSERVATION_REQUIRED")
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _profile(value: ReaderProfile) -> ReaderProfile:
    _need(type(value) is ReaderProfile, "LIVE_REVIEWED_READER_PROFILE_REQUIRED")
    # Reconstruct public immutable configuration; an invalid object.__setattr__
    # mutation must not bypass the profile constructor's checks.
    return ReaderProfile(value.username, value.role_name, value.indices, value.max_hits)


@dataclass(frozen=True)
class ReadResponse:
    status: int
    body: bytes = field(repr=False)


class ReadTransport(Protocol):
    def request(self, method: str, path: str, body: bytes | None) -> ReadResponse: ...


class _PinnedConnection(HTTPConnection):
    def __init__(self, *, connection_ip: str, port: int, server_name: str,
                 context: ssl.SSLContext, remaining: Callable[[], float]):
        super().__init__(connection_ip, port, timeout=remaining())
        self._server_name, self._context, self._remaining = server_name, context, remaining
        self.opened: list[Any] = []
        self.debuglevel = 0

    def connect(self) -> None:
        raw = socket.create_connection((self.host, self.port), self._remaining())
        self.opened.append(raw)
        try:
            wrapped = self._context.wrap_socket(raw, server_hostname=self._server_name,
                                                do_handshake_on_connect=False)
            self.opened.append(wrapped)
            self.sock = wrapped
            wrapped.settimeout(self._remaining())
            wrapped.do_handshake()
        except BaseException:
            raw.close()
            raise


@dataclass(frozen=True, repr=False)
class VerifiedWazuhReader:
    """Configuration-only construction; request() performs real authenticated I/O.

    Actual backend grants/FLS and credential ownership require separate operator
    acceptance. This transport enforces only the approved loopback read paths,
    CA/hostname/leaf pin, response bounds and absolute per-request deadline.
    """
    profile: ReaderProfile
    ca_file: Path
    ca_sha256: str
    leaf_der_sha256: str
    username: str
    password: SecretStr = field(repr=False)
    connection_ip: str = "127.0.0.1"
    port: int = 9200
    server_name: str = "localhost"
    timeout_seconds: float = 8.0

    def __post_init__(self) -> None:
        try:
            checked = _profile(self.profile)
            _need(type(self.username) is str and self.username == checked.username,
                  "LIVE_EXACT_NONADMIN_READER_REQUIRED")
            _need(isinstance(self.password, SecretStr) and
                  16 <= len(self.password.get_secret_value()) <= 512 and
                  not any(ord(char) < 32 for char in self.password.get_secret_value()),
                  "LIVE_EXPLICIT_PRIVATE_PASSWORD_REQUIRED")
            _need(isinstance(self.ca_file, Path) and self.ca_file.is_absolute(), "LIVE_EXPLICIT_CA_PATH_REQUIRED")
            _need(all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
                      for value in (self.ca_sha256, self.leaf_der_sha256)), "LIVE_EXPLICIT_CERTIFICATE_PINS_REQUIRED")
            _need(self.connection_ip == "127.0.0.1" and type(self.port) is int and self.port == 9200 and
                  self.server_name in {"localhost", "127.0.0.1"}, "LIVE_APPROVED_LOOPBACK_IDENTITY_REQUIRED")
            _need(type(self.timeout_seconds) in (int, float) and 0 < self.timeout_seconds <= 10,
                  "LIVE_BOUNDED_NETWORK_DEADLINE_REQUIRED")
        except ConsoleLiveError:
            raise
        except Exception:
            raise ConsoleLiveError("LIVE_READER_CONFIGURATION_REJECTED") from None

    def _context(self) -> ssl.SSLContext:
        path = _checked_path(self.ca_file, "file")
        named = path.lstat()
        _need(stat.S_ISREG(named.st_mode) and named.st_nlink == 1 and 0 < named.st_size <= 128 * 1024,
              "LIVE_CA_FILE_BYTE_BOUND")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            _need(_same_named_fd(opened, named), "LIVE_CA_OPEN_RACE")
            raw = stream.read(128 * 1024 + 1)
            after = os.fstat(stream.fileno())
            _need(_same_named_fd(after, path.lstat()) and opened.st_size == after.st_size == len(raw) and
                  opened.st_mtime_ns == after.st_mtime_ns and hashlib.sha256(raw).hexdigest() == self.ca_sha256,
                  "LIVE_CA_COMMITMENT_DIFFERS")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_verify_locations(cadata=raw.decode("ascii", errors="strict"))
        return context

    def request(self, method: str, path: str, body: bytes | None) -> ReadResponse:
        connection, response, watchdog, verified_socket = None, None, None, None
        expired = threading.Event()
        try:
            self.__post_init__()
            profile = _profile(self.profile)
            _need((method == "GET" and path == AUTH_PATH and body is None) or
                  (method == "POST" and path == search_path(profile) and type(body) is bytes and
                   0 < len(body) <= 64 * 1024), "LIVE_EXACT_READ_REQUEST_REQUIRED")
            if body is not None:
                supplied = decode_json_object(body)
                _need(supplied.get("_source") == list(projection_fields()) and
                      supplied.get("track_total_hits") is True and
                      type(supplied.get("size")) is int and 0 < supplied["size"] <= profile.max_hits,
                      "LIVE_BOUNDED_METADATA_QUERY_REQUIRED")
            context = self._context()
            deadline = time.monotonic() + self.timeout_seconds

            def remaining() -> float:
                seconds = deadline - time.monotonic()
                _need(seconds > 0 and not expired.is_set(), "LIVE_READER_DEADLINE_EXCEEDED")
                return seconds

            connection = _PinnedConnection(connection_ip=self.connection_ip, port=self.port,
                server_name=self.server_name, context=context, remaining=remaining)

            def expire() -> None:
                expired.set()
                for opened in tuple(connection.opened):
                    try:
                        opened.shutdown(socket.SHUT_RDWR)
                    except Exception:
                        pass
                    try:
                        opened.close()
                    except Exception:
                        pass

            watchdog = threading.Timer(self.timeout_seconds, expire)
            watchdog.daemon = True
            watchdog.start()
            connection.connect()
            verified_socket = connection.sock
            peer = verified_socket.getpeercert(binary_form=True)
            _need(hashlib.sha256(peer).hexdigest() == self.leaf_der_sha256, "LIVE_TLS_LEAF_DIFFERS")
            connection.auto_open = 0  # Never reconnect and resend credentials without rechecking the pin.
            verified_socket.settimeout(remaining())
            credentials = (self.username + ":" + self.password.get_secret_value()).encode("utf-8")
            headers = {"Authorization": "Basic " + base64.b64encode(credentials).decode("ascii"),
                       "Accept": "application/json", "Accept-Encoding": "identity", "Content-Type": "application/json"}
            connection.request(method, path, body=body, headers=headers)
            verified_socket.settimeout(remaining())
            response = connection.getresponse()
            _need(response.getheader("Content-Encoding", "identity").lower() == "identity",
                  "LIVE_COMPRESSED_RESPONSE_REFUSED")
            length = response.getheader("Content-Length")
            if length is not None:
                _need(length.isascii() and length.isdecimal() and 0 <= int(length) <= MAX_RESPONSE_BYTES,
                      "LIVE_RESPONSE_BYTE_BOUND")
            raw = bytearray()
            while True:
                verified_socket.settimeout(remaining())
                part = response.read1(min(16384, MAX_RESPONSE_BYTES + 1 - len(raw)))
                remaining()
                if not part:
                    break
                raw.extend(part)
                _need(len(raw) <= MAX_RESPONSE_BYTES, "LIVE_RESPONSE_BYTE_BOUND")
            _need(length is None or len(raw) == int(length), "LIVE_INCOMPLETE_RESPONSE")
            if response.status == 200:
                _need(response.getheader("Content-Type", "").split(";", 1)[0].strip().lower() == "application/json",
                      "LIVE_JSON_RESPONSE_REQUIRED")
            return ReadResponse(response.status, bytes(raw) if response.status == 200 else b"")
        except ConsoleLiveError:
            raise
        except Exception:
            raise ConsoleLiveError("LIVE_VERIFIED_READ_FAILED") from None
        finally:
            cleanup_failed = False
            if watchdog is not None:
                try:
                    watchdog.cancel()
                except Exception:
                    cleanup_failed = True
            for resource in (response, connection):
                if resource is not None:
                    try:
                        resource.close()
                    except Exception:
                        cleanup_failed = True
            if watchdog is not None:
                try:
                    watchdog.join(timeout=0.1)
                except Exception:
                    cleanup_failed = True
            if cleanup_failed:
                raise ConsoleLiveError("LIVE_READER_CLOSE_FAILED") from None


def event_metadata_sha256(row: Mapping[str, Any]) -> str:
    """Commit the exact safe projected row, not raw EVE bytes or an origin label."""
    try:
        _need(isinstance(row, Mapping), "LIVE_PROJECTED_ROW_REQUIRED")
        raw = _encode(dict(row))
        _need(len(raw) <= 64 * 1024, "LIVE_PROJECTED_ROW_BYTE_BOUND")
        return hashlib.sha256(raw).hexdigest()
    except Exception:
        raise ConsoleLiveError("LIVE_PROJECTED_ROW_COMMITMENT_REJECTED") from None


@dataclass(frozen=True)
class EventCommitment:
    index: str
    document_id: str
    metadata_sha256: str
    source_timestamp: datetime
    raw_event_ref: str
    evidence_id: str
    evidence_manifest_sha256: str
    ingest_mode: str

    def __post_init__(self) -> None:
        _need(type(self.index) is str and re.fullmatch(r"wazuh-alerts-4\.x-[0-9]{4}\.[0-9]{2}\.[0-9]{2}", self.index) is not None,
              "LIVE_COMMITMENT_INDEX_REQUIRED")
        _need(type(self.document_id) is str and 0 < len(self.document_id) <= 512 and
              not any(ord(char) < 32 for char in self.document_id), "LIVE_COMMITMENT_DOCUMENT_REQUIRED")
        _need(all(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None
                  for value in (self.metadata_sha256, self.evidence_manifest_sha256)) and
              type(self.raw_event_ref) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", self.raw_event_ref) is not None,
              "LIVE_INDEPENDENT_EVIDENCE_COMMITMENTS_REQUIRED")
        _need(type(self.evidence_id) is str and re.fullmatch(r"EV-(?:SURI|PCAP|WAZUH|E2E|ANALYSIS)-[0-9]{3}", self.evidence_id) is not None,
              "LIVE_REVIEWED_SOURCE_EVIDENCE_ID_REQUIRED")
        _utc(self.source_timestamp)
        _need(type(self.ingest_mode) is str and self.ingest_mode in {"ONLINE", "OFFLINE_REPLAY"},
              "LIVE_EXPLICIT_SOURCE_INGEST_MODE_REQUIRED")


@dataclass(frozen=True)
class LiveConsoleReceipt:
    _body: bytes = field(repr=False)

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._body)


class LiveConsoleAdapter:
    """Explicit refresh, cache-only snapshot, no scheduler or historical fallback."""
    def __init__(self, profile: ReaderProfile, transport: ReadTransport, *,
                 clock: Callable[[], datetime], fresh_for_seconds: int,
                 admissions: tuple[EventCommitment, ...] = ()):
        self.profile = _profile(profile)
        _need(callable(getattr(transport, "request", None)) and callable(clock), "LIVE_EXPLICIT_DEPENDENCIES_REQUIRED")
        _need(type(fresh_for_seconds) is int and 1 <= fresh_for_seconds <= 300,
              "LIVE_EXPLICIT_FRESHNESS_BOUND_REQUIRED")
        _need(type(admissions) is tuple and len(admissions) <= 128 and
              all(type(row) is EventCommitment for row in admissions), "LIVE_EXPLICIT_REVIEWED_ADMISSIONS_REQUIRED")
        identities = {(row.index, row.document_id) for row in admissions}
        _need(len(identities) == len(admissions) and all(row.index in self.profile.indices for row in admissions),
              "LIVE_UNAMBIGUOUS_ADMISSIONS_REQUIRED")
        copied = tuple(EventCommitment(row.index, row.document_id, row.metadata_sha256, row.source_timestamp,
            row.raw_event_ref, row.evidence_id, row.evidence_manifest_sha256, row.ingest_mode) for row in admissions)
        self._admissions = {(row.index, row.document_id): row for row in copied}
        self._transport, self._clock, self._fresh_seconds = transport, clock, fresh_for_seconds
        self._lock = threading.RLock()
        self._receipt: LiveConsoleReceipt | None = None
        self._query_history = _empty_query_history()
        self._history_profile = self._history_profile_identity()
        self._history_transport = self._transport
        self._correlation_rows: bytes | None = None
        self._correlation_scope_sha256 = self._new_correlation_scope()

    def _new_correlation_scope(self) -> str:
        # Opaque process-local configuration commitment, not authentication or
        # source attestation. Reconfiguration must not join another reader.
        return hashlib.sha256(_encode({"profile": self._history_profile,
            "process_configuration_nonce": os.urandom(32).hex()})).hexdigest()

    def _history_profile_identity(self) -> tuple:
        checked = _profile(self.profile)
        return checked.username, checked.role_name, checked.indices, checked.max_hits

    def reset_query_history(self) -> None:
        """Trusted reconfiguration only; clear receipt and process-local times."""
        with self._lock:
            self._receipt = None
            self._query_history = _empty_query_history()
            self._history_profile = self._history_profile_identity()
            self._history_transport = self._transport
            self._correlation_rows = None
            self._correlation_scope_sha256 = self._new_correlation_scope()

    def _ensure_history_scope(self) -> None:
        try:
            identity = self._history_profile_identity()
        except Exception:
            self._receipt = None
            self._query_history = _empty_query_history()
            self._correlation_rows = None
            raise
        if self._history_profile != identity or self._history_transport is not self._transport:
            self.reset_query_history()

    def _record_query_failure(self, requested: datetime | None) -> None:
        # A failed clock cannot manufacture an occurrence time. Previous known
        # success is operational history only; its event receipt stays cleared.
        failed = None
        try:
            observed = _utc(self._clock())
            if requested is None or observed >= requested:
                failed = _iso(observed)
        except Exception:  # noqa: BLE001, S110 - An unavailable clock yields unknown time, never reflected content.
            pass
        self._query_history["last_attempt_status"] = "FAILED"
        if failed is not None:
            self._query_history.update(last_failure_at=failed, last_failure_code="CURRENT_READER_QUERY_REJECTED")

    def _response(self, method: str, path: str, body: bytes | None) -> bytes:
        response = self._transport.request(method, path, body)
        _need(type(response) is ReadResponse and type(response.status) is int and response.status == 200 and
              type(response.body) is bytes and 0 < len(response.body) <= MAX_RESPONSE_BYTES,
              "LIVE_SUCCESSFUL_BOUNDED_RESPONSE_REQUIRED")
        return response.body

    def refresh(self, window: QueryWindow) -> LiveConsoleReceipt:
        """Read authinfo and one exact search. Any failure invalidates prior data."""
        with self._lock:
            requested = None
            try:
                self._ensure_history_scope()
                _need(type(window) is QueryWindow, "LIVE_TYPED_QUERY_WINDOW_REQUIRED")
                checked = QueryWindow(window.start, window.end, window.queried_at, window.limit)
                requested = _utc(self._clock())
                self._query_history["last_attempt_at"] = _iso(requested)
                _need(0 <= (requested - checked.queried_at).total_seconds() <= self._fresh_seconds,
                      "LIVE_QUERY_CONTEXT_IS_STALE_OR_FUTURE")
                _need(0 <= (requested - checked.end).total_seconds() <= self._fresh_seconds,
                      "LIVE_CURRENT_WINDOW_END_IS_STALE")
                profile = _profile(self.profile)
                authentication = self._response("GET", AUTH_PATH, None)
                validate_authinfo(profile, authentication)
                body = _encode(build_search_query(profile, checked))
                raw = self._response("POST", search_path(profile), body)
                selected = validate_search_response(profile, checked, raw)
                rows = selected.rows()
                admitted, withheld = [], 0
                for row in rows:
                    commitment = self._admissions.get((row["index"], row["document_id"]))
                    allowed = (commitment is not None and not row["synthetic_marker_present"] and
                               not row.get("unknown_marker_present", False) and
                               all(name in row["metadata"] for name in (
                                   "data.src_ip", "data.dest_ip", "data.proto", "data.alert.signature_id",
                                   "data.alert.rev", "data.alert.signature")) and
                               event_metadata_sha256(row) == commitment.metadata_sha256 and
                               commitment.ingest_mode == "ONLINE" and
                               checked.start <= commitment.source_timestamp <= checked.end)
                    if allowed and row["metadata"].get("data.timestamp") is not None:
                        allowed = parse_source_timestamp(row["metadata"]["data.timestamp"]) == commitment.source_timestamp
                    if not allowed:
                        withheld += 1
                        continue
                    metadata = row["metadata"]
                    admitted.append({"id": row["index"] + ":" + row["document_id"], "case_id": None,
                        "timestamp": _iso(commitment.source_timestamp), "manager_timestamp": row["manager_timestamp"],
                        "engine": "Suricata", "origin": "CURRENT_REVIEWED_SOURCE_COMMITMENT",
                        "severity": "NOT VERIFIED", "native_severity": metadata.get("data.alert.severity"),
                        "signature": metadata.get("data.alert.signature"), "sid": metadata.get("data.alert.signature_id"),
                        "rev": metadata.get("data.alert.rev"), "src_ip": metadata.get("data.src_ip"),
                        "dst_ip": metadata.get("data.dest_ip"), "src_port": metadata.get("data.src_port"),
                        "dst_port": metadata.get("data.dest_port"), "protocol": metadata.get("data.proto"),
                        "raw_event_ref": commitment.raw_event_ref, "evidence_id": commitment.evidence_id,
                        "source_ingest_mode": commitment.ingest_mode,
                        "evidence_manifest_sha256": commitment.evidence_manifest_sha256,
                        "siem": {"index": row["index"], "document_id": row["document_id"],
                                 "manager_alert_id": row["manager_alert_id"]},
                        "investigation_available": False, "runtime_verified": False,
                        "admission_basis": "EXACT_CALLER_REVIEWED_METADATA_AND_INDEPENDENT_SOURCE_COMMITMENT"})
                observed = _utc(self._clock())
                _need(observed >= requested, "LIVE_RESPONSE_CLOCK_MOVED_BACKWARDS")
                query = {"start": _iso(checked.start), "end": _iso(checked.end),
                         "requested_at": _iso(checked.queried_at), "observed_at": _iso(observed),
                         "indices": list(profile.indices),
                         "complete": True, "limit": checked.limit, "returned_count": len(rows), "total": len(rows),
                         "withheld_count": withheld, "admitted_count": len(admitted),
                         "window_time_basis": "WAZUH_MANAGER_TIMESTAMP_NOT_SOURCE_OCCURRED_OR_NTP_PROOF",
                         "profile_scope": "EXACT_REVIEWED_INDICES_AND_SENSOR_SURICATA_FILTER_ONLY",
                         "index_rollover_scope": "NO_AUTOMATIC_NEW_INDEX_DISCOVERY_OR_GRANT",
                         "response_sha256": hashlib.sha256(raw).hexdigest(),
                         "authentication_response_sha256": hashlib.sha256(authentication).hexdigest()}
                payload = {"status": "QUERY_CONNECTED", "observed_at": _iso(observed), "query": query,
                           # Admission metadata is not an accepted aggregate metric.
                           # Only a complete empty query may state zero in its exact scope.
                           "alerts": admitted, "received_rows": [project_received(row) for row in rows],
                           "alert_metric": 0 if not rows else None,
                           "admission_attested_by_adapter": False, "runtime_verified": False}
                # Existing public rows/commitments remain byte-for-byte the
                # same. Extra classifier fields stay in process memory only.
                self._correlation_rows = _encode({"rows": rows})
                self._receipt = LiveConsoleReceipt(_encode(payload))
                self._query_history.update(last_attempt_status="SUCCEEDED", last_successful_query_at=_iso(observed))
                return self._receipt
            except Exception:
                # No raw exception/server/body content and no last-good alerts.
                self._correlation_rows = None
                self._receipt = LiveConsoleReceipt(_encode({"status": "QUERY_FAILED", "observed_at": None,
                    "query": None, "alerts": [], "alert_metric": None,
                    "error_code": "CURRENT_READER_QUERY_REJECTED", "runtime_verified": False}))
                self._record_query_failure(requested)
                raise ConsoleLiveError("CURRENT_READER_QUERY_REJECTED") from None

    def snapshot(self, now: datetime | None = None) -> dict[str, Any]:
        try:
            return self._snapshot(now)
        except Exception:
            raise ConsoleLiveError("CURRENT_READER_SNAPSHOT_REJECTED") from None

    def _snapshot(self, now: datetime | None = None) -> dict[str, Any]:
        """Never perform I/O; stale/failing/unqueried metrics remain unknown."""
        with self._lock:
            observed_now = _utc(self._clock() if now is None else now)
            self._ensure_history_scope()
            # Wall-clock regression cannot publish future operational history
            # or resurrect its event receipt as current in a new time epoch.
            if any(value is not None and parse_source_timestamp(value) > observed_now
                   for key, value in self._query_history.items()
                   if key in {"last_attempt_at", "last_successful_query_at", "last_failure_at"}):
                self.reset_query_history()
            state = self._receipt.metadata_receipt() if self._receipt else {
                "status": "NOT_VERIFIED", "observed_at": None, "query": None, "alerts": [], "alert_metric": None}
            status = state["status"]
            expires_at = None
            if status == "QUERY_CONNECTED":
                response_observed = parse_source_timestamp(state["observed_at"])
                window_end = parse_source_timestamp(state["query"]["end"])
                expires_at = _iso(min(response_observed, window_end) + timedelta(seconds=self._fresh_seconds))
                age = (observed_now - response_observed).total_seconds()
                window_age = (observed_now - window_end).total_seconds()
                if not 0 <= age <= self._fresh_seconds or not 0 <= window_age <= self._fresh_seconds:
                    status = "STALE"
            connected = status == "QUERY_CONNECTED"
            if not connected:
                self._correlation_rows = None
            received = received_snapshot(status=status, rows=state.get("received_rows", []),
                query=state["query"], observed_at=state["observed_at"], expires_at=expires_at)
            correlation_rows = None
            if connected and self._correlation_rows is not None:
                try:
                    correlation_rows = decode_json_object(self._correlation_rows)["rows"]
                except (ValueError, TypeError, KeyError):
                    pass  # Only the optional projection becomes unavailable.
            correlation = build_current_correlation(correlation_rows, received=received,
                reader_scope_sha256=self._correlation_scope_sha256, now=observed_now)
            label = {"QUERY_CONNECTED": "현재 읽기 조회 연결", "STALE": "현재 조회 자료 유효시간 경과",
                     "QUERY_FAILED": "현재 읽기 조회 실패", "NOT_VERIFIED": "현재 읽기 조회 미확인"}[status]
            return {"meta": {"scope": "CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY",
                             "live_connected": connected, "runtime_verified": False,
                             "response_generated_at": _iso(observed_now)},
                    "collection": {"status": status, "label": label, "last_observed_at": state["observed_at"],
                                   "metrics": {"alerts": state["alert_metric"] if connected else None,
                                               "eps": None, "active_sensors": None, "blocked": None}},
                    "current": {"alerts": state["alerts"] if connected else [], "query": state["query"],
                                "expires_at": expires_at,
                                "metrics_scope": "COMPLETE_REVIEWED_QUERY_WINDOW_WITH_NO_WITHHELD_ROWS_ONLY",
                                "error_code": state.get("error_code")},
                    "received": received,
                    "current_correlation": correlation,
                    "reader_query_history": dict(self._query_history),
                    "limitations": ["조회 연결은 패킷 가시성·센서 건강·전체 SIEM/E2E PASS가 아닙니다.",
                                    "출처 미인수·합성·명시 UNKNOWN 이벤트는 현재 경보에서 제외합니다.",
                                    "raw EVE·payload·full_log와 추정 EPS·센서 가동·차단 수는 제공하지 않습니다."]}
