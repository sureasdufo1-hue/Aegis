"""Explicit verified TLS over a loopback management path; no implicit clients.

Construction performs no network I/O. request() is a real external operation and
must only be called after storage authorization and deployment gates. The TLS
identity is checked independently of the loopback/tunnel connection address.
No proxy environment, redirect, automatic retry or TLS-verification bypass.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass, field
from http.client import HTTPConnection
from ipaddress import ip_address
from pathlib import Path
import re
import socket
import ssl
from urllib.parse import quote, unquote

from pydantic import SecretStr

from analyzer.ecs_store import StoreResponse
from analyzer.ingestion import _checked_path


class ECSTransportError(ValueError):
    """Fixed messages only; no headers, passwords, payloads or server bodies."""


def _need(condition: bool, code: str) -> None:
    if not condition:
        raise ECSTransportError(code) from None


def _request_profile(method: str, path: str, body: bytes | None,
                     allowed_data_stream_backings: tuple[str, ...] = ()) -> None:
    _need(type(path) is str and len(path) <= 1024, "BOUNDED_STORE_PATH_REQUIRED")
    base, separator, query = path.partition("?")
    parts = base.split("/")
    _need(len(parts) == 4 and parts[0] == "" and
          (re.fullmatch(r"soc-(?:events|alerts)-[a-z0-9][a-z0-9._-]{0,127}", parts[1]) is not None or
           (method == "GET" and parts[1] in allowed_data_stream_backings)),
          "APPROVED_STORE_NAMESPACE_REQUIRED")
    decoded_id = unquote(parts[3], encoding="ascii", errors="strict")
    _need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", decoded_id) is not None and
          parts[3] in (decoded_id, quote(decoded_id, safe="")), "EXPLICIT_SAFE_DOCUMENT_ID_REQUIRED")
    if method == "PUT":
        _need(parts[2] == "_create" and separator == "?" and
              query in {"require_alias=true", "require_data_stream=true"} and
              type(body) is bytes and 0 < len(body) <= 2 * 1024 * 1024,
              "CREATE_ONLY_ALIAS_REQUEST_REQUIRED")
    elif method == "GET":
        _need(parts[2] == "_doc" and not separator and body is None,
              "EXACT_DOCUMENT_READ_REQUIRED")
    else:
        raise ECSTransportError("UNSUPPORTED_STORE_METHOD") from None


class _VerifiedHTTPSConnection(HTTPConnection):
    """TLS socket with a fixed connection IP and an explicit certificate name."""

    def __init__(self, connection_ip: str, port: int, *, server_name: str,
                 context: ssl.SSLContext, timeout: float):
        super().__init__(connection_ip, port, timeout=timeout)
        self._verified_context = context
        self._verified_name = server_name
        self.debuglevel = 0

    def connect(self) -> None:
        raw_socket = socket.create_connection((self.host, self.port), self.timeout)
        try:
            self.sock = self._verified_context.wrap_socket(raw_socket, server_hostname=self._verified_name)
        except BaseException:
            raw_socket.close()
            raise


@dataclass(frozen=True, repr=False)
class VerifiedLoopbackStoreTransport:
    """Trusted configuration, not authorization or proof of a live endpoint.

    ca_file must identify a reviewed local CA. The caller must verify actual
    volume mappings, credentials/least privilege and the approved tunnel, if any.
    timeout_seconds is a socket timeout, not an aggregate execution deadline.
    """
    connection_ip: str
    port: int
    server_name: str
    ca_file: Path
    username: str = field(repr=False)
    password: SecretStr = field(repr=False)
    timeout_seconds: float = 10.0
    max_response_bytes: int = 2 * 1024 * 1024
    allowed_data_stream_backings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        try:
            _need(type(self.connection_ip) is str and ip_address(self.connection_ip).is_loopback,
                  "LOOPBACK_MANAGEMENT_PATH_REQUIRED")
            _need(type(self.port) is int and 1 <= self.port <= 65535, "EXPLICIT_STORE_PORT_REQUIRED")
            _need(type(self.server_name) is str and 0 < len(self.server_name) <= 253 and
                  re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]*", self.server_name) is not None,
                  "EXPLICIT_TLS_IDENTITY_REQUIRED")
            _need(isinstance(self.ca_file, Path) and self.ca_file.is_absolute(), "EXPLICIT_CA_PATH_REQUIRED")
            _need(type(self.username) is str and 0 < len(self.username) <= 256 and
                  not any(char in self.username for char in ":\r\n"), "EXPLICIT_STORE_USERNAME_REQUIRED")
            _need(isinstance(self.password, SecretStr) and
                  0 < len(self.password.get_secret_value()) <= 4096,
                  "EXPLICIT_PRIVATE_STORE_PASSWORD_REQUIRED")
            _need(type(self.timeout_seconds) in (int, float) and 0 < self.timeout_seconds <= 30 and
                  type(self.max_response_bytes) is int and 0 < self.max_response_bytes <= 2 * 1024 * 1024,
                  "BOUNDED_TRANSPORT_REQUIRED")
            _need(type(self.allowed_data_stream_backings) is tuple and
                  len(self.allowed_data_stream_backings) <= 32 and
                  len(set(self.allowed_data_stream_backings)) == len(self.allowed_data_stream_backings) and
                  all(type(name) is str and name not in {".", ".."} and
                      re.fullmatch(r"[a-z0-9.][a-z0-9._-]{0,254}", name) is not None
                      for name in self.allowed_data_stream_backings), "EXACT_DATA_STREAM_BACKINGS_REQUIRED")
        except ECSTransportError:
            raise
        except Exception:
            raise ECSTransportError("STORE_TRANSPORT_CONFIGURATION_REJECTED") from None

    def request(self, method: str, path: str, body: bytes | None) -> StoreResponse:
        connection = None
        response = None
        try:
            self.__post_init__()
            _request_profile(method, path, body, self.allowed_data_stream_backings)
            # Read the explicit CA only when an authorized request is made.
            ca = _checked_path(self.ca_file, "file")
            context = ssl.create_default_context(cafile=str(ca))
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = _VerifiedHTTPSConnection(self.connection_ip, self.port,
                server_name=self.server_name, context=context, timeout=self.timeout_seconds)
            credentials = (self.username + ":" + self.password.get_secret_value()).encode("utf-8")
            authority = f"[{self.server_name}]" if ":" in self.server_name else self.server_name
            headers = {"Authorization": "Basic " + base64.b64encode(credentials).decode("ascii"),
                       "Host": f"{authority}:{self.port}", "Accept": "application/json",
                       "Accept-Encoding": "identity", "Content-Type": "application/json"}
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            _need(response.getheader("Content-Encoding", "identity").lower() == "identity",
                  "UNCOMPRESSED_STORE_RESPONSE_REQUIRED")
            length = response.getheader("Content-Length")
            if length is not None:
                _need(length.isascii() and length.isdecimal() and
                      0 <= int(length) <= self.max_response_bytes, "STORE_RESPONSE_BYTE_BOUND")
            content = response.read(self.max_response_bytes + 1)
            _need(len(content) <= self.max_response_bytes, "STORE_RESPONSE_BYTE_BOUND")
            if length is not None:
                _need(len(content) == int(length), "INCOMPLETE_STORE_RESPONSE")
            # Redirect/error bodies remain private. The store validates status,
            # JSON shape and commitments; this layer does not retry or follow.
            return StoreResponse(status=response.status, body=content)
        except ECSTransportError:
            raise
        except Exception:
            raise ECSTransportError("VERIFIED_STORE_REQUEST_FAILED") from None
        finally:
            cleanup_failed = False
            # A Connection: close response may own the socket independently.
            for resource in (response, connection):
                if resource is not None:
                    try:
                        resource.close()
                    except Exception:
                        cleanup_failed = True
            if cleanup_failed:
                raise ECSTransportError("STORE_RESPONSE_OR_CONNECTION_CLOSE_FAILED") from None
