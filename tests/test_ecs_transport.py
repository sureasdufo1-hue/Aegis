"""Deferred transport boundaries with doubles; no real TLS/network proof."""
from types import SimpleNamespace
import ssl
import traceback

import pytest
from pydantic import SecretStr

from analyzer import ecs_transport
from analyzer.ecs_transport import ECSTransportError, VerifiedLoopbackStoreTransport


SECRET = "SYNTHETIC_TEST_CREDENTIAL_ONLY"
CREATE = "/soc-events-fixture/_create/fixture-001?require_alias=true"


def transport(tmp_path, **changes):
    values = dict(connection_ip="127.0.0.1", port=9200, server_name="10.77.10.10",
                  ca_file=tmp_path / "fixture-ca.pem", username="fixture-writer",
                  password=SecretStr(SECRET))
    values.update(changes)
    return VerifiedLoopbackStoreTransport(**values)


def fake_endpoint(monkeypatch, *, body=b'{"found":false}', failure=None, headers=None):
    context, connections = SimpleNamespace(), []
    monkeypatch.setattr(ecs_transport, "_checked_path", lambda path, kind: path)
    monkeypatch.setattr(ecs_transport.ssl, "create_default_context", lambda **_kw: context)

    class Connection:
        def __init__(self, connection_ip, port, *, server_name, context, timeout):
            self.address = (connection_ip, port)
            self.server_name, self.context, self.timeout = server_name, context, timeout
            self.requests, self.closed = [], False
            connections.append(self)

        def request(self, method, path, *, body, headers):
            self.requests.append((method, path, body, headers))
            if failure is not None:
                raise failure

        def getresponse(self):
            self.status = 201
            return self

        def getheader(self, name, default=None):
            return (headers or {}).get(name, default)

        def read(self, maximum):
            self.read_limit = maximum
            return body[:maximum]

        def close(self):
            self.closed = True

    monkeypatch.setattr(ecs_transport, "_VerifiedHTTPSConnection", Connection)
    return context, connections


def test_required_data_stream_create_and_exact_backing_read_are_supported(tmp_path, monkeypatch):
    _, connections = fake_endpoint(monkeypatch)
    selected = transport(tmp_path, allowed_data_stream_backings=(".ds-soc-events-reviewed",))
    selected.request("PUT", "/soc-events-fixture/_create/fixture-001?require_data_stream=true", b"{}")
    selected.request("GET", "/.ds-soc-events-reviewed/_doc/fixture-001", None)
    assert len(connections) == 2 and all(row.closed for row in connections)


def test_unreviewed_backing_is_refused_before_connection(tmp_path, monkeypatch):
    _, connections = fake_endpoint(monkeypatch)
    with pytest.raises(ECSTransportError):
        transport(tmp_path).request("GET", "/.ds-soc-events-other/_doc/fixture-001", None)
    assert connections == []


@pytest.mark.parametrize("query", ["", "require_data_stream=false", "require_alias=true&require_data_stream=true"])
def test_stream_create_guard_cannot_be_omitted_or_combined(tmp_path, monkeypatch, query):
    _, connections = fake_endpoint(monkeypatch)
    with pytest.raises(ECSTransportError):
        transport(tmp_path).request("PUT", "/soc-events-fixture/_create/fixture-001?" + query, b"{}")
    assert connections == []


def test_construction_has_no_implicit_ca_or_network_read(tmp_path, monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("CONSTRUCTION_PERFORMED_IO")

    monkeypatch.setattr(ecs_transport, "_checked_path", forbidden)
    monkeypatch.setattr(ecs_transport.socket, "create_connection", forbidden)
    value = transport(tmp_path)
    assert SECRET not in repr(value)


def test_explicit_request_uses_verified_ca_identity_and_bounded_private_body(tmp_path, monkeypatch):
    context, connections = fake_endpoint(monkeypatch)
    result = transport(tmp_path).request("PUT", CREATE, b'{"fixture":true}')
    assert result.status == 201
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    connection = connections[0]
    assert connection.address == ("127.0.0.1", 9200)
    assert connection.server_name == "10.77.10.10"
    assert connection.requests[0][3]["Accept-Encoding"] == "identity"
    assert connection.read_limit == 2 * 1024 * 1024 + 1
    assert connection.closed is True
    assert "found" not in repr(result)


@pytest.mark.parametrize("method,path,body", [
    ("PUT", "/soc-events-fixture/_doc/x", b"{}"),
    ("PUT", "/soc-events-fixture/_create/x", b"{}"),
    ("PUT", "/wazuh-alerts-4.x/_create/x?require_alias=true", b"{}"),
    ("GET", "/soc-events-fixture/_doc/%2E%2E%2F_secret", None),
    ("DELETE", "/soc-events-fixture/_doc/x", None),
])
def test_unsupported_operations_are_rejected_before_ca_or_connection(tmp_path, monkeypatch, method, path, body):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("UNAPPROVED_REQUEST_PERFORMED_IO")

    monkeypatch.setattr(ecs_transport, "_checked_path", forbidden)
    with pytest.raises(ECSTransportError):
        transport(tmp_path).request(method, path, body)


def test_tls_failure_is_not_retried_or_reflected_with_private_context(tmp_path, monkeypatch):
    _, connections = fake_endpoint(monkeypatch, failure=ssl.SSLCertVerificationError(SECRET))
    with pytest.raises(ECSTransportError, match="VERIFIED_STORE_REQUEST_FAILED") as caught:
        transport(tmp_path).request("PUT", CREATE, b"{}")
    assert SECRET not in "".join(traceback.format_exception(caught.value))
    assert len(connections) == 1
    assert len(connections[0].requests) == 1
    assert connections[0].closed


@pytest.mark.parametrize("headers,body", [
    ({"Content-Length": "2097153"}, b"{}"),
    ({"Content-Encoding": "gzip"}, b"{}"),
    ({}, b"x" * (2 * 1024 * 1024 + 1)),
], ids=["declared-length-over-limit", "compressed-reply", "actual-body-over-limit"])
def test_unbounded_or_compressed_replies_are_refused(tmp_path, monkeypatch, headers, body):
    _, connections = fake_endpoint(monkeypatch, body=body, headers=headers)
    with pytest.raises(ECSTransportError):
        transport(tmp_path).request("GET", "/soc-events-fixture/_doc/x", None)
    assert connections[0].closed


def test_nonloopback_connection_is_refused_before_request(tmp_path):
    with pytest.raises(ECSTransportError, match="LOOPBACK_MANAGEMENT_PATH_REQUIRED"):
        transport(tmp_path, connection_ip="10.77.20.20")


def test_short_valid_json_body_does_not_satisfy_a_longer_declared_response(tmp_path, monkeypatch):
    _, connections = fake_endpoint(monkeypatch, body=b'{}', headers={"Content-Length": "100"})
    with pytest.raises(ECSTransportError, match="INCOMPLETE_STORE_RESPONSE"):
        transport(tmp_path).request("GET", "/soc-events-fixture/_doc/x", None)
    assert connections[0].closed


def test_header_rejection_closes_a_response_that_owns_an_independent_socket(tmp_path, monkeypatch):
    _, connections = fake_endpoint(monkeypatch)
    original_connection = ecs_transport._VerifiedHTTPSConnection
    closed_responses = []

    class SplitConnection(original_connection):
        def getresponse(self):
            def unexpected_read(_maximum):
                raise AssertionError("REJECTED_ENCODING_MUST_NOT_BE_READ")

            return SimpleNamespace(
                status=201,
                getheader=lambda name, default=None: "gzip" if name == "Content-Encoding" else default,
                read=unexpected_read,
                close=lambda: closed_responses.append(True),
            )

    monkeypatch.setattr(ecs_transport, "_VerifiedHTTPSConnection", SplitConnection)
    with pytest.raises(ECSTransportError, match="UNCOMPRESSED_STORE_RESPONSE_REQUIRED"):
        transport(tmp_path).request("PUT", CREATE, b"{}")
    assert closed_responses == [True]
    assert connections[0].closed is True
