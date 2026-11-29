"""SYNTHETIC adapter/transport contracts; no real TLS, reader or event acceptance."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
from types import SimpleNamespace
import traceback

import pytest
from pydantic import SecretStr

from dashboard import console_live
from dashboard.console_live import (
    AUTH_PATH, ConsoleLiveError, EventCommitment, LiveConsoleAdapter, ReadResponse,
    VerifiedWazuhReader, event_metadata_sha256,
)
from dashboard.wazuh_reader_profile import (
    QueryWindow, ReaderProfile, build_search_query, projection_fields, search_path,
    validate_search_response,
)

NOW = datetime(2026, 11, 25, 8, 0, 1, tzinfo=UTC)
INDEX = "wazuh-alerts-4.x-2026.11.25"


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def profile():
    return ReaderProfile("synthetic_console_reader", "synthetic_console_role", (INDEX,), 10)


def window():
    return QueryWindow(NOW - timedelta(minutes=15), NOW, NOW, 10)


def hit():
    return {"_index": INDEX, "_id": "synthetic-document-01", "_source": {
        "timestamp": "2026-11-25T08:00:00.000+0000", "id": "1764057600.100120",  # SYNTHETIC native-ID-shaped fixture.
        "agent": {"id": "001", "name": "soc-sensor"}, "manager": {"name": "soc-wazuh-manager"},
        "decoder": {"name": "json"}, "location": "/var/log/suricata/eve.json",
        "rule": {"id": "100120", "level": 3, "description": "fixture metadata"},
        "data": {"timestamp": "2026-11-25T08:00:00.000000Z", "event_type": "alert",
            "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 41000, "dest_port": 80,
            "proto": "TCP", "flow_id": "123456789012345678",
            "alert": {"signature_id": "9010001", "rev": "1", "signature": "fixture signature", "severity": "2"}}}}


def search(rows=None):
    rows = [hit()] if rows is None else rows
    return {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0, "skipped": 0},
            "hits": {"total": {"value": len(rows), "relation": "eq"}, "hits": rows}}


def auth():
    return {"user_name": profile().username, "roles": [profile().role_name], "backend_roles": [],
            "principal": None, "user_requested_tenant": None}


class FixtureTransport:
    def __init__(self, payload=None):
        self.payload = search() if payload is None else payload
        self.authentication = auth()
        self.calls = []
        self.failure = False

    def request(self, method, path, body):
        self.calls.append((method, path, body))
        if self.failure:
            raise OSError("SYNTHETIC_PRIVATE_TRANSPORT_EXCEPTION")
        return ReadResponse(200, encoded(self.authentication if method == "GET" else self.payload))


def commitment(payload=None, source_time=NOW - timedelta(seconds=1)):
    row = validate_search_response(profile(), window(), encoded(search() if payload is None else payload)).rows()[0]
    return EventCommitment(INDEX, row["document_id"], event_metadata_sha256(row), source_time,
                           "sha256:" + "1" * 64, "EV-E2E-999", "2" * 64, "ONLINE")


def adapter(transport, *, admissions=(), clock=lambda: NOW):
    return LiveConsoleAdapter(profile(), transport, clock=clock, fresh_for_seconds=60, admissions=admissions)


def test_construction_and_unqueried_snapshot_never_read_or_query():
    selected = FixtureTransport()
    reader = adapter(selected)
    snapshot = reader.snapshot()
    assert selected.calls == []
    assert snapshot["collection"]["status"] == "NOT_VERIFIED"
    assert snapshot["collection"]["metrics"]["alerts"] is None
    assert snapshot["current"]["alerts"] == []
    assert snapshot["current"]["expires_at"] is None


def test_runtime_claim_alone_never_exposes_a_current_alert_or_zero():
    item = hit()
    item["_source"]["data_provenance"] = "RUNTIME"
    selected = FixtureTransport(search([item]))
    reader = adapter(selected)
    reader.refresh(window())
    snapshot = reader.snapshot()
    assert [entry[0] for entry in selected.calls] == ["GET", "POST"]
    assert snapshot["meta"]["live_connected"] is True
    assert snapshot["current"]["alerts"] == []
    assert snapshot["current"]["query"]["withheld_count"] == 1
    assert snapshot["collection"]["metrics"]["alerts"] is None
    assert snapshot["collection"]["metrics"]["eps"] is None


def test_exact_empty_query_may_report_zero_in_its_declared_scope():
    reader = adapter(FixtureTransport(search([])))
    receipt = reader.refresh(window()).metadata_receipt()
    snapshot = reader.snapshot()
    assert receipt["query"]["complete"] is True
    assert snapshot["current"]["query"]["total"] == 0
    assert snapshot["collection"]["metrics"]["alerts"] == 0
    assert snapshot["meta"]["runtime_verified"] is False


def test_exact_current_source_commitment_admits_metadata_but_not_runtime_gate():
    selected = FixtureTransport()
    reader = adapter(selected, admissions=(commitment(),))
    receipt = reader.refresh(window())
    snapshot = reader.snapshot()
    assert snapshot["collection"]["metrics"]["alerts"] is None
    assert len(snapshot["current"]["alerts"]) == 1
    assert snapshot["current"]["query"]["admitted_count"] == 1
    assert snapshot["current"]["query"]["withheld_count"] == 0
    assert receipt.metadata_receipt()["alert_metric"] is None
    alert = snapshot["current"]["alerts"][0]
    assert alert["raw_event_ref"] == "sha256:" + "1" * 64
    assert alert["runtime_verified"] is False
    assert alert["investigation_available"] is False
    assert alert["timestamp"] == "2026-11-25T08:00:00.000000Z"
    assert "full_log" not in alert and "event.original" not in alert
    copied = receipt.metadata_receipt()
    copied["alerts"].clear()
    assert len(reader.snapshot()["current"]["alerts"]) == 1


@pytest.mark.parametrize("marker", ["SYNTHETIC", "UNKNOWN"])
def test_explicit_negative_marker_overrides_even_an_exact_supplied_commitment(marker):
    item = hit()
    item["_source"]["data_provenance"] = marker
    payload = search([item])
    reader = adapter(FixtureTransport(payload), admissions=(commitment(payload),))
    reader.refresh(window())
    assert reader.snapshot()["current"]["alerts"] == []
    assert reader.snapshot()["current"]["query"]["withheld_count"] == 1


def test_metadata_change_does_not_match_a_previously_reviewed_commitment():
    payload = search()
    approved = commitment(payload)
    payload["hits"]["hits"][0]["_source"]["data"]["alert"]["signature"] = "different fixture"
    reader = adapter(FixtureTransport(payload), admissions=(approved,))
    reader.refresh(window())
    assert reader.snapshot()["current"]["alerts"] == []


def test_incomplete_signature_metadata_is_withheld_even_with_exact_commitment():
    payload = search()
    del payload["hits"]["hits"][0]["_source"]["data"]["alert"]["signature_id"]
    reader = adapter(FixtureTransport(payload), admissions=(commitment(payload),))
    reader.refresh(window())
    assert reader.snapshot()["current"]["alerts"] == []


def test_current_manager_timestamp_cannot_promote_an_old_source_occurrence():
    payload = search()
    old = NOW - timedelta(hours=1)
    payload["hits"]["hits"][0]["_source"]["data"]["timestamp"] = old.isoformat()
    reader = adapter(FixtureTransport(payload), admissions=(commitment(payload, old),))
    reader.refresh(window())
    assert reader.snapshot()["current"]["alerts"] == []


def test_explicit_replay_is_withheld_even_if_both_timestamps_are_recent():
    reviewed = replace(commitment(), ingest_mode="OFFLINE_REPLAY")
    reader = adapter(FixtureTransport(), admissions=(reviewed,))
    reader.refresh(window())
    assert reader.snapshot()["current"]["alerts"] == []


def test_query_read_does_not_reapply_new_ingestion_600_second_limit():
    payload = search()
    occurred = NOW - timedelta(minutes=14)
    payload["hits"]["hits"][0]["_source"]["data"]["timestamp"] = occurred.isoformat()
    reader = adapter(FixtureTransport(payload), admissions=(commitment(payload, occurred),))
    reader.refresh(window())
    snapshot = reader.snapshot()
    assert len(snapshot["current"]["alerts"]) == 1
    assert snapshot["collection"]["metrics"]["alerts"] is None


def test_mixed_admitted_and_withheld_query_preserves_rows_without_aggregate_claims():
    other = hit()
    other["_id"] = "synthetic-document-02"
    other["_source"]["id"] = "1764057600.100121"
    payload = search([hit(), other])
    reader = adapter(FixtureTransport(payload), admissions=(commitment(payload),))
    receipt = reader.refresh(window()).metadata_receipt()
    snapshot = reader.snapshot()
    assert receipt["alert_metric"] is None
    assert snapshot["current"]["query"]["returned_count"] == 2
    assert snapshot["current"]["query"]["admitted_count"] == 1
    assert snapshot["current"]["query"]["withheld_count"] == 1
    assert len(snapshot["current"]["alerts"]) == 1
    assert all(value is None for value in snapshot["collection"]["metrics"].values())


@pytest.mark.parametrize("mode", ["RUNTIME", "", None, True])
def test_source_ingest_mode_requires_a_named_explicit_context(mode):
    with pytest.raises(ConsoleLiveError):
        replace(commitment(), ingest_mode=mode)


def test_freshness_expiry_hides_prior_alert_and_all_unmeasured_metrics():
    reader = adapter(FixtureTransport(), admissions=(commitment(),))
    reader.refresh(window())
    snapshot = reader.snapshot(NOW + timedelta(seconds=61))
    assert snapshot["collection"]["status"] == "STALE"
    assert snapshot["meta"]["live_connected"] is False
    assert snapshot["current"]["alerts"] == []
    assert snapshot["collection"]["metrics"]["alerts"] is None


def test_current_window_cannot_end_far_in_the_past():
    selected = FixtureTransport(search([]))
    reader = adapter(selected)
    older = QueryWindow(NOW - timedelta(minutes=30), NOW - timedelta(minutes=15), NOW, 10)
    with pytest.raises(ConsoleLiveError):
        reader.refresh(older)
    assert selected.calls == []


def test_query_response_time_does_not_make_old_window_fresh_again():
    values = iter((NOW, NOW + timedelta(seconds=10), NOW + timedelta(seconds=61)))
    reader = adapter(FixtureTransport(search([])), clock=lambda: next(values))
    reader.refresh(window())
    assert reader.snapshot()["collection"]["status"] == "STALE"


def test_expiry_uses_earlier_observation_window_boundary_and_is_not_extended_by_snapshot():
    observations = iter((NOW, NOW + timedelta(seconds=10)))
    reader = adapter(FixtureTransport(search([])), clock=lambda: next(observations))
    reader.refresh(window())
    first = reader.snapshot(NOW + timedelta(seconds=10))
    later = reader.snapshot(NOW + timedelta(seconds=20))
    expected = "2026-11-25T08:01:01.000000Z"
    assert first["current"]["expires_at"] == later["current"]["expires_at"] == expected
    assert first["collection"]["last_observed_at"] == "2026-11-25T08:00:11.000000Z"
    expired = reader.snapshot(NOW + timedelta(seconds=61))
    assert expired["collection"]["status"] == "STALE"
    assert expired["current"]["expires_at"] == expected


def test_failed_refresh_clears_previous_success_instead_of_falling_back():
    selected = FixtureTransport()
    reader = adapter(selected, admissions=(commitment(),))
    reader.refresh(window())
    selected.failure = True
    with pytest.raises(ConsoleLiveError) as caught:
        reader.refresh(window())
    snapshot = reader.snapshot()
    assert snapshot["collection"]["status"] == "QUERY_FAILED"
    assert snapshot["current"]["alerts"] == []
    assert snapshot["current"]["query"] is None
    assert snapshot["current"]["expires_at"] is None
    assert snapshot["collection"]["metrics"]["alerts"] is None
    assert "SYNTHETIC_PRIVATE_TRANSPORT_EXCEPTION" not in "".join(traceback.format_exception(caught.value))


def test_additional_effective_role_prevents_search():
    selected = FixtureTransport()
    selected.authentication["roles"].append("own_index")
    reader = adapter(selected)
    with pytest.raises(ConsoleLiveError):
        reader.refresh(window())
    assert [row[0] for row in selected.calls] == ["GET"]


def test_unprojected_raw_field_rejects_query_without_echoing_private_body():
    payload = search()
    payload["hits"]["hits"][0]["_source"]["full_log"] = "SYNTHETIC_PRIVATE_RAW_CONTENT"
    reader = adapter(FixtureTransport(payload))
    with pytest.raises(ConsoleLiveError) as caught:
        reader.refresh(window())
    assert "SYNTHETIC_PRIVATE_RAW_CONTENT" not in "".join(traceback.format_exception(caught.value))
    assert reader.snapshot()["collection"]["metrics"]["alerts"] is None


def test_snapshot_clock_callback_exception_is_fixed_and_content_free():
    def failed_clock():
        raise ValueError("SYNTHETIC_PRIVATE_CLOCK_CONTENT")

    reader = adapter(FixtureTransport(), clock=failed_clock)
    with pytest.raises(ConsoleLiveError) as caught:
        reader.snapshot()
    assert "SYNTHETIC_PRIVATE_CLOCK_CONTENT" not in "".join(traceback.format_exception(caught.value))


@pytest.mark.parametrize("mutate", [
    lambda body: body.update(timed_out=True),
    lambda body: body["hits"]["total"].update(relation="gte"),
    lambda body: body["hits"]["total"].update(value=2),
    lambda body: body["_shards"].update(failed=1),
])
def test_incomplete_search_never_produces_connected_zero(mutate):
    body = search([])
    mutate(body)
    reader = adapter(FixtureTransport(body))
    with pytest.raises(ConsoleLiveError):
        reader.refresh(window())
    assert reader.snapshot()["collection"]["status"] == "QUERY_FAILED"


def verified(tmp_path, **changes):
    values = dict(profile=profile(), ca_file=tmp_path / "synthetic-ca.pem", ca_sha256="1" * 64,
        leaf_der_sha256=hashlib.sha256(b"synthetic-peer-cert").hexdigest(),
        username=profile().username, password=SecretStr("SYNTHETIC_PRIVATE_TEST_PASSWORD"))
    values.update(changes)
    return VerifiedWazuhReader(**values)


def test_verified_transport_configuration_does_not_open_files_or_network(tmp_path, monkeypatch):
    def forbidden(*_, **__):
        raise AssertionError("NO_CONSTRUCTION_IO")

    monkeypatch.setattr(console_live, "_checked_path", forbidden)
    monkeypatch.setattr(console_live.socket, "create_connection", forbidden)
    selected = verified(tmp_path)
    assert "SYNTHETIC_PRIVATE_TEST_PASSWORD" not in repr(selected)


def fake_connection(monkeypatch, *, peer=b"synthetic-peer-cert", status=200, headers=None, body=b"{}"):
    calls, sockets = [], []

    class FakeSocket:
        def getpeercert(self, binary_form):
            return peer

        def settimeout(self, value):
            assert 0 < value <= 8

        def shutdown(self, _mode):
            pass

        def close(self):
            pass

    class FakeConnection:
        def __init__(self, **_kwargs):
            self.sock = FakeSocket()
            self.opened = [self.sock]
            self.closed = False
            self.offset = 0
            sockets.append(self)

        def connect(self):
            pass

        def request(self, *args, **kwargs):
            calls.append((args, kwargs))

        def getresponse(self):
            self.status = status
            return self

        def getheader(self, name, default=None):
            return (headers or {"Content-Type": "application/json"}).get(name, default)

        def read1(self, count):
            value = body[self.offset:self.offset + count]
            self.offset += len(value)
            return value

        def close(self):
            self.closed = True

    monkeypatch.setattr(VerifiedWazuhReader, "_context", lambda _self: SimpleNamespace())
    monkeypatch.setattr(console_live, "_PinnedConnection", FakeConnection)
    return calls, sockets


def test_leaf_pin_is_verified_before_credentials_are_sent(tmp_path, monkeypatch):
    calls, sockets = fake_connection(monkeypatch, peer=b"wrong-synthetic-cert")
    with pytest.raises(ConsoleLiveError, match="LIVE_TLS_LEAF_DIFFERS"):
        verified(tmp_path).request("GET", AUTH_PATH, None)
    assert calls == [] and sockets[0].closed


def test_transport_reads_only_exact_metadata_search_and_never_follows_redirect(tmp_path, monkeypatch):
    calls, sockets = fake_connection(monkeypatch, status=302, body=b"SYNTHETIC_PRIVATE_ERROR_BODY")
    response = verified(tmp_path).request("POST", search_path(profile()), encoded(build_search_query(profile(), window())))
    assert response.status == 302 and response.body == b""
    assert len(calls) == 1 and sockets[0].closed


@pytest.mark.parametrize("kind", ["compressed", "short-body", "declared-over-limit", "non-json"])
def test_response_completeness_and_bounds_are_enforced(tmp_path, monkeypatch, kind):
    headers = {"Content-Type": "application/json"}
    if kind == "compressed":
        headers["Content-Encoding"] = "gzip"
    elif kind == "short-body":
        headers["Content-Length"] = "10"
    elif kind == "declared-over-limit":
        headers["Content-Length"] = str(console_live.MAX_RESPONSE_BYTES + 1)
    else:
        headers["Content-Type"] = "text/plain"
    _, sockets = fake_connection(monkeypatch, headers=headers)
    with pytest.raises(ConsoleLiveError):
        verified(tmp_path).request("GET", AUTH_PATH, None)
    assert sockets[0].closed


@pytest.mark.parametrize("method,path", [
    ("PUT", "/some-index/_doc/x"), ("GET", "/_plugins/_security/api/internalusers"),
    ("POST", "/wazuh-alerts-*/_search"), ("POST", "/unreviewed-index/_search"),
])
def test_unapproved_request_is_refused_before_ca_or_network(tmp_path, monkeypatch, method, path):
    def forbidden(*_, **__):
        raise AssertionError("UNAPPROVED_REQUEST_MUST_NOT_OPEN_CA")

    monkeypatch.setattr(VerifiedWazuhReader, "_context", forbidden)
    with pytest.raises(ConsoleLiveError):
        verified(tmp_path).request(method, path, b"{}" if method != "GET" else None)


def test_ca_content_pin_mismatch_is_refused_before_ssl_or_network(tmp_path):
    path = tmp_path / "synthetic-ca.pem"
    path.write_bytes(b"SYNTHETIC_PUBLIC_CA_FIXTURE_NOT_A_CERTIFICATE")
    with pytest.raises(ConsoleLiveError, match="LIVE_CA_COMMITMENT_DIFFERS"):
        verified(tmp_path, ca_file=path)._context()
