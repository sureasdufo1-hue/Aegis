"""SYNTHETIC bounded-reader API integration; no actual account/backend proof."""
from datetime import UTC, datetime, timedelta
import json

from fastapi.testclient import TestClient
import pytest

import dashboard.app as dashboard_app
from dashboard.console_live import LiveConsoleAdapter, ReadResponse
from dashboard.wazuh_reader_profile import ReaderProfile

NOW = datetime(2026, 11, 25, 9, 0, tzinfo=UTC)


class FakeReader:
    def __init__(self, profile):
        self.profile, self.calls, self.fail = profile, [], False

    def request(self, method, path, body):
        self.calls.append((method, path))
        if method == "GET":
            return ReadResponse(200, json.dumps({"user_name": self.profile.username,
                "roles": [self.profile.role_name], "backend_roles": []}).encode())
        if self.fail:
            return ReadResponse(503, b'{"error":"SYNTHETIC_PRIVATE_BACKEND_CONTENT"}')
        return ReadResponse(200, json.dumps({"timed_out": False,
            "_shards": {"total": 2, "successful": 2, "failed": 0, "skipped": 0},
            "hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}).encode())


@pytest.fixture
def configured(monkeypatch):
    dashboard_app.configure_console_live(None)
    times = {"now": NOW, "monotonic": 100.0}
    monkeypatch.setattr(dashboard_app, "_console_query_now", lambda: times["now"])
    monkeypatch.setattr(dashboard_app, "_console_monotonic", lambda: times["monotonic"])
    profile = ReaderProfile("synthetic_reader", "synthetic_role", ("wazuh-alerts-4.x-2026.11.25",))
    transport = FakeReader(profile)
    adapter = LiveConsoleAdapter(profile, transport, clock=lambda: times["now"], fresh_for_seconds=60)
    dashboard_app.configure_console_live(adapter, review_expires_at=NOW + timedelta(hours=1))
    client = TestClient(dashboard_app.app)
    yield client, transport, times
    dashboard_app.configure_console_live(None)


def test_on_request_query_receipt_never_promotes_history_or_sensor_health(configured):
    client, transport, _ = configured
    reply = client.get("/api/console/overview")
    assert reply.status_code == 200
    data = reply.json()
    assert data["meta"]["live_connected"] is True
    assert data["meta"]["runtime_verified"] is False
    assert data["collection"]["status"] == "QUERY_CONNECTED"
    assert data["collection"]["metrics"] == {"alerts": 0, "eps": None, "active_sensors": None, "blocked": None}
    assert data["current"]["alerts"] == []
    assert data["current"]["expires_at"] == "2026-11-25T09:01:00Z" or data["current"]["expires_at"] == "2026-11-25T09:01:00.000Z"
    assert data["historical"]["alert_count"] == len(data["alerts"]) == 5
    assert data["historical"]["case_count"] == len(data["cases"]) == 3
    assert len(transport.calls) == 2
    assert reply.headers["Cache-Control"] == "no-store"


def test_query_failure_clears_previous_zero_and_preserves_history(configured):
    client, transport, times = configured
    assert client.get("/api/console/overview").json()["collection"]["metrics"]["alerts"] == 0
    transport.fail = True
    times["monotonic"] += 6
    times["now"] += timedelta(seconds=6)
    reply = client.get("/api/console/overview")
    data = reply.json()
    assert data["meta"]["live_connected"] is False
    assert data["collection"]["status"] == "QUERY_FAILED"
    assert data["collection"]["metrics"]["alerts"] is None
    assert data["current"]["query"] is None and data["current"]["alerts"] == []
    assert data["historical"]["alert_count"] == 5
    assert "SYNTHETIC_PRIVATE_BACKEND_CONTENT" not in reply.text


def test_review_expiry_disables_requests_and_current_metrics(configured):
    client, transport, times = configured
    client.get("/api/console/overview")
    count = len(transport.calls)
    times["now"] = NOW + timedelta(hours=1)
    times["monotonic"] += 3600
    data = client.get("/api/console/overview").json()
    assert len(transport.calls) == count
    assert data["collection"]["status"] == "STALE"
    assert data["collection"]["metrics"]["alerts"] is None
    assert data["current"]["alerts"] == [] and data["current"]["expires_at"] is None


def test_burst_refresh_does_not_renew_receipt_or_repeat_backend_requests(configured):
    client, transport, times = configured
    first = client.get("/api/console/overview").json()
    times["now"] += timedelta(seconds=1)
    times["monotonic"] += 1
    second = client.get("/api/console/overview").json()
    assert len(transport.calls) == 2
    assert second["collection"]["last_observed_at"] == first["collection"]["last_observed_at"]
    assert second["current"]["expires_at"] == first["current"]["expires_at"]


def test_no_public_configuration_endpoint_can_change_reader(configured):
    client, transport, _ = configured
    reply = client.post("/api/console/configure", json={"username": "admin", "endpoint": "https://invalid"})
    assert reply.status_code == 403
    assert reply.json()["detail"] == "LEGACY_WRITE_ENDPOINT_DISABLED"
    assert transport.calls == []


def test_unconfigured_default_keeps_current_unknown_and_never_opens_reader():
    dashboard_app.configure_console_live(None)
    data = TestClient(dashboard_app.app).get("/api/console/overview").json()
    assert data["meta"]["live_connected"] is False
    assert data["collection"]["metrics"]["alerts"] is None
    assert "current" not in data
