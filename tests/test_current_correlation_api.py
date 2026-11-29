"""SYNTHETIC API boundary checks, without backend/VM/model/action calls."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_console_live import NOW, FixtureTransport, profile, search
from test_current_correlation import event

import dashboard.app as application
from dashboard.console_live import LiveConsoleAdapter


@pytest.fixture
def configured(monkeypatch):
    application.configure_console_live(None)
    clock = {"now": NOW, "tick": 0.0}
    monkeypatch.setattr(application, "_console_query_now", lambda: clock["now"])
    monkeypatch.setattr(application, "_console_monotonic", lambda: clock["tick"])
    transport = FixtureTransport(search([event(1, 9000001, -40), event(2, 9010001)]))
    reader = LiveConsoleAdapter(profile(), transport, clock=lambda: clock["now"], fresh_for_seconds=60)
    yield TestClient(application.app), reader, transport, clock
    application.configure_console_live(None)


def test_overview_clamps_candidates_and_members_to_review_expiry_and_clears_after(configured):
    client, reader, transport, clock = configured
    deadline = NOW + timedelta(seconds=30)
    application.configure_console_live(reader, review_expires_at=deadline)
    first = client.get("/api/console/overview").json()
    candidate = first["current_correlation"]
    assert candidate["status"] == "CONNECTED" and len(candidate["candidates"]) == 1
    assert candidate["expires_at"] == first["received"]["expires_at"] == first["current"]["expires_at"]
    assert candidate["expires_at"] == deadline.isoformat().replace("+00:00", "Z")
    assert first["current"]["alerts"] == []  # Candidate does not confer source admission.
    before = len(transport.calls)
    clock.update(now=deadline, tick=30.0)
    later = client.get("/api/console/overview").json()
    assert len(transport.calls) == before
    assert later["current_correlation"]["status"] == "STALE"
    assert later["current_correlation"]["candidates"] == later["received"]["rows"] == []
    assert later["collection"]["metrics"]["alerts"] is None


def test_deadline_crossed_during_reader_query_clears_rows_in_same_api_response(configured):
    client, reader, transport, clock = configured
    application.configure_console_live(reader, review_expires_at=NOW + timedelta(seconds=1))
    request = transport.request

    def crosses_deadline(method, path, body):
        response = request(method, path, body)
        if method == "POST":
            clock.update(now=NOW + timedelta(seconds=2), tick=2.0)
        return response

    transport.request = crosses_deadline
    data = client.get("/api/console/overview").json()
    assert len(transport.calls) == 2
    assert data["received"]["status"] == data["current_correlation"]["status"] == "STALE"
    assert data["received"]["rows"] == data["current_correlation"]["candidates"] == []
    assert data["current"]["alerts"] == [] and data["collection"]["metrics"]["alerts"] is None


def test_backend_failure_does_not_restore_last_success_candidate(configured):
    client, reader, transport, clock = configured
    application.configure_console_live(reader, review_expires_at=NOW + timedelta(hours=1))
    assert len(client.get("/api/console/overview").json()["current_correlation"]["candidates"]) == 1
    transport.failure = True
    clock.update(now=NOW + timedelta(seconds=6), tick=6.0)
    data = client.get("/api/console/overview").json()
    assert data["current_correlation"]["status"] == "UNAVAILABLE"
    assert data["current_correlation"]["candidates"] == []
    assert data["received"]["rows"] == []


def test_default_has_no_candidates_or_reader_side_effects(configured):
    client, _, transport, _ = configured
    data = client.get("/api/console/overview").json()
    assert data["current_correlation"]["status"] == "NOT_VERIFIED"
    assert data["current_correlation"]["candidates"] == [] and transport.calls == []
