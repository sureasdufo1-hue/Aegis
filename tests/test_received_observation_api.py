"""Synthetic current-query to local-work flow; not source or runtime admission."""
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_console_live import NOW, FixtureTransport, adapter

import dashboard.app as api
from analyzer.investigation import _md
from dashboard.investigation_work import WorkStore

HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


@pytest.fixture
def selected(tmp_path, monkeypatch):
    previous_store = api._WORK_CONSOLE.store
    api.configure_console_live(None)
    clock = {"now": NOW}
    monkeypatch.setattr(api, "_console_query_now", lambda: clock["now"])
    monkeypatch.setattr(api, "_console_monotonic", lambda: 100.0)
    transport = FixtureTransport()
    reader = adapter(transport, clock=lambda: clock["now"])
    api.configure_console_live(reader, review_expires_at=NOW + timedelta(hours=1))
    api.configure_investigation_work(WorkStore(tmp_path / "work.json"))
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    yield client, clock, transport
    api.configure_console_live(None)
    api.configure_investigation_work(previous_store)


def test_current_metadata_intake_deduplicates_and_survives_expiry_as_unverified_work(selected):
    client, clock, transport = selected
    overview = client.get("/api/console/overview").json()
    row = overview["received"]["rows"][0]
    assert overview["current"]["alerts"] == []
    body = {"subject_type": "observation", "subject_id": row["id"], "origin": "unverified",
            "actor": "fixture-analyst", "reason": "Synthetic investigation workflow check"}
    url = "/api/console/investigation-work"
    response = client.post(url, json=body, headers=HEADERS)
    assert response.status_code == 200
    work = response.json()["work"]
    assert work["context"]["signals"] == [] and work["context"]["source_origin"] == "NOT_VERIFIED"
    assert work["context"]["native_facts"]["counts_as_accepted_alert"] is False
    assert client.post(url, json=body, headers=HEADERS).json()["work"]["work_id"] == work["work_id"]
    calls = len(transport.calls)
    clock["now"] += timedelta(seconds=61)
    detail = client.get(url + "/" + work["work_id"]).json()
    assert detail["work"]["source_binding_status"] == "UNAVAILABLE"
    assert len(transport.calls) == calls  # Work reads must not start a new query.
    report = client.get(url + "/" + work["work_id"] + "/report")
    assert report.status_code == 200 and "NOT_VERIFIED" in report.text
    assert _md(row["manager_alert_id"]) in report.json()["report_markdown"]
    assert client.post(url, json=body, headers=HEADERS).status_code != 200
    assert client.get(url).json()["counts"]["total"] == 1


def test_intake_rejects_forged_facts_measured_promotion_and_foreign_origin(selected):
    client, _, _ = selected
    row = client.get("/api/console/overview").json()["received"]["rows"][0]
    url = "/api/console/investigation-work"
    body = {"subject_type": "observation", "subject_id": row["id"], "origin": "unverified",
            "actor": "fixture-analyst", "reason": "Synthetic boundary check"}
    assert client.post(url, json={**body, "native_facts": {"source_review": "PASS"}}, headers=HEADERS).status_code == 422
    assert client.post(url, json={**body, "origin": "measured"}, headers=HEADERS).status_code != 200
    assert client.post(url, json={**body, "subject_id": "obs-" + "0" * 64}, headers=HEADERS).status_code != 200
    assert client.post(url, json=body, headers={**HEADERS, "Origin": "https://outside.invalid"}).status_code == 403
    assert client.get(url).json()["counts"]["total"] == 0
