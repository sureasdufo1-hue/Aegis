"""API regression checks for separation of recorded and synthetic evidence."""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import dashboard.app as dashboard_app


def event(sid=9000001, origin=None, timestamp="2026-11-23T00:00:00Z"):
    data = {
        "timestamp": timestamp, "event_type": "alert",
        "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "proto": "TCP",
        "src_port": 12345, "dest_port": 80,
        "alert": {"signature_id": sid, "signature": "Lab event", "severity": 2},
    }
    if origin:
        data["data_provenance"] = origin
    return data


@pytest.fixture
def client(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    eve = tmp_path / "eve.json"
    snort = tmp_path / "snort.txt"
    eve.write_text("", encoding="utf-8")
    snort.write_text("", encoding="utf-8")
    monkeypatch.setattr(dashboard_app, "SURICATA_LOG", eve)
    monkeypatch.setattr(dashboard_app, "SNORT_LOG", snort)
    monkeypatch.setattr(dashboard_app, "_cached_incidents", None)
    monkeypatch.setattr(dashboard_app, "_cached_incidents_serialized", None)
    return TestClient(dashboard_app.app)


def write_events(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")


def test_default_excludes_synthetic_and_preserves_unknown(client):
    write_events(dashboard_app.SURICATA_LOG, [event(), event(origin="SYNTHETIC")])
    write_events(Path("logs/synthetic/suricata/eve.json"), [event(origin="RUNTIME")])
    normal = client.get("/api/events").json()
    assert [e["data_provenance"] for e in normal] == ["UNKNOWN"]
    opted_in = client.get("/api/events?include_synthetic=true").json()
    assert len(opted_in) == 3
    assert sum(e["data_provenance"] == "SYNTHETIC" for e in opted_in) == 2
    assert client.get("/api/stats").json()["total_alerts"] == 1
    assert client.get("/api/stats?include_synthetic=true").json()["total_alerts"] == 3
    assert client.get("/api/stats").json()["total_alerts"] == 1


def test_event_list_and_detail_have_stable_identity(client):
    write_events(dashboard_app.SURICATA_LOG, [event()])
    first = client.get("/api/events").json()[0]
    assert client.get(f"/api/events/{first['id']}").json()["id"] == first["id"]
    assert client.get("/api/alerts").json()[0]["id"] == first["id"]


def test_synthetic_stage_cannot_escalate_recorded_incident(client):
    write_events(dashboard_app.SURICATA_LOG, [event(origin="RUNTIME")])
    write_events(Path("logs/synthetic/suricata/eve.json"), [event(sid=9010001, origin="SYNTHETIC")])
    assert client.get("/api/incidents?include_synthetic=true").json() == []
    assert client.get("/api/incidents").json() == []


def test_health_only_describes_app_liveness(client):
    data = client.get("/health").json()
    assert data["status"] == "healthy"
    assert data["scope"] == "application_liveness"
    assert data["pipeline_status"] == "NOT VERIFIED"
    assert data["runtime_verified"] is False
