"""Synthetic Manager metadata integration; no actual source or model execution."""
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from test_console_live import NOW as SENSOR_NOW
from test_console_live import FixtureTransport, adapter
from test_observation_intelligence import asset, build, case, work

import dashboard.app as api
from analyzer.ai.observation_briefing import prepare_observation_briefing
from dashboard.collection_logs import FixedDockerWazuhLogReader
from dashboard.investigation_work import WorkStore
from dashboard.observation_intelligence import ObservationIntelligenceUnavailable
from dashboard.service_observations import RAW_KEYS, build_service_observations

NOW = datetime(2026, 11, 29, 1, tzinfo=UTC)
BASE = "/api/console/investigation-work"
HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


def service_row():
    return {"id": "obs-" + "e" * 64, "source_scope": "MANAGER_WEB_ACCESS_METADATA_ONLY",
            "identity_basis": "MANAGER_EVENT_AND_SOURCE_IDENTITY", "manager_name": "soc-wazuh-manager",
            "manager_alert_id": "1795913999.1234", "agent_id": "002", "agent_name": "soc-victim",
            "agent_ip": "10.77.30.20", "rule_id": "100130", "native_level": 3,
            "location": "journald", "decoder": "soc-lab-python-http", "index": None, "document_id": None,
            "http_method": "HEAD", "http_status": 200, "src_ip": "10.77.20.20",
            "timestamp": None, "manager_timestamp": "2026-11-29T00:59:59Z",
            "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
            "incident_verdict": "UNRESOLVED"}


def service_snapshot():
    return build_service_observations([{key: service_row()[key] for key in RAW_KEYS}],
                                      observed_at=NOW, source_available=True)


@pytest.fixture
def system(tmp_path, monkeypatch):
    old_store = api._WORK_CONSOLE.store
    clock, calls = {"now": NOW}, []
    snapshot = service_snapshot()
    reader = object.__new__(FixedDockerWazuhLogReader)
    monkeypatch.setattr(api, "_COLLECTION_LOG_READER", reader)
    monkeypatch.setattr(api, "_COLLECTION_SERVICE_SNAPSHOT", None)
    monkeypatch.setattr(api, "_CONSOLE_LIVE_ADAPTER", None)
    monkeypatch.setattr(api, "_CONSOLE_REVIEW_EXPIRES", None)
    monkeypatch.setattr(api, "_console_query_now", lambda: clock["now"])

    def read(_self):
        calls.append("EXPLICIT_FIXED_READ")
        return {"schema_version": 1, "scope": "LOCAL_WAZUH_COLLECTION_LOGS_ONLY",
                "status": "AVAILABLE", "service_observations": deepcopy(snapshot), "rows": []}

    monkeypatch.setattr(FixedDockerWazuhLogReader, "read", read)
    api.configure_investigation_work(WorkStore(tmp_path / "work.json"))
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    yield client, clock, calls, snapshot, tmp_path / "work.json"
    api.configure_investigation_work(old_store)


def body():
    return {"subject_type": "observation", "subject_id": service_snapshot()["rows"][0]["id"], "origin": "unverified",
            "actor": "Synthetic analyst", "reason": "Synthetic service metadata investigation"}


def test_explicit_service_read_intake_duplicate_expiry_report_and_restart(system):
    client, clock, calls, _, path = system
    assert client.post(BASE, json=body(), headers=HEADERS).status_code != 200
    assert calls == []
    assert client.get("/api/console/collection-logs").status_code == 200
    result = client.post(BASE, json=body(), headers=HEADERS)
    assert result.status_code == 200, result.text
    stored = result.json()["work"]
    wid = stored["work_id"]
    context = stored["context"]
    assert context["source_origin"] == "NOT_VERIFIED" and context["signals"] == []
    assert context["native_facts"]["observation"]["index"] is None
    assert context["native_facts"]["observation"]["timestamp"] is None
    assert context["native_facts"]["counts_as_accepted_alert"] is False
    before = path.read_bytes()
    assert client.post(BASE, json=body(), headers=HEADERS).json()["work"]["work_id"] == wid
    assert path.read_bytes() == before and calls == ["EXPLICIT_FIXED_READ"]
    clock["now"] += timedelta(seconds=61)
    assert client.post(BASE, json=body(), headers=HEADERS).status_code != 200
    assert client.get(BASE + "/" + wid).json()["work"]["source_binding_status"] == "UNAVAILABLE"
    report = client.get(BASE + "/" + wid + "/report")
    assert report.status_code == 200 and "100130" in report.json()["report_markdown"]
    assert "NOT_VERIFIED" in report.json()["report_markdown"]
    assert calls == ["EXPLICIT_FIXED_READ"]
    assert WorkStore(path).get(wid)["latest"]["context"] == context


def test_failed_read_clears_intake_and_forged_source_facts_are_rejected(system):
    client, _, calls, snapshot, _ = system
    client.get("/api/console/collection-logs")
    assert client.post(BASE, json={**body(), "native_facts": service_row()}, headers=HEADERS).status_code == 422
    assert client.post(BASE, json={**body(), "origin": "measured"}, headers=HEADERS).status_code != 200
    snapshot.update(status="UNAVAILABLE", rows=[])
    client.get("/api/console/collection-logs")
    assert client.post(BASE, json=body(), headers=HEADERS).status_code != 200
    assert calls == ["EXPLICIT_FIXED_READ", "EXPLICIT_FIXED_READ"]


def test_busy_service_read_does_not_block_independent_sensor_cache(system, monkeypatch):
    client, _, calls, _, _ = system
    transport = FixtureTransport()
    monkeypatch.setattr(api, "_console_query_now", lambda: SENSOR_NOW)
    monkeypatch.setattr(api, "_console_monotonic", lambda: 100.0)
    api.configure_console_live(adapter(transport, clock=lambda: SENSOR_NOW),
                               review_expires_at=SENSOR_NOW + timedelta(hours=1))
    row = client.get("/api/console/overview").json()["received"]["rows"][0]
    before_queries = len(transport.calls)
    api._COLLECTION_LOG_LOCK.acquire()
    try:
        response = client.post(BASE, json={**body(), "subject_id": row["id"]}, headers=HEADERS)
        assert response.status_code == 200, response.text
        assert client.post(BASE, json=body(), headers=HEADERS).status_code != 200
    finally:
        api._COLLECTION_LOG_LOCK.release()
    assert calls == [] and len(transport.calls) == before_queries


def test_service_intelligence_preserves_missing_source_identity_and_binds_agent_address_as_candidate():
    selected = work()
    selected["context"]["native_facts"]["observation"] = service_row()
    selected["context"]["observed_at"] = None
    result = build(selected, details=[asset()], cases=[case()], now=NOW)
    row = result["observation"]
    assert row["index"] is row["document_id"] is row["timestamp"] is None
    assert row["http_method"] == "HEAD" and row["http_status"] == 200
    assert row["dst_ip"] is None and row["agent_ip"] == "10.77.30.20"
    assert result["assets"][0]["matched_addresses"] == [
        {"address": "10.77.30.20", "observation_field": "agent_ip"}]
    assert any(row["id"] == "service-source-scope" for row in result["unknowns"])
    prepared = prepare_observation_briefing(result, reviewed_knowledge=[])
    assert prepared["context"]["selected_observation"]["http_method"] == "HEAD"
    assert prepared["context"]["selected_observation"]["index"] is None
    assert prepared["model_executed"] is False
    assert "HEAD/200" in result["references"][0]["text"]


@pytest.mark.parametrize("changes", [{"agent_id": "001"}, {"index": "synthetic-index"},
                                     {"timestamp": "2026-11-29T00:59:59Z"}, {"http_status": True},
                                     {"decoder": "json"}, {"rule_id": "100100"}])
def test_service_metadata_cannot_impersonate_sensor_or_invent_source_coordinates(changes):
    selected = work()
    selected["context"]["native_facts"]["observation"] = {**service_row(), **changes}
    with pytest.raises(ObservationIntelligenceUnavailable):
        build(selected, now=NOW)
