"""Synthetic auth-source integration. No actual authentication or model calls."""
from copy import deepcopy
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_auth_observations import NOW, raw, snapshot
from test_observation_intelligence import build, work

import dashboard.app as api
from analyzer.ai.observation_briefing import prepare_observation_briefing
from dashboard.auth_observations import authentication_observation_context
from dashboard.collection_logs import FixedDockerWazuhLogReader
from dashboard.investigation_work import WorkStore, WorkUnavailable, _context

BASE = "/api/console/investigation-work"
HEADERS = {"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}


@pytest.fixture
def system(tmp_path, monkeypatch):
    old = api._WORK_CONSOLE.store
    value, clock, calls = snapshot([raw("5760")]), {"now": NOW}, []
    monkeypatch.setattr(api, "_console_query_now", lambda: clock["now"])
    monkeypatch.setattr(api, "_CONSOLE_LIVE_ADAPTER", None)
    monkeypatch.setattr(api, "_COLLECTION_AUTH_SNAPSHOT", None)
    monkeypatch.setattr(api, "_COLLECTION_SERVICE_SNAPSHOT", None)
    reader = object.__new__(FixedDockerWazuhLogReader)
    monkeypatch.setattr(api, "_COLLECTION_LOG_READER", reader)

    def read(_self):
        calls.append("EXPLICIT_READ")
        return {"schema_version": 1, "status": "AVAILABLE", "scope": "LOCAL_WAZUH_COLLECTION_LOGS_ONLY",
                "authentication_observations": deepcopy(value), "rows": []}

    monkeypatch.setattr(FixedDockerWazuhLogReader, "read", read)
    path = tmp_path / "work.json"
    api.configure_investigation_work(WorkStore(path))
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    yield client, clock, calls, value, path
    api.configure_investigation_work(old)


def test_auth_read_explicit_intake_duplicate_expiry_and_report_preserve_boundaries(system):
    client, clock, calls, value, path = system
    body = {"subject_type": "observation", "subject_id": value["rows"][0]["id"], "origin": "unverified",
            "actor": "Synthetic reviewer", "reason": "Synthetic authentication source investigation"}
    assert client.post(BASE, json=body, headers=HEADERS).status_code != 200
    assert calls == []
    client.get("/api/console/collection-logs")
    response = client.post(BASE, json=body, headers=HEADERS)
    assert response.status_code == 200, response.text
    stored = response.json()["work"]
    wid = stored["work_id"]
    assert stored["context"]["signals"] == [] and stored["context"]["source_origin"] == "NOT_VERIFIED"
    observation = stored["context"]["native_facts"]["observation"]
    assert observation["location"] == "/var/log/auth.log" and observation["auth_outcome"] == "FAILURE"
    assert stored["context"]["native_facts"]["counts_as_accepted_alert"] is False
    before = path.read_bytes()
    assert client.post(BASE, json=body, headers=HEADERS).json()["work"]["work_id"] == wid
    assert path.read_bytes() == before and calls == ["EXPLICIT_READ"]
    clock["now"] += timedelta(seconds=61)
    assert client.post(BASE, json=body, headers=HEADERS).status_code != 200
    assert client.get(BASE + "/" + wid).json()["work"]["source_binding_status"] == "UNAVAILABLE"
    report = client.get(BASE + "/" + wid + "/report")
    assert report.status_code == 200 and "FAILURE" in report.json()["report_markdown"]
    assert "NOT_VERIFIED" in report.json()["report_markdown"] and calls == ["EXPLICIT_READ"]
    assert WorkStore(path).get(wid)["latest"]["context"] == stored["context"]


@pytest.mark.parametrize("rule", ["5715", "5716", "5760"])
def test_auth_intelligence_and_model_input_keep_wazuh_classification_and_missing_source_facts(rule):
    value = snapshot([raw(rule)])
    context = authentication_observation_context(value, value["rows"][0]["id"], now=NOW)
    selected = work()
    selected["context"] = context
    result = build(selected, now=NOW)
    native = result["observation"]
    assert native["location"] == "/var/log/auth.log"
    assert native["index"] is native["document_id"] is native["timestamp"] is None
    assert native["outcome_authority"] == "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT"
    assert result["incident_verdict"] == "UNRESOLVED"
    prepared = prepare_observation_briefing(result, reviewed_knowledge=[])
    observation = prepared["context"]["selected_observation"]
    assert observation["auth_outcome"] == native["auth_outcome"]
    assert observation["source_location_kind"] == "AUTH_LOG" and "/var/log/auth.log" not in str(prepared["context"])
    assert prepared["model_executed"] is False


@pytest.mark.parametrize("mutation", ["other_path", "other_field", "wrong_agent", "wrong_scope", "asset"])
def test_fixed_auth_location_does_not_relax_general_sensitive_path_policy(mutation):
    value = snapshot()
    context = authentication_observation_context(value, value["rows"][0]["id"], now=NOW)
    native = context["native_facts"]["observation"]
    if mutation == "other_path":
        native["location"] = "/etc/shadow"
    elif mutation == "other_field":
        native["other_path"] = "/var/log/auth.log"
    elif mutation == "wrong_agent":
        native["agent_id"] = "001"
    elif mutation == "wrong_scope":
        native["source_scope"] = "OTHER_SOURCE"
    else:
        context["subject_type"] = "asset"
    with pytest.raises(WorkUnavailable):
        _context(context)
