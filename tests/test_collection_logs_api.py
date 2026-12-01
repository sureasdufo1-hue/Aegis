"""Local read capability boundary; synthetic source, no Docker or Lab execution."""
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

import dashboard.app as api
from dashboard.collection_logs import FixedDockerWazuhLogReader


@pytest.fixture
def logs(monkeypatch):
    calls = []
    response = {"schema_version": 1, "scope": "LOCAL_WAZUH_COLLECTION_LOGS_ONLY", "rows": [],
                "status": "UNAVAILABLE", "model_calls": 0, "actions_created": 0}
    reader = object.__new__(FixedDockerWazuhLogReader)

    def read(self):
        assert self is reader
        calls.append("FIXED_LOCAL_READ")
        return deepcopy(response)

    monkeypatch.setattr(FixedDockerWazuhLogReader, "read", read)
    monkeypatch.setattr(api, "_COLLECTION_LOG_READER", reader)
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 56000)) as client:
        yield client, calls, response


def test_explicit_local_get_uses_fixed_reader_and_no_store(logs):
    client, calls, response = logs
    got = client.get("/api/console/collection-logs")
    assert got.status_code == 200 and got.json() == response
    assert got.headers["cache-control"] == "no-store"
    assert calls == ["FIXED_LOCAL_READ"]


@pytest.mark.parametrize("query,headers,status", [
    ("?path=/private/secret", {}, 400),
    ("?container=other", {}, 400),
    ("", {"Origin": "https://outside.invalid"}, 403),
    ("", {"Sec-Fetch-Site": "cross-site"}, 403),
    ("", {"Host": "attacker.invalid"}, 403),
])
def test_client_cannot_select_a_source_or_borrow_the_local_capability(logs, query, headers, status):
    client, calls, _ = logs
    assert client.get("/api/console/collection-logs" + query, headers=headers).status_code == status
    assert calls == []


def test_unknown_write_and_unconfigured_or_busy_reader_never_execute_a_source(logs, monkeypatch):
    client, calls, _ = logs
    assert client.post("/api/console/collection-logs", json={"command": "anything"}).status_code == 403
    monkeypatch.setattr(api, "_COLLECTION_LOG_READER", None)
    assert client.get("/api/console/collection-logs").status_code == 503
    api._COLLECTION_LOG_LOCK.acquire()
    try:
        assert client.get("/api/console/collection-logs").status_code == 409
    finally:
        api._COLLECTION_LOG_LOCK.release()
    assert calls == []


def test_http_configuration_cannot_pass_an_arbitrary_callable():
    with pytest.raises(ValueError, match="EXPLICIT_LOCAL_WAZUH_LOG_READER_REQUIRED"):
        api.configure_collection_logs(dict)
