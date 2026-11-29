"""Synthetic private-file and guarded API checks, never native ELK acceptance."""
import json
from datetime import UTC, datetime, timedelta
from hashlib import sha256

import pytest
from fastapi.testclient import TestClient

from dashboard.host_elk import HostElkUnavailable, load_host_elk


def fixture(tmp_path):
    def put(name, value):
        p = tmp_path / name
        p.write_bytes(value if type(value) is bytes else json.dumps(value).encode())
        return {"path": str(p), "sha256": sha256(p.read_bytes()).hexdigest()}
    now = datetime(2030, 1, 1, tzinfo=UTC)
    ca = put("ca.crt", b"SYNTHETIC PINNED CA BYTES; no TLS transport constructed")
    credentials = put("credential.json", {"username": "soc_metadata_reader", "password": "synthetic-test-only-value"})
    value = {"schema_version": 1, "endpoint": "https://127.0.0.1:9201", "ca_file": ca,
             "credential_file": credentials,
             "indices": [".ds-logs-wazuh.alert-default-2030.01.01-000001"],
             "expected_roles": ["soc_metadata_reader"], "review_expires_at": (now + timedelta(hours=1)).isoformat(),
             "provenance": "SYNTHETIC", "window_seconds": 900, "timeout_seconds": 5,
             "time_field": "event.ingested"}
    return put, value, now


def test_explicit_loader_binds_private_bytes_and_never_opens_transport(tmp_path, monkeypatch):
    put, value, now = fixture(tmp_path)
    import urllib.request
    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_k: pytest.fail("No startup HTTP"))
    config = load_host_elk(put("reader.json", value), now=now)
    assert config.provenance == "SYNTHETIC" and config.time_field == "event.ingested"
    assert config.review_expires_at == now + timedelta(hours=1)
    assert "synthetic-test-only-value" not in repr(config)
    assert config.indices == tuple(value["indices"])


@pytest.mark.parametrize("key,bad", [
    ("endpoint", "http://127.0.0.1:9201"), ("endpoint", "https://example.invalid:9201"),
    ("indices", ["logs-*"]), ("indices", [".ds-logs-wazuh.alert-default-2030.01.01-000001"] * 2),
    ("expected_roles", ["superuser"]), ("expected_roles", ["soc_metadata_reader"] * 2),
    ("provenance", "RUNTIME_LABEL_IS_NOT_ADMISSION"), ("window_seconds", True),
    ("time_field", "event.created"), ("schema_version", True),
])
def test_invalid_trust_is_fixed_error_without_private_details(tmp_path, key, bad):
    put, value, now = fixture(tmp_path)
    value[key] = bad
    with pytest.raises(HostElkUnavailable, match="^HOST_ELK_READER_UNAVAILABLE$"):
        load_host_elk(put("reader.json", value), now=now)


@pytest.mark.parametrize("member", ["ca_file", "credential_file"])
def test_changed_named_file_never_uses_old_pin(tmp_path, member):
    put, value, now = fixture(tmp_path)
    selected = put("reader.json", value)
    from pathlib import Path
    Path(value[member]["path"]).write_bytes(b"PRIVATE_CHANGED_BYTES_MUST_NOT_LEAK")
    with pytest.raises(HostElkUnavailable, match="^HOST_ELK_READER_UNAVAILABLE$"):
        load_host_elk(selected, now=now)


def test_expiry_and_unknown_key_are_not_silently_repaired(tmp_path):
    put, value, now = fixture(tmp_path)
    with pytest.raises(HostElkUnavailable):
        load_host_elk(put("reader.json", value), now=now + timedelta(hours=1))
    value["model"] = "PRIVATE_UNSUPPORTED_OPTION"
    with pytest.raises(HostElkUnavailable, match="^HOST_ELK_READER_UNAVAILABLE$"):
        load_host_elk(put("reader.json", value), now=now)


@pytest.mark.parametrize("path", ["health", "events", "stats", "timeline/10.77.20.20"])
def test_default_off_guarded_api_is_unknown_not_zero(path):
    import dashboard.app as api
    from dashboard.elk_client import configure_elk_reader
    configure_elk_reader(None)
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 54000))
    response = client.get("/api/elk/" + path)
    assert response.status_code == 503 and response.headers["cache-control"] == "no-store"
    value = response.json()
    assert value["status"] == "UNAVAILABLE" and value["runtime_verified"] is False
    if path == "health":
        assert value["cluster_status"] == "UNKNOWN"
    else:
        assert value.get("total", value.get("total_documents")) is None


@pytest.mark.parametrize("path", ["health", "events", "stats", "timeline/10.77.20.20"])
def test_foreign_origin_and_unknown_query_never_invoke_reader(path, monkeypatch):
    import dashboard.app as api
    def never(*_a, **_kw):
        pytest.fail("Untrusted browser request must not query private metadata")
    for name in ("get_elk_cluster_health", "get_elk_events", "get_elk_stats", "get_elk_timeline"):
        monkeypatch.setattr(api, name, never)
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 54000))
    assert client.get("/api/elk/" + path, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.get("/api/elk/" + path + "?index=logs-*").status_code == 400
