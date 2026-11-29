"""Synthetic pinned host-reader configuration; never a backend/TLS/permission test."""
import hashlib
import json
import socket
from copy import deepcopy
from datetime import UTC, datetime

import pytest

from dashboard.console_live import VerifiedWazuhReader
from dashboard.host_reader import HostReaderUnavailable, load_host_reader

NOW = datetime(2026, 11, 28, 12, tzinfo=UTC)


@pytest.fixture
def files(tmp_path, monkeypatch):
    def no_network(*_args, **_kwargs):
        raise AssertionError("Reader configuration must not query or open a socket")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(VerifiedWazuhReader, "request", no_network)
    credentials = tmp_path / "reader-credentials.private.json"
    credential_bytes = json.dumps({"username": "synthetic_reader", "password": "SYNTHETIC-reader-password-only"}).encode()
    credentials.write_bytes(credential_bytes)
    ca = tmp_path / "synthetic-ca.pem"
    ca.write_bytes(b"SYNTHETIC PUBLIC CA BYTE PIN; no TLS request occurs")
    value = {"schema_version": 1, "profile": {"username": "synthetic_reader", "role_name": "synthetic_role",
             "indices": ["wazuh-alerts-4.x-2026.11.28"], "max_hits": 100},
             "credential_file": {"path": str(credentials), "sha256": hashlib.sha256(credential_bytes).hexdigest()},
             "tls": {"ca_file": str(ca), "ca_sha256": hashlib.sha256(ca.read_bytes()).hexdigest(),
                     "leaf_der_sha256": "a" * 64, "connection_ip": "127.0.0.1", "port": 9200,
                     "server_name": "localhost", "timeout_seconds": 8.0},
             "review_expires_at": "2026-11-29T00:00:00Z", "fresh_for_seconds": 60}
    manifest = tmp_path / "reader.private.json"

    def publish(chosen=None, raw=None):
        data = raw if raw is not None else json.dumps(chosen if chosen is not None else value).encode()
        manifest.write_bytes(data)
        return {"path": str(manifest), "sha256": hashlib.sha256(data).hexdigest()}

    return value, publish, credentials, manifest


def test_configuration_reuses_existing_bounded_reader_with_secret_password_and_no_query(files):
    value, publish, _, _ = files
    adapter, expiry = load_host_reader(publish(), now=NOW)
    assert expiry == datetime(2026, 11, 29, tzinfo=UTC)
    assert adapter.profile.indices == tuple(value["profile"]["indices"])
    assert adapter.profile.max_hits == 100 and adapter._admissions == {}
    assert isinstance(adapter._transport, VerifiedWazuhReader)
    assert "SYNTHETIC-reader-password-only" not in repr(adapter._transport)
    assert adapter.snapshot(now=NOW)["collection"]["status"] == "NOT_VERIFIED"


@pytest.mark.parametrize("changed", ["expired", "naive", "wildcard", "admin", "host", "port", "ca", "leaf", "credential-pin", "fresh", "extra"])
def test_invalid_or_expired_configuration_is_rejected_without_network_or_content_leak(files, changed):
    value, publish, _, _ = files
    value = deepcopy(value)
    if changed == "expired": value["review_expires_at"] = "2026-11-28T12:00:00Z"
    elif changed == "naive": value["review_expires_at"] = "2026-11-29T00:00:00"
    elif changed == "wildcard": value["profile"]["indices"] = ["wazuh-alerts-*"]
    elif changed == "admin": value["profile"]["username"] = "admin"
    elif changed == "host": value["tls"]["connection_ip"] = "10.77.10.10"
    elif changed == "port": value["tls"]["port"] = 443
    elif changed == "ca": value["tls"]["ca_sha256"] = "0" * 64
    elif changed == "leaf": value["tls"]["leaf_der_sha256"] = "INVALID"
    elif changed == "credential-pin": value["credential_file"]["sha256"] = "0" * 64
    elif changed == "fresh": value["fresh_for_seconds"] = True
    else: value["write_enabled"] = True
    with pytest.raises(HostReaderUnavailable) as error:
        load_host_reader(publish(value), now=NOW)
    assert str(error.value) == "HOST_READER_CONFIGURATION_UNAVAILABLE"


def test_manifest_drift_duplicate_fields_and_inline_credentials_are_rejected(files):
    value, publish, _, manifest = files
    selected = publish()
    manifest.write_bytes(manifest.read_bytes() + b" ")
    with pytest.raises(HostReaderUnavailable):
        load_host_reader(selected, now=NOW)
    with pytest.raises(HostReaderUnavailable):
        load_host_reader(publish(raw=b'{"schema_version":1,"schema_version":1}'), now=NOW)
    value["credential_file"] = {"username": "synthetic_reader", "password": "SYNTHETIC INLINE NOT ALLOWED"}
    with pytest.raises(HostReaderUnavailable):
        load_host_reader(publish(), now=NOW)


def test_explicit_admissions_use_existing_commitment_validation_and_never_add_indices(files):
    value, publish, _, _ = files
    value["admissions"] = [{"index": value["profile"]["indices"][0], "document_id": "SYNTHETIC-DOCUMENT",
        "metadata_sha256": "b" * 64, "source_timestamp": "2026-11-28T11:59:00Z", "raw_event_ref": "sha256:" + "c" * 64,
        "evidence_id": "EV-E2E-001", "evidence_manifest_sha256": "d" * 64, "ingest_mode": "ONLINE"}]
    adapter, _ = load_host_reader(publish(), now=NOW)
    assert len(adapter._admissions) == 1
    value["admissions"][0]["index"] = "wazuh-alerts-4.x-2026.11.27"
    with pytest.raises(HostReaderUnavailable):
        load_host_reader(publish(), now=NOW)
