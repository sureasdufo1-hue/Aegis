"""Synthetic bounded Manager projections only; no live Docker, source or gate."""
import json
import os
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from dashboard import collection_logs as collection
from dashboard.investigation_work import WorkStore
from dashboard.service_observations import (
    SCOPE,
    ServiceObservationUnavailable,
    build_service_observations,
    service_observation_context,
)

NOW = datetime(2026, 11, 29, 0, 20, tzinfo=UTC)


def raw():
    return {"manager_name": "soc-wazuh-manager", "manager_alert_id": "1795911540.123",
            "agent_id": "002", "agent_name": "soc-victim", "agent_ip": "10.77.30.20",
            "location": "journald", "decoder": "soc-lab-python-http", "rule_id": "100130", "native_level": 3,
            "http_method": "HEAD", "http_status": "200", "src_ip": "10.77.20.20",
            "manager_timestamp": "2026-11-29T00:19:00Z"}


def snapshot(rows=None, **changes):
    return build_service_observations([raw()] if rows is None else rows,
        observed_at=changes.get("observed_at", NOW), source_available=changes.get("source_available", True))


def test_manager_identity_is_stable_without_fabricated_index_or_source_time(tmp_path):
    first = snapshot()
    row = first["rows"][0]
    assert first["scope"] == SCOPE and first["status"] == "CONNECTED"
    assert row["index"] is row["document_id"] is row["timestamp"] is None
    assert row["agent_ip"] == "10.77.30.20" and "dst_ip" not in row
    assert row["src_ip"] == "10.77.20.20" and row["http_status"] == 200
    context = service_observation_context(first, row["id"], now=NOW)
    later = service_observation_context(snapshot(observed_at=NOW + timedelta(seconds=20)), row["id"],
                                        now=NOW + timedelta(seconds=20))
    assert context["source_context_sha256"] == later["source_context_sha256"]
    assert context["native_facts"]["observed_at_utc"] != later["native_facts"]["observed_at_utc"]
    assert context["observed_at"] is None and context["origin"] == "unverified"
    assert context["source_origin"] == "NOT_VERIFIED" and context["signals"] == []
    assert len(context["native_facts"]["observation"]) <= 32
    # Reuse the real existing journal admission; two manual reads of the same
    # Manager identity must not manufacture another work or rewrite receipt time.
    store = WorkStore(tmp_path / "work.json")
    work = store.create(context, actor="SYNTHETIC analyst", reason="Explicit service observation intake")
    before = store.path.read_bytes()
    assert store.create(later, actor="SYNTHETIC analyst", reason="Repeated service intake") == work
    assert store.path.read_bytes() == before


def test_tail_ordinal_or_row_order_is_not_part_of_service_identity():
    first = snapshot()["rows"][0]
    another = {**raw(), "manager_alert_id": "1795911540.124"}
    moved = snapshot([another, raw()])["rows"][1]
    assert moved == first
    assert len(snapshot([raw(), raw()])["rows"]) == 1
    conflict = snapshot([raw(), {**raw(), "http_status": "404"}])
    assert conflict["status"] == "UNAVAILABLE" and conflict["rows"] == []


def test_complete_empty_source_differs_from_failed_or_missing_extraction():
    assert snapshot([])["status"] == "CONNECTED" and snapshot([])["rows"] == []
    for result in (snapshot([], source_available=False), snapshot(None, source_available=False),
                   build_service_observations(None, observed_at=NOW, source_available=True)):
        assert result["status"] == "UNAVAILABLE" and result["rows"] == [] and result["expires_at"] is None


def test_old_and_future_manager_timestamps_are_outside_intake_scope():
    old = {**raw(), "manager_timestamp": "2026-11-29T00:04:59Z"}
    future = {**raw(), "manager_timestamp": "2026-11-29T00:20:01Z"}
    result = snapshot([old, future])
    assert result["status"] == "CONNECTED" and result["rows"] == []


@pytest.mark.parametrize("change", ["expired", "before_read", "unavailable", "stale", "missing_id", "accepted", "document", "source"])
def test_failed_expired_or_corrupted_cache_never_admits_old_metadata(change):
    value, current = snapshot(), NOW
    identity = value["rows"][0]["id"]
    if change == "expired":
        current = NOW + timedelta(seconds=60)
    elif change == "before_read":
        current = NOW - timedelta(seconds=1)
    elif change in {"unavailable", "stale"}:
        value["status"] = change.upper()
    elif change == "missing_id":
        identity = "obs-" + "0" * 64
    elif change == "accepted":
        value["rows"][0]["counts_as_accepted_alert"] = True
    elif change == "document":
        value["rows"][0]["document_id"] = "FABRICATED_INDEXER_ID"
    else:
        value["rows"][0]["location"] = "other-source"
    before = deepcopy(value)
    with pytest.raises(ServiceObservationUnavailable, match="^SERVICE_OBSERVATION_UNAVAILABLE$"):
        service_observation_context(value, identity, now=current)
    assert value == before


def native_event():
    value = raw()
    return {"id": value["manager_alert_id"], "timestamp": value["manager_timestamp"],
            "manager": {"name": value["manager_name"]}, "agent": {"id": "002", "name": "soc-victim", "ip": value["agent_ip"]},
            "rule": {"id": "100130", "level": 3, "description": "SYNTHETIC HTTP access metadata"},
            "decoder": {"name": value["decoder"]}, "location": "journald", "full_log": "PRIVATE_RAW_MESSAGE_NEVER_EXPORT",
            "data": {"srcip": value["src_ip"], "http_method": "HEAD", "http_status": "200",
                     "url": "/private-query?token=PRIVATE_QUERY_NEVER_EXPORT", "payload": "PRIVATE_PAYLOAD_NEVER_EXPORT"}}


def native_tail(tmp_path, monkeypatch, capsys, values):
    alerts, operations = tmp_path / "alerts.json", tmp_path / "ossec.log"
    alerts.write_bytes(b"".join(json.dumps(value).encode() + b"\n" for value in values))
    operations.write_bytes(b"")
    original_open = os.open
    selected = {"/var/ossec/logs/alerts/alerts.json": alerts, "/var/ossec/logs/ossec.log": operations}
    monkeypatch.setattr(os, "open", lambda path, flags: original_open(selected[path], flags))
    exec(collection.TAIL_PROGRAM, {})  # noqa: S102 - Fixed child over temporary fixtures only.
    return capsys.readouterr().out.encode()


def reader_result(tmp_path, monkeypatch, tail):
    executable = tmp_path / "SYNTHETIC-docker.exe"
    executable.write_bytes(b"SYNTHETIC never executed")
    reader = collection.FixedDockerWazuhLogReader(executable)
    inspected = "\n".join("|".join(json.dumps(value) for value in (
        "/" + name, collection.IMAGES[name], True, "running", "2026-11-29T00:00:00Z")) for name in collection.CONTAINERS).encode()
    outputs = [inspected, tail, b"ID: 002, Name: soc-victim, IP: any, Active\n"]
    monkeypatch.setattr(reader, "_run", lambda _arguments: outputs.pop(0))
    monkeypatch.setattr(collection, "_now", lambda: NOW)
    return reader.read()


def test_fixed_tail_exports_only_gated_service_metadata_and_host_attaches_optional_snapshot(tmp_path, monkeypatch, capsys):
    tail = native_tail(tmp_path, monkeypatch, capsys, [native_event()])
    assert not any(value in tail for value in (b"PRIVATE_RAW", b"PRIVATE_QUERY", b"PRIVATE_PAYLOAD", b"url", b"full_log"))
    value = json.loads(tail)
    assert set(value["service_observations"][0]) == set(raw())
    # Restore os.open so constructing the existing reader is independent of the
    # child fixture's fixed Linux paths. No actual subprocess is called.
    monkeypatch.undo()
    result = reader_result(tmp_path, monkeypatch, tail)
    assert result["status"] == "AVAILABLE" and result["service_observations"]["status"] == "CONNECTED"
    service = result["service_observations"]["rows"][0]
    assert result["rows"][0]["manager_alert_id"] == service["manager_alert_id"]
    assert result["rows"][0]["id"] != service["id"]


@pytest.mark.parametrize("change", ["agent", "location", "rule"])
def test_other_agent_or_source_logs_are_not_selected_for_service_intake(tmp_path, monkeypatch, capsys, change):
    event = native_event()
    if change == "agent":
        event["agent"].update(id="001", name="soc-sensor")
    elif change == "location":
        event["location"] = "/var/log/syslog"
    else:
        event["rule"]["id"] = "100100"
    value = json.loads(native_tail(tmp_path, monkeypatch, capsys, [event]))
    assert value["service_observations"] == [] and len(value["rows"]) == 1


def test_missing_native_manager_id_cannot_fall_back_to_presentation_hash(tmp_path, monkeypatch, capsys):
    event = native_event()
    del event["id"]
    value = json.loads(native_tail(tmp_path, monkeypatch, capsys, [event]))
    assert value["service_observations"] == [] and value["sources"][0]["status"] == "UNAVAILABLE"
