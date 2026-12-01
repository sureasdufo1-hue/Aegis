"""Deferred archive-to-store contracts; fake guards/transport are not lab proof."""
from datetime import UTC, datetime
import json
import traceback

import pytest

from analyzer import ecs_pipeline
from analyzer.ecs import ECSAdapterError, IngestContext, IngestMode
from analyzer.ecs_pipeline import ECSPipelineError, store_archived_alert
from analyzer.ecs_store import ECSStoreError, StoreResponse
from analyzer.ingestion import IngestionSource, ingest_archived_batch
from analyzer.raw_archive import ArchivePolicy, RawArchive


def prepared(tmp_path):
    root = tmp_path / "private-fixture"
    root.mkdir(mode=0o700)
    archive = RawArchive.create(root, "fixture-pipeline",
        policy=ArchivePolicy("INTERNAL", "SYNTHETIC-ONLY", True, True),
        permission_guard=lambda *_: True, policy_guard=lambda *_: True)
    record = {"timestamp": "2026-11-24T23:20:13.448538Z", "event_type": "alert",
              "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "proto": "TCP",
              "alert": {"gid": 1, "signature_id": 9010001, "rev": 3,
                        "signature": "Fixture marker", "severity": 2},
              "payload_printable": "PRIVATE_SOURCE_NOT_IN_RECEIPT", "data_provenance": "SYNTHETIC"}
    raw = b" " + json.dumps(record).encode() + b" \r\n"
    path = tmp_path / "eve.json"
    path.write_bytes(raw)
    batch = ingest_archived_batch([IngestionSource(path, "suricata_eve")], archive=archive)
    return archive, batch, raw


class EchoStore:
    def __init__(self):
        self.calls = []
        self.document = None

    def request(self, method, path, body):
        self.calls.append((method, path))
        if method == "PUT":
            self.document = json.loads(body)
            reply = {"_index": "soc-alerts-fixture-000001", "_id": "explicit-fixture-001",
                     "result": "created", "_version": 1, "_seq_no": 0, "_primary_term": 1,
                     "_shards": {"total": 1, "successful": 1, "failed": 0}}
            return StoreResponse(201, json.dumps(reply).encode())
        reply = {"_index": "soc-alerts-fixture-000001", "_id": "explicit-fixture-001",
                 "found": True, "_version": 1, "_seq_no": 0, "_primary_term": 1,
                 "_source": self.document}
        return StoreResponse(200, json.dumps(reply).encode())


def arguments(archive, batch, transport):
    return dict(archive=archive, alert_id=batch.alerts[0].id,
                context=IngestContext(mode=IngestMode.OFFLINE_REPLAY,
                                      received_at=datetime(2026, 11, 25, 0, 0, tzinfo=UTC)),
                index="soc-alerts-fixture", document_id="explicit-fixture-001",
                transport=transport, policy_guard=lambda *_: True)


def test_bridge_preserves_archived_framing_source_time_and_explicit_destination(tmp_path):
    archive, batch, original = prepared(tmp_path)
    transport = EchoStore()
    receipt = store_archived_alert(batch, **arguments(archive, batch, transport))
    assert transport.document["event"]["original"].encode() == original
    assert transport.document["@timestamp"] == "2026-11-24T23:20:13.448538Z"
    assert transport.document["event"]["ingested"] == "2026-11-25T00:00:00.000000Z"
    assert "created" not in transport.document["event"]
    assert transport.calls == [
        ("PUT", "/soc-alerts-fixture/_create/explicit-fixture-001?require_alias=true"),
        ("GET", "/soc-alerts-fixture-000001/_doc/explicit-fixture-001")]
    metadata = receipt.metadata_receipt()
    assert metadata["runtime_verified"] is False
    assert "PRIVATE_SOURCE_NOT_IN_RECEIPT" not in json.dumps(metadata)


def test_export_denial_prevents_archive_release_or_transport(tmp_path, monkeypatch):
    archive, batch, _ = prepared(tmp_path)
    transport = EchoStore()

    def forbidden(*_args, **_kwargs):
        raise AssertionError("DENIED_SOURCE_MUST_NOT_BE_EXPORTED")

    monkeypatch.setattr(archive, "export_event", forbidden)
    options = arguments(archive, batch, transport)
    options["policy_guard"] = lambda *_: False
    with pytest.raises(ECSPipelineError, match="SOURCE_EXPORT_POLICY_DENIED"):
        store_archived_alert(batch, **options)
    assert transport.calls == []


def test_missing_exact_alert_is_not_replaced_with_another_batch_member(tmp_path):
    archive, batch, _ = prepared(tmp_path)
    transport = EchoStore()
    options = arguments(archive, batch, transport)
    options["alert_id"] = "not-in-batch"
    with pytest.raises(ECSPipelineError, match="EXACT_ARCHIVED_ALERT_REQUIRED"):
        store_archived_alert(batch, **options)
    assert transport.calls == []


def test_policy_exception_of_the_same_type_cannot_echo_private_content(tmp_path):
    archive, batch, _ = prepared(tmp_path)
    transport = EchoStore()

    def denied(*_args):
        raise ECSPipelineError("PRIVATE_CALLBACK_CONTENT")

    options = arguments(archive, batch, transport)
    options["policy_guard"] = denied
    with pytest.raises(ECSPipelineError, match="SOURCE_EXPORT_POLICY_GUARD_FAILED") as caught:
        store_archived_alert(batch, **options)
    assert "PRIVATE_CALLBACK_CONTENT" not in "".join(traceback.format_exception(caught.value))
    assert transport.calls == []


def test_online_rejection_keeps_safe_adapter_receipt_and_performs_no_store_request(tmp_path):
    archive, batch, _ = prepared(tmp_path)
    transport = EchoStore()
    options = arguments(archive, batch, transport)
    options["context"] = IngestContext(mode=IngestMode.ONLINE,
                                       received_at=datetime(2026, 11, 25, 0, 0, tzinfo=UTC))
    with pytest.raises(ECSAdapterError, match="ONLINE_TIME_WINDOW_EXCEEDED") as caught:
        store_archived_alert(batch, **options)
    assert caught.value.metadata_receipt()["online_window_status"] == "REJECTED_OUTSIDE_BOUND"
    assert transport.calls == []


def test_store_uncertainty_is_not_hidden_as_preparation_error(tmp_path, monkeypatch):
    archive, batch, _ = prepared(tmp_path)
    error = ECSStoreError("FIXTURE_CREATE_UNCERTAIN", receipt={"create_request_attempted": True})

    def fail(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(ecs_pipeline, "create_and_verify_event", fail)
    with pytest.raises(ECSStoreError) as caught:
        store_archived_alert(batch, **arguments(archive, batch, EchoStore()))
    assert caught.value is error
    assert caught.value.metadata_receipt()["create_request_attempted"] is True
