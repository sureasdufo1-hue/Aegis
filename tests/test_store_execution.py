"""SYNTHETIC guarded orchestration; transport requests are replaced, never sent."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
import traceback

import pytest
from pydantic import SecretStr

from analyzer.ecs import IngestContext, IngestMode
from analyzer.ecs_store import StoreResponse
from analyzer.ecs_transport import VerifiedLoopbackStoreTransport
from analyzer.ingestion import IngestionSource, ingest_archived_batch
from analyzer.raw_archive import ArchivePolicy, RawArchive
from analyzer.store_execution import StoreExecutionError, execute_reviewed_archived_alert
from analyzer.store_journal import StoreJournal
from analyzer.store_policy import OriginalApproval, PolicyPrincipal, ReviewedStorePolicy, StoreReview
from analyzer.store_target import (
    Backend, TargetIntent, TargetLayout, TargetSpec, TargetObservation, expected_security_descriptor,
    UNIFIED_CONTRACT, mapping_sha256, mapping_for_contract, observation_bytes, prepare_target,
)

NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)


def prepared(tmp_path, monkeypatch, *, behavior="echo", layout=TargetLayout.REGULAR_ALIAS):
    root = tmp_path / "private-archive"
    root.mkdir(mode=0o700)
    archive = RawArchive.create(root, "synthetic-execution",
        policy=ArchivePolicy("INTERNAL", "SYNTHETIC-ONLY", True, True),
        permission_guard=lambda *_: True, policy_guard=lambda *_: True)
    original = (json.dumps({"timestamp": "2026-11-25T07:59:00Z", "event_type": "alert",
        "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "proto": "TCP",
        "alert": {"signature_id": 9030001, "signature": "synthetic marker", "severity": 2},
        "data_provenance": "SYNTHETIC"}, ensure_ascii=False) + "\n").encode("utf-8")
    source = tmp_path / "synthetic.eve"
    source.write_bytes(original)
    batch = ingest_archived_batch([IngestionSource(source, "suricata_eve")], archive=archive)
    binding = batch.bindings[0]
    approval = OriginalApproval(binding.raw_event_ref, binding.observation_id, len(original),
                                "SYNTHETIC", "synthetic-document", "synthetic-content-review")
    review = StoreReview("synthetic-review", "synthetic_reviewer", NOW - timedelta(minutes=5),
        NOW + timedelta(minutes=5), "soc-alerts-synthetic", ("soc-alerts-synthetic-000001",),
        archive.run_id, batch.seal.manifest_sha256, batch.seal.seal_sha256, (approval,), "INTERNAL")
    if layout == TargetLayout.DATA_STREAM:
        review = replace(review, concrete_indices=(".ds-soc-alerts-synthetic-opaque",), target_layout="DATA_STREAM")
    policy = ReviewedStorePolicy(PolicyPrincipal("synthetic_writer", "INGEST_WRITER", "synthetic-auth"),
                                 review, lambda: NOW)
    spec = TargetSpec(Backend.ELASTICSEARCH, "8.19.20", "https://127.0.0.1:9200",
        review.alias, review.concrete_indices[0], TargetIntent.CREATE_AND_READBACK,
        "synthetic_reader", "synthetic_reader_role", "synthetic_writer", "synthetic_writer_role",
        "synthetic_reviewer", review.reviewed_at, review.expires_at, "SYNTHETIC-ONLY",
        mapping_sha256(UNIFIED_CONTRACT), contract=UNIFIED_CONTRACT, layout=layout,
        backing_index_uuid="synthetic-index-uuid" if layout == TargetLayout.DATA_STREAM else None,
        data_stream_generation=1 if layout == TargetLayout.DATA_STREAM else None)
    stream_descriptor = ({"name": spec.alias, "timestamp_field": "@timestamp", "generation": 1,
        "index_mode": "standard", "system": False, "replicated": False, "rollover_on_write": False,
        "indices": [{"index_name": spec.backing_index, "index_uuid": spec.backing_index_uuid}]}
        if layout == TargetLayout.DATA_STREAM else None)
    observed = TargetObservation("Elasticsearch", "8.19.20", spec.endpoint_reference, NOW,
        {} if layout == TargetLayout.DATA_STREAM else {spec.backing_index: {"aliases": {spec.alias: {"is_write_index": True}}}},
        {spec.backing_index: {"mappings": mapping_for_contract(spec.contract)}}, expected_security_descriptor(spec),
        data_stream_descriptor=stream_descriptor)
    target = prepare_target(spec, observed, expected_observation_sha256=hashlib.sha256(observation_bytes(observed)).hexdigest(), now=NOW)
    journal_root = tmp_path / "private-journal"
    journal_root.mkdir(mode=0o700)
    journal = StoreJournal.create(journal_root, "synthetic-journal", permission_guard=lambda *_: True)
    transport = VerifiedLoopbackStoreTransport("127.0.0.1", 9200, "127.0.0.1",
        (tmp_path / "unused-synthetic-ca").absolute(), "synthetic_writer", SecretStr("SYNTHETIC-ONLY"),
        allowed_data_stream_backings=(spec.backing_index,) if layout == TargetLayout.DATA_STREAM else ())
    calls, stored = [], {}

    def fake_request(self, method, path, body):
        calls.append((method, path))
        if method == "PUT":
            stored["document"] = json.loads(body)
            if behavior == "lost-reply":
                raise OSError("SYNTHETIC_PRIVATE_TRANSPORT_CONTENT")
            if behavior == "conflict":
                return StoreResponse(409, b"{}")
            if behavior == "rollover":
                return StoreResponse(201, json.dumps({"_index": ".ds-soc-alerts-other-opaque", "_id": "synthetic-document",
                    "result": "created", "_shards": {"total": 1, "successful": 1, "failed": 0}}).encode())
            return StoreResponse(201, json.dumps({"_index": spec.backing_index, "_id": "synthetic-document",
                "result": "created", "_shards": {"total": 1, "successful": 1, "failed": 0}}).encode())
        return StoreResponse(200, json.dumps({"_index": spec.backing_index, "_id": "synthetic-document",
                                             "found": True, "_source": stored["document"]}).encode())

    monkeypatch.setattr(VerifiedLoopbackStoreTransport, "request", fake_request)
    options = dict(archive=archive, alert_id=batch.alerts[0].id,
        context=IngestContext(mode=IngestMode.ONLINE, received_at=NOW), document_id="synthetic-document",
        target=target, policy=policy, transport=transport, journal=journal, attempt_id="synthetic-attempt", clock=lambda: NOW,
        unified_additions={"ecs": {"version": "8.11.0"},
            "event": {"id": "synthetic-document", "domain": "NETWORK", "category": ["network", "intrusion_detection"],
                      "type": "signature_match", "action": "signature_matched", "kind": "alert",
                      "severity": 7, "risk_score": 42, "outcome": "unknown"},
            "rule": {"name": "synthetic marker"},
            "aegis": {"trace_id": "123e4567-e89b-42d3-a456-426614174000", "confidence": 0.5}})
    return batch, options, calls, stored, original


def test_exact_original_and_readback_are_journalled_without_runtime_claim(tmp_path, monkeypatch):
    batch, options, calls, stored, original = prepared(tmp_path, monkeypatch)
    receipt = execute_reviewed_archived_alert(batch, **options).metadata_receipt()
    assert [row[0] for row in calls] == ["PUT", "GET"]
    assert stored["document"]["event"]["original"].encode("utf-8") == original
    assert receipt["runtime_verified"] is False
    assert receipt["store_receipt"]["complete_schema_validated"] is True
    assert receipt["store_receipt"]["schema_contract"] == "ADR-017-A"
    assert receipt["journal_result"]["outcome"] == "EXACT_READBACK_MATCHED"
    assert options["journal"].read_attempt("synthetic-attempt")["reconciliation_required"] is False
    assert "synthetic marker" not in json.dumps(receipt)


def test_data_stream_full_schema_policy_transport_and_journal_are_bound(tmp_path, monkeypatch):
    batch, options, calls, stored, original = prepared(tmp_path, monkeypatch, layout=TargetLayout.DATA_STREAM)
    receipt = execute_reviewed_archived_alert(batch, **options).metadata_receipt()
    assert calls == [("PUT", "/soc-alerts-synthetic/_create/synthetic-document?require_data_stream=true"),
                     ("GET", "/.ds-soc-alerts-synthetic-opaque/_doc/synthetic-document")]
    assert stored["document"]["event"]["original"].encode("utf-8") == original
    assert receipt["store_receipt"]["target_layout"] == "DATA_STREAM"
    assert receipt["runtime_verified"] is False


def test_data_stream_rollover_is_not_followed_and_its_observation_is_preserved(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch, layout=TargetLayout.DATA_STREAM, behavior="rollover")
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    assert len(calls) == 1
    receipt = caught.value.metadata_receipt()
    assert receipt["store_failure_receipt"]["returned_backing_index"] == ".ds-soc-alerts-other-opaque"
    assert options["journal"].read_attempt("synthetic-attempt")["reconciliation_required"] is True


def test_data_stream_transport_membership_cannot_be_omitted(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch, layout=TargetLayout.DATA_STREAM)
    options["transport"] = replace(options["transport"], allowed_data_stream_backings=())
    with pytest.raises(StoreExecutionError):
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []


@pytest.mark.parametrize("behavior", ["lost-reply", "conflict"])
def test_uncertain_or_conflicting_create_has_no_retry_or_readback(tmp_path, monkeypatch, behavior):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch, behavior=behavior)
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    assert [row[0] for row in calls] == ["PUT"]
    assert caught.value.metadata_receipt()["document_may_exist"] is True
    assert options["journal"].read_attempt("synthetic-attempt")["reconciliation_required"] is True
    assert "SYNTHETIC_PRIVATE_TRANSPORT_CONTENT" not in "".join(traceback.format_exception(caught.value))


def test_reader_cannot_use_writer_or_release_an_original(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    options["policy"] = replace(options["policy"], principal=PolicyPrincipal("synthetic_reader", "DASHBOARD_READER", "synthetic-auth"))
    with pytest.raises(StoreExecutionError):
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []


def test_reusing_attempt_id_is_not_an_automatic_second_create(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    execute_reviewed_archived_alert(batch, **options)
    with pytest.raises(StoreExecutionError):
        execute_reviewed_archived_alert(batch, **options)
    assert [row[0] for row in calls] == ["PUT", "GET"]


def test_transport_principal_must_match_reviewed_target(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    options["transport"] = replace(options["transport"], username="another_writer")
    with pytest.raises(StoreExecutionError):
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []


def test_terminal_journal_failure_preserves_completed_readback_receipt(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)

    def no_terminal(*_, **__):
        raise OSError("SYNTHETIC_PRIVATE_JOURNAL_CONTENT")

    monkeypatch.setattr(StoreJournal, "finish", no_terminal)
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    receipt = caught.value.metadata_receipt()
    assert [row[0] for row in calls] == ["PUT", "GET"]
    assert receipt["store_receipt"]["readback_equal"] is True
    assert receipt["journal_terminal_recorded"] is False
    assert options["journal"].read_attempt("synthetic-attempt")["reconciliation_required"] is True
    assert "SYNTHETIC_PRIVATE_JOURNAL_CONTENT" not in "".join(traceback.format_exception(caught.value))


def test_source_overwrite_in_full_schema_additions_is_rejected_before_external_io(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    options["unified_additions"]["source"] = {"ip": "10.77.20.99"}
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []
    assert caught.value.metadata_receipt()["document_may_exist"] is False
    record = options["journal"].read_attempt("synthetic-attempt")
    assert record["result"]["outcome"] == "REJECTED_BEFORE_STORE"


def test_missing_full_schema_is_not_silently_stored_as_a_fragment(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    options["unified_additions"] = None
    with pytest.raises(StoreExecutionError):
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []


def test_absent_source_created_cannot_be_supplied_by_enrichment(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)
    options["unified_additions"]["event"]["created"] = "2026-11-25T07:59:00Z"
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []
    assert caught.value.metadata_receipt()["document_may_exist"] is False


def test_attempt_intent_failure_prevents_original_export_and_network(tmp_path, monkeypatch):
    batch, options, calls, _, _ = prepared(tmp_path, monkeypatch)

    def denied(*_, **__):
        raise OSError("SYNTHETIC_PRIVATE_INTENT_CONTENT")

    monkeypatch.setattr(StoreJournal, "begin", denied)
    with pytest.raises(StoreExecutionError) as caught:
        execute_reviewed_archived_alert(batch, **options)
    assert calls == []
    assert caught.value.metadata_receipt()["journal_intent_recorded"] is False
    assert "SYNTHETIC_PRIVATE_INTENT_CONTENT" not in "".join(traceback.format_exception(caught.value))
