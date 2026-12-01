"""Deferred SYNTHETIC transport contracts; not real TLS/storage/E2E proof.

All responses, policy decisions, archive commitments and clock values below are
test doubles. No network, index, actual archive or engine is accessed.
"""
from copy import deepcopy
from datetime import UTC, datetime
import json
import traceback

import pytest

from analyzer.ecs import ECSFragment, IngestContext, IngestMode, build_ecs_fragment
from analyzer.ecs_store import ECSStoreError, StoreResponse, create_and_verify_event
from analyzer.evidence import RawEventEvidence
from analyzer.parsers.eve_parser import parse_eve_record


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode()


@pytest.fixture
def fragment():
    value = {"timestamp": "2026-11-24T23:20:13.448538+0000", "event_type": "alert",
             "src_ip": "10.77.20.20", "src_port": 45130,
             "dest_ip": "10.77.30.20", "dest_port": 80, "proto": "TCP",
             "alert": {"gid": 1, "signature_id": 9010001, "rev": 1,
                       "signature": "Synthetic SQL marker", "severity": 2},
             "event": {"created": "2026-11-24T23:20:14.000000Z"},
             "data_provenance": "SYNTHETIC", "text": "PRIVATE_ORIGINAL_증적🙂"}
    raw = b" " + json_bytes(value) + b" \r\n"
    evidence = RawEventEvidence.from_bytes(raw, source_path="synthetic-eve.json", byte_offset=0)
    alert = parse_eve_record(value, raw_evidence=evidence)
    export = {
        "scope": "EXPLICIT_RAW_FIELD_EXPORT_NOT_UNIFIED_EVENT_OR_ELK_ACCEPTANCE",
        "ecs_field_fragment": {"event": {"original": raw.decode()},
                               "aegis": {"raw_event_ref": "sha256:" + evidence.sha256}},
        "retained_evidence_receipt": {"run_id": "synthetic-store",
            "manifest_sha256": "1" * 64, "seal_sha256": "2" * 64,
            "observation_id": "synthetic-store:000001",
            "retained_artifact": {"sha256": evidence.sha256, "byte_length": evidence.byte_length}},
    }
    return build_ecs_fragment(alert,
        IngestContext(mode=IngestMode.OFFLINE_REPLAY,
                      received_at=datetime(2026, 11, 25, 6, 40, tzinfo=UTC)), raw_export=export)


class FakeStore:
    def __init__(self, *, mutate_source=None, mutate_ack=None, mutate_get=None, steps=None):
        self.calls = []
        self.source = None
        self.mutate_source, self.mutate_ack, self.mutate_get = mutate_source, mutate_ack, mutate_get
        self.steps = steps if steps is not None else []

    def request(self, method, path, body):
        self.calls.append((method, path, body))
        self.steps.append(method)
        identity = {"_index": "soc-alerts-000001", "_id": "explicit-case-event-01",
                    "_version": 1, "_seq_no": 0, "_primary_term": 1}
        if method == "PUT":
            self.source = json.loads(body)
            ack = {**identity, "result": "created", "_shards": {"total": 2, "successful": 1, "failed": 0}}
            if self.mutate_ack:
                self.mutate_ack(ack)
            return StoreResponse(201, json_bytes(ack))
        assert method == "GET" and body is None
        source = deepcopy(self.source)
        if self.mutate_source:
            self.mutate_source(source)
        found = {**identity, "found": True, "_source": source}
        if self.mutate_get:
            self.mutate_get(found)
        return StoreResponse(200, json_bytes(found))


def synthetic_policy(_action, _metadata, _raw):
    return True


def synthetic_clock():
    return datetime(2026, 11, 25, 6, 41, tzinfo=UTC)


def store(fragment, transport, **changes):
    values = {"index": "soc-alerts-approved-alias", "document_id": "explicit-case-event-01",
              "transport": transport, "policy_guard": synthetic_policy, "clock": synthetic_clock}
    values.update(changes)
    return create_and_verify_event(fragment, **values)


def test_data_stream_uses_required_stream_guard_and_exact_reviewed_backing(fragment):
    backing = ".ds-soc-alerts-fixture-opaque"
    transport = FakeStore(mutate_ack=lambda row: row.update(_index=backing),
                          mutate_get=lambda row: row.update(_index=backing))
    receipt = store(fragment, transport, target_layout="DATA_STREAM", expected_backing_index=backing)
    assert transport.calls[0][1].endswith("?require_data_stream=true")
    assert transport.calls[1][1] == f"/{backing}/_doc/explicit-case-event-01"
    assert receipt.metadata_receipt()["target_layout"] == "DATA_STREAM"


def test_rollover_ack_is_preserved_as_uncertain_and_never_followed(fragment):
    transport = FakeStore(mutate_ack=lambda row: row.update(_index=".ds-soc-alerts-other-opaque"))
    with pytest.raises(ECSStoreError, match="DATA_STREAM_WRITE_BACKING_DIFFERS") as caught:
        store(fragment, transport, target_layout="DATA_STREAM", expected_backing_index=".ds-soc-alerts-reviewed")
    assert len(transport.calls) == 1
    receipt = caught.value.metadata_receipt()
    assert receipt["document_may_exist"] is True
    assert receipt["returned_backing_index"] == ".ds-soc-alerts-other-opaque"
    assert len(receipt["create_response_sha256"]) == 64


@pytest.mark.parametrize("backing", [None, "..", "a/b", "a?x", "soc-alerts-*"])
def test_stream_requires_exact_safe_observed_backing_before_network(fragment, backing):
    transport = FakeStore()
    with pytest.raises(ECSStoreError):
        store(fragment, transport, target_layout="DATA_STREAM", expected_backing_index=backing)
    assert transport.calls == []


def test_create_alias_then_exact_concrete_index_readback_preserves_source_and_original(fragment):
    transport = FakeStore()
    before = fragment.wire_fields(include_original=True)
    receipt = store(fragment, transport, endpoint_reference="https://127.0.0.1:9200")
    assert [call[:2] for call in transport.calls] == [
        ("PUT", "/soc-alerts-approved-alias/_create/explicit-case-event-01?require_alias=true"),
        ("GET", "/soc-alerts-000001/_doc/explicit-case-event-01")]
    assert json.loads(transport.calls[0][2]) == before
    assert fragment.wire_fields(include_original=True) == before
    assert transport.source["event"]["original"].encode() == before["event"]["original"].encode()
    metadata = receipt.metadata_receipt()
    assert metadata["requested_alias"] != metadata["actual_index"]
    assert metadata["create_acknowledged"] is metadata["readback_equal"] is True
    assert metadata["runtime_verified"] is False and metadata["complete_schema_validated"] is False
    assert metadata["siem_e2e_acceptance"] == "NOT VERIFIED"
    assert metadata["fragment_metadata"]["mode"] == "OFFLINE_REPLAY"
    assert metadata["server_internal_commit_time"] == "NOT VERIFIED"
    assert metadata["response_observation_producer"] == "CALLER_SUPPLIED_CLOCK_NOT_ATTESTED"
    assert "PRIVATE_ORIGINAL" not in json.dumps(metadata)
    assert "PRIVATE_ORIGINAL" not in repr(receipt)
    metadata["fragment_metadata"]["source_timestamp"] = "changed"
    assert receipt.metadata_receipt()["fragment_metadata"]["source_timestamp"] != "changed"


def test_policy_and_clock_order_never_observes_ack_before_a_response(fragment):
    steps, seen_bytes = [], {}
    transport = FakeStore(steps=steps)

    def policy(action, metadata, raw):
        steps.append(action)
        seen_bytes[action] = raw
        assert "PRIVATE_ORIGINAL" not in json.dumps(dict(metadata))
        return True

    def clock():
        steps.append("CLOCK")
        return synthetic_clock()

    store(fragment, transport, policy_guard=policy, clock=clock)
    assert steps == ["EXPORT_ORIGINAL", "CREATE", "PUT", "CLOCK", "READBACK", "GET", "CLOCK", "VERIFY_READBACK"]
    assert seen_bytes["EXPORT_ORIGINAL"] is seen_bytes["READBACK"] is None
    assert json.loads(seen_bytes["CREATE"])["event"]["original"].encode() == seen_bytes["VERIFY_READBACK"]


def test_explicit_policy_denial_precedes_any_original_export_or_request(fragment, monkeypatch):
    calls = []

    def forbid_export(*_args, **_kwargs):
        raise AssertionError("ORIGINAL_EXPORT_PRECEDED_AUTHORIZATION")

    monkeypatch.setattr(ECSFragment, "wire_fields", forbid_export)
    transport = FakeStore()
    with pytest.raises(ECSStoreError, match="STORE_POLICY_DENIED"):
        store(fragment, transport, policy_guard=lambda *args: calls.append(args) or False)
    assert calls[0][0] == "EXPORT_ORIGINAL" and calls[0][2] is None
    assert transport.calls == []


def test_metadata_only_fragment_cannot_be_stored_as_preserved_original(fragment):
    fragment._wire["event"].pop("original")
    transport = FakeStore()
    with pytest.raises(ECSStoreError, match="ORIGINAL_REQUIRED_FOR_CREATE"):
        store(fragment, transport)
    assert transport.calls == []


def test_existing_id_conflict_is_not_retried_read_or_overwritten(fragment):
    class Conflict:
        def __init__(self):
            self.calls = []

        def request(self, method, path, body):
            self.calls.append((method, path))
            return StoreResponse(409, b"")

    transport = Conflict()
    with pytest.raises(ECSStoreError, match="DOCUMENT_ALREADY_EXISTS") as caught:
        store(fragment, transport)
    assert len(transport.calls) == 1 and transport.calls[0][0] == "PUT"
    assert caught.value.metadata_receipt()["create_request_attempted"] is True
    assert caught.value.metadata_receipt()["create_acknowledged"] is False
    assert caught.value.metadata_receipt()["document_may_exist"] is True


@pytest.mark.parametrize("denied,request_count,observed_match", [
    ("READBACK", 1, None), ("VERIFY_READBACK", 2, True),
])
def test_later_policy_denial_preserves_observed_create_and_possible_document(fragment, denied, request_count, observed_match):
    transport = FakeStore()
    with pytest.raises(ECSStoreError, match="STORE_POLICY_DENIED") as caught:
        store(fragment, transport, policy_guard=lambda action, _meta, _raw: action != denied)
    receipt = caught.value.metadata_receipt()
    assert receipt["create_acknowledged"] is True and receipt["document_may_exist"] is True
    assert receipt["readback_equal"] is observed_match
    assert len(transport.calls) == request_count


@pytest.mark.parametrize("mutation", [
    lambda doc: doc["event"].update(original=doc["event"]["original"].rstrip()),
    lambda doc: doc.update({"@timestamp": "2020-01-01T00:00:00Z"}),
    lambda doc: doc["event"].update(ingested="2020-01-01T00:00:00Z"),
    lambda doc: doc["event"].pop("created"),
    lambda doc: doc["aegis"].update(data_provenance="RUNTIME"),
    lambda doc: doc["source"].update(port=float(doc["source"]["port"])),
    lambda doc: doc.update(unreviewed_field="PRIVATE_UNREVIEWED"),
])
def test_any_readback_type_or_value_difference_prevents_a_success_receipt(fragment, mutation):
    transport = FakeStore(mutate_source=mutation)
    with pytest.raises(ECSStoreError, match="EXACT_STORED_DOCUMENT_DIFFERS") as caught:
        store(fragment, transport)
    metadata = caught.value.metadata_receipt()
    assert metadata["create_acknowledged"] is True and metadata["readback_equal"] is False
    assert "PRIVATE_" not in "".join(traceback.format_exception(caught.value))
    assert len(transport.calls) == 2


@pytest.mark.parametrize("mutation", [
    lambda ack: ack.update(_id="wrong-id"),
    lambda ack: ack.update(_index="wazuh-alerts-existing"),
    lambda ack: ack.update(_index="soc-events-other-family"),
    lambda ack: ack.update(result="updated"),
    lambda ack: ack.pop("_shards"),
    lambda ack: ack["_shards"].update(failed=1),
    lambda ack: ack["_shards"].update(successful=0),
])
def test_unconfirmed_create_ack_does_not_proceed_to_get(fragment, mutation):
    transport = FakeStore(mutate_ack=mutation)
    with pytest.raises(ECSStoreError) as caught:
        store(fragment, transport)
    assert len(transport.calls) == 1
    assert caught.value.metadata_receipt()["create_acknowledged"] is False


@pytest.mark.parametrize("mutation", [
    lambda found: found.update(found=1),
    lambda found: found.update(_index="soc-alerts-approved-alias"),
    lambda found: found.update(_id="another-id"),
    lambda found: found.update(_seq_no=1),
])
def test_get_identity_or_revision_must_match_the_create_ack(fragment, mutation):
    with pytest.raises(ECSStoreError):
        store(fragment, FakeStore(mutate_get=mutation))


@pytest.mark.parametrize("change", [
    {"index": "wazuh-alerts-4.x-existing"}, {"index": "soc-alerts-safe/other"},
    {"document_id": "../overwrite"}, {"document_id": "a%2Fb"},
    {"endpoint_reference": "https://user:PRIVATE_CREDENTIAL@127.0.0.1:9200"},
    {"endpoint_reference": "http://127.0.0.1:9200"},
])
def test_invalid_namespace_identity_or_endpoint_label_is_rejected_before_request(fragment, change):
    transport = FakeStore()
    with pytest.raises(ECSStoreError) as caught:
        store(fragment, transport, **change)
    assert transport.calls == []
    assert "PRIVATE_CREDENTIAL" not in "".join(traceback.format_exception(caught.value))


def test_transport_and_clock_exception_contents_do_not_escape(fragment):
    class Broken:
        def request(self, *_args):
            raise ECSStoreError("PRIVATE_TRANSPORT_CONTENT")

    with pytest.raises(ECSStoreError, match="STORE_TRANSPORT_FAILED") as caught:
        store(fragment, Broken())
    assert "PRIVATE_TRANSPORT_CONTENT" not in "".join(traceback.format_exception(caught.value))

    def bad_clock():
        raise ECSStoreError("PRIVATE_CLOCK_CONTENT")

    transport = FakeStore()
    with pytest.raises(ECSStoreError, match="STORE_CLOCK_FAILED") as caught:
        store(fragment, transport, clock=bad_clock)
    assert len(transport.calls) == 1
    assert "PRIVATE_CLOCK_CONTENT" not in "".join(traceback.format_exception(caught.value))


def test_dependency_property_exception_is_not_trusted_as_an_internal_error(fragment):
    class BrokenProperty:
        @property
        def request(self):
            raise ECSStoreError("PRIVATE_PROPERTY_CONTENT")

    with pytest.raises(ECSStoreError, match="ECS_CREATE_OR_READBACK_FAILED") as caught:
        store(fragment, BrokenProperty())
    assert "PRIVATE_PROPERTY_CONTENT" not in "".join(traceback.format_exception(caught.value))
    assert caught.value.metadata_receipt()["create_request_attempted"] is False


def test_response_and_document_bytes_are_bounded_before_decoding_or_sending(fragment):
    class Oversized:
        def request(self, *_args):
            return StoreResponse(201, b"x" * 1025)

    with pytest.raises(ECSStoreError, match="BOUNDED_TYPED_STORE_RESPONSE_REQUIRED"):
        store(fragment, Oversized(), max_response_bytes=1024)
    transport = FakeStore()
    with pytest.raises(ECSStoreError, match="STORE_DOCUMENT_BYTE_BOUND"):
        store(fragment, transport, max_document_bytes=1)
    assert transport.calls == []
    assert "PRIVATE_RESPONSE" not in repr(StoreResponse(200, b"PRIVATE_RESPONSE"))


def test_policy_exception_or_mutated_guard_metadata_does_not_leak_or_change_snapshot(fragment):
    def bad_policy(*_args):
        raise RuntimeError("PRIVATE_POLICY_CONTENT")

    with pytest.raises(ECSStoreError, match="STORE_POLICY_GUARD_FAILED") as caught:
        store(fragment, FakeStore(), policy_guard=bad_policy)
    assert "PRIVATE_POLICY_CONTENT" not in "".join(traceback.format_exception(caught.value))

    def mutating_policy(_action, metadata, _raw):
        metadata["fragment_metadata"]["source_timestamp"] = "changed-only-callback-copy"
        return True

    receipt = store(fragment, FakeStore(), policy_guard=mutating_policy)
    assert receipt.metadata_receipt()["fragment_metadata"]["source_timestamp"] != "changed-only-callback-copy"
