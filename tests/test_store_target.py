"""Deferred SYNTHETIC target descriptors; no backend/network/role acceptance.

These tests are written with the implementation bundle and are intentionally
not executed during preparation. All descriptors and principals are fixtures.
"""
from copy import deepcopy
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
import hashlib
import json

import pytest

from analyzer.store_target import (
    Backend, TargetIntent, TargetLayout, TargetObservation, TargetSpec, StoreTargetError, UNIFIED_CONTRACT,
    METADATA_READER_FIELDS,
    expected_security_descriptor, fragment_mapping, fragment_mapping_sha256,
    mapping_for_contract, mapping_sha256, observation_bytes, prepare_target, role_descriptors,
)


NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def spec(**changes):
    value = TargetSpec(
        backend=Backend.ELASTICSEARCH, approved_version="8.19.20",
        endpoint_reference="https://127.0.0.1:9200", alias="soc-alerts-synthetic",
        backing_index="soc-alerts-synthetic-000001", intent=TargetIntent.CREATE_AND_READBACK,
        reader_principal="synthetic_reader", reader_role="synthetic_reader_role",
        writer_principal="synthetic_writer", writer_role="synthetic_writer_role",
        reviewer="synthetic_reviewer", reviewed_at=NOW - timedelta(minutes=5),
        expires_at=NOW + timedelta(minutes=5), fragment_review_reference="SYNTHETIC-REVIEW-ONLY",
        expected_mapping_sha256=fragment_mapping_sha256(),
    )
    return replace(value, **changes)


def observation(selected):
    return TargetObservation(
        product="Elasticsearch" if selected.backend == Backend.ELASTICSEARCH else "OpenSearch",
        version=selected.approved_version, endpoint_reference=selected.endpoint_reference,
        observed_at=NOW - timedelta(minutes=1),
        alias_descriptor={selected.backing_index: {"aliases": {selected.alias: {"is_write_index": True}}}},
        mapping_descriptor={selected.backing_index: {"mappings": mapping_for_contract(selected.contract)}},
        security_descriptor=expected_security_descriptor(selected),
    )


def prepared(selected=None, observed=None):
    selected = spec() if selected is None else selected
    observed = observation(selected) if observed is None else observed
    digest = hashlib.sha256(observation_bytes(observed)).hexdigest()
    return prepare_target(selected, observed, expected_observation_sha256=digest, now=NOW)


def document():
    original = ' {"data_provenance":"SYNTHETIC","marker":"증적🙂"}\r\n'
    return {"@timestamp": "2026-11-25T07:59:00.000001Z",
            "event": {"ingested": "2026-11-25T08:00:00.000002Z", "original": original},
            "source": {"ip": "10.77.20.20", "port": 12345},
            "destination": {"ip": "10.77.30.20", "port": 80},
            "network": {"transport": "tcp"}, "rule": {"id": "9010001"},
            "aegis": {"data_provenance": "SYNTHETIC",
                      "raw_event_ref": "sha256:" + hashlib.sha256(original.encode()).hexdigest()}}


def test_exact_preparation_records_scope_not_runtime_acceptance():
    target = prepared()
    target.validate_document(encoded(document()))
    result = target.metadata_receipt()
    assert result["runtime_verified"] is False
    assert result["complete_schema_validated"] is False
    assert result["tls_identity_verified"] is False
    assert result["backend_permissions_exercised"] is False
    assert result["reader_field_security_enforced"] == "NOT VERIFIED"
    assert result["field_security_license_or_plugin_support"] == "NOT VERIFIED"
    assert result["deployment_acceptance"] == "NOT VERIFIED"
    assert result["write_side_effects"] is False
    assert "original" not in result


def test_mapping_is_strict_copy_without_unresolved_fields_or_raw_indexing():
    mapping = fragment_mapping()
    assert mapping["dynamic"] == "strict"
    assert mapping["properties"]["event"]["dynamic"] == "strict"
    assert mapping["properties"]["event"]["properties"]["original"] == {
        "type": "keyword", "index": False, "doc_values": False}
    assert not {"severity", "category", "domain"} & set(mapping["properties"]["event"]["properties"])
    mapping["properties"]["aegis"]["properties"]["raw_event_ref"]["type"] = "object"
    assert fragment_mapping()["properties"]["aegis"]["properties"]["raw_event_ref"]["type"] == "keyword"


def test_roles_separate_exact_reader_from_alias_create_and_backing_readback():
    selected = spec()
    roles = role_descriptors(selected)
    assert roles[selected.reader_role]["indices"][0]["privileges"] == ["read"]
    assert roles[selected.reader_role]["indices"][0]["field_security"]["grant"] == list(METADATA_READER_FIELDS)
    assert "event.original" not in METADATA_READER_FIELDS
    assert roles[selected.writer_role]["indices"] == [
        {"names": [selected.alias], "privileges": ["create_doc"], "allow_restricted_indices": False},
        {"names": [selected.backing_index], "privileges": ["read"], "allow_restricted_indices": False}]
    assert "*" not in json.dumps(roles)
    assert not roles[selected.writer_role]["cluster"]


def test_opensearch_read_only_is_preparable_but_not_a_create_only_backend_grant():
    selected = spec(backend=Backend.WAZUH_INDEXER_OPEN_SEARCH,
                    approved_version="2.19.3", intent=TargetIntent.READ_ONLY)
    target = prepared(selected)
    reader = role_descriptors(selected)[selected.reader_role]
    assert reader["index_permissions"][0]["fls"] == list(METADATA_READER_FIELDS)
    assert "event.original" not in reader["index_permissions"][0]["fls"]
    assert "*" not in json.dumps(reader)
    with pytest.raises(StoreTargetError, match="READ_ONLY_TARGET_CANNOT_STORE"):
        target.validate_document(encoded(document()))
    with pytest.raises(StoreTargetError, match="BACKEND_CREATE_ONLY_PRIVILEGE_UNAVAILABLE"):
        role_descriptors(replace(selected, intent=TargetIntent.CREATE_AND_READBACK))


def test_metadata_projection_policy_and_backend_fls_have_the_same_exact_allowlist():
    from analyzer.store_policy import _METADATA_FIELDS
    assert frozenset(METADATA_READER_FIELDS) == _METADATA_FIELDS
    assert len(METADATA_READER_FIELDS) == len(set(METADATA_READER_FIELDS))
    assert all("*" not in name and name != "event.original" for name in METADATA_READER_FIELDS)


@pytest.mark.parametrize("backend", [Backend.ELASTICSEARCH, Backend.WAZUH_INDEXER_OPEN_SEARCH])
def test_unrestricted_reader_role_cannot_match_reviewed_security_even_with_a_new_hash(backend):
    selected = spec(backend=backend, intent=TargetIntent.READ_ONLY,
                    approved_version="8.19.20" if backend == Backend.ELASTICSEARCH else "2.19.3")
    observed = observation(selected)
    role = observed.security_descriptor["effective_roles"][selected.reader_role]
    if backend == Backend.ELASTICSEARCH:
        del role["indices"][0]["field_security"]
    else:
        del role["index_permissions"][0]["fls"]
    with pytest.raises(StoreTargetError, match="TARGET_EFFECTIVE_SECURITY_DESCRIPTOR_DIFFERS"):
        prepared(selected, observed)


@pytest.mark.parametrize("change", [
    {"alias": "soc-alerts-*"}, {"backing_index": "soc-events-synthetic-000001"},
    {"reader_principal": "admin"}, {"writer_principal": "synthetic_reader"},
    {"approved_version": "latest"}, {"expected_mapping_sha256": "0" * 64},
    {"approved_version": "8.19.21"}, {"contract": "unreviewed_schema"},
    {"endpoint_reference": "https://user:PRIVATE_PASSWORD@127.0.0.1:9200"},
    {"endpoint_reference": "http://127.0.0.1:9200"},
    {"expires_at": NOW}, {"reviewed_at": NOW + timedelta(seconds=1)},
])
def test_invalid_or_expired_review_is_rejected_without_input_echo(change):
    with pytest.raises(StoreTargetError) as caught:
        prepared(spec(**change))
    assert "PRIVATE_PASSWORD" not in str(caught.value)


@pytest.mark.parametrize("part", ["product", "version", "endpoint_reference", "alias", "mapping", "security"])
def test_hash_pinned_observation_still_requires_exact_reviewed_descriptors(part):
    selected = spec()
    observed = observation(selected)
    if part == "product":
        observed = replace(observed, product="OpenSearch")
    elif part == "version":
        observed = replace(observed, version="8.19.21")
    elif part == "endpoint_reference":
        observed = replace(observed, endpoint_reference="https://127.0.0.2:9200")
    elif part == "alias":
        observed.alias_descriptor[selected.backing_index]["aliases"][selected.alias]["is_write_index"] = False
    elif part == "mapping":
        observed.mapping_descriptor[selected.backing_index]["mappings"]["dynamic"] = True
    else:
        observed.security_descriptor["additional_effective_roles"] = ["all_access"]
    with pytest.raises(StoreTargetError):
        prepared(selected, observed)


def test_changed_descriptor_digest_is_not_silently_recomputed():
    selected = spec()
    observed = observation(selected)
    digest = hashlib.sha256(observation_bytes(observed)).hexdigest()
    observed.mapping_descriptor[selected.backing_index]["mappings"]["dynamic"] = False
    with pytest.raises(StoreTargetError, match="TARGET_OBSERVATION_HASH_DIFFERS"):
        prepare_target(selected, observed, expected_observation_sha256=digest, now=NOW)


def test_observation_and_receipt_mutation_do_not_change_prepared_commitment():
    selected = spec()
    observed = observation(selected)
    target = prepared(selected, observed)
    before = target.metadata_receipt()
    observed.security_descriptor.clear()
    before["runtime_verified"] = True
    assert target.metadata_receipt()["runtime_verified"] is False
    with pytest.raises(FrozenInstanceError):
        target.spec = spec(alias="soc-alerts-other")


def test_freshness_must_be_rechecked_at_operation_time():
    target = prepared()
    target.ensure_fresh(NOW)
    with pytest.raises(StoreTargetError, match="TARGET_REVIEW_EXPIRED_OR_NOT_YET_VALID"):
        target.ensure_fresh(NOW + timedelta(minutes=5))


def test_prepared_receipt_cannot_be_reused_with_a_changed_spec():
    target = prepared()
    changed = replace(target, spec=replace(target.spec, alias="soc-alerts-other"))
    with pytest.raises(StoreTargetError, match="PREPARED_TARGET_SPEC_COMMITMENT_DIFFERS"):
        changed.ensure_fresh(NOW)
    with pytest.raises(StoreTargetError, match="PREPARED_TARGET_SPEC_COMMITMENT_DIFFERS"):
        changed.validate_document(encoded(document()))


def test_full_schema_contract_does_not_silently_fill_a_fragment_to_fit():
    selected = spec(contract=UNIFIED_CONTRACT, expected_mapping_sha256=mapping_sha256(UNIFIED_CONTRACT))
    target = prepared(selected)
    assert target.metadata_receipt()["mapping_contract"] == UNIFIED_CONTRACT
    assert target.metadata_receipt()["complete_schema_validated"] is False
    with pytest.raises(StoreTargetError):
        target.validate_document(encoded(document()))


@pytest.mark.parametrize("mutator", [
    lambda row: row.update({"event.original": "unapproved_dotted_field"}),
    lambda row: row["event"].update({"severity": "HIGH"}),
    lambda row: row["event"].update({"original": row["event"]["original"].strip()}),
    lambda row: row["aegis"].update({"raw_event_ref": {"sha256": "0" * 64}}),
    lambda row: row["aegis"].update({"data_provenance": "ACTUAL"}),
    lambda row: row["source"].update({"port": True}),
    lambda row: row["destination"].update({"port": "80"}),
    lambda row: row["source"].update({"ip": "not-an-ip"}),
    lambda row: row["network"].update({"transport": "TCP"}),
    lambda row: row["rule"].update({"id": 9010001}),
    lambda row: row["aegis"].update({"time_drift_flag": False}),
])
def test_fragment_mutations_and_coercions_are_rejected(mutator):
    row = document()
    mutator(row)
    with pytest.raises(StoreTargetError):
        prepared().validate_document(encoded(row))


def test_explicit_source_created_uses_exact_five_second_boundary():
    row = document()
    row["event"]["created"] = "2026-11-25T07:59:05.000001Z"
    row["aegis"]["time_drift_flag"] = False
    prepared().validate_document(encoded(row))
    row["event"]["created"] = "2026-11-25T07:59:05.000002Z"
    with pytest.raises(StoreTargetError, match="TARGET_FRAGMENT_DRIFT_FLAG_DIFFERS"):
        prepared().validate_document(encoded(row))
    row["aegis"]["time_drift_flag"] = True
    prepared().validate_document(encoded(row))


def test_no_raw_content_is_returned_or_captured_in_fixed_errors():
    row = deepcopy(document())
    row["event"]["original"] = "PRIVATE_ORIGINAL_증적🙂"
    with pytest.raises(StoreTargetError) as caught:
        prepared().validate_document(encoded(row))
    assert "PRIVATE_ORIGINAL" not in str(caught.value)
    assert "PRIVATE_ORIGINAL" not in repr(prepared())


def data_stream_spec(**changes):
    values = {"layout": TargetLayout.DATA_STREAM,
              "backing_index": ".ds-soc-alerts-synthetic-2026.11.25-000002",
              "backing_index_uuid": "synthetic-write-index-uuid", "data_stream_generation": 2}
    values.update(changes)
    return spec(**values)


def data_stream_observation(selected):
    return TargetObservation("Elasticsearch", selected.approved_version, selected.endpoint_reference,
        NOW - timedelta(minutes=1), {},
        {selected.backing_index: {"mappings": mapping_for_contract(selected.contract)}},
        expected_security_descriptor(selected), {
            "name": selected.alias, "timestamp_field": "@timestamp", "generation": selected.data_stream_generation,
            "index_mode": "standard", "system": False, "replicated": False, "rollover_on_write": False,
            "indices": [
                {"index_name": ".ds-soc-alerts-synthetic-2026.11.24-000001", "index_uuid": "synthetic-old-index-uuid"},
                {"index_name": selected.backing_index, "index_uuid": selected.backing_index_uuid},
            ],
        })


def test_data_stream_profile_binds_exact_observed_write_index_uuid_and_layout():
    selected = data_stream_spec()
    observed = data_stream_observation(selected)
    target = prepared(selected, observed)
    target.validate_document(encoded(document()))
    result = target.metadata_receipt()
    assert result["target_layout"] == "DATA_STREAM"
    assert result["backing_index"] == selected.backing_index
    assert result["backing_index_uuid"] == selected.backing_index_uuid
    assert result["data_stream_generation"] == 2
    assert len(result["data_stream_descriptor_sha256"]) == 64
    assert result["runtime_verified"] is False
    assert result["data_stream_descriptor_scope"] == "REVIEWED_SELECTED_METADATA_NOT_FULL_SERVER_RESPONSE"


def test_regular_alias_layout_is_default_and_does_not_implicitly_become_a_stream():
    selected = spec()
    assert selected.layout == TargetLayout.REGULAR_ALIAS
    assert prepared(selected).metadata_receipt()["target_layout"] == "REGULAR_ALIAS"
    with pytest.raises(StoreTargetError):
        prepared(replace(selected, layout=TargetLayout.DATA_STREAM), observation(selected))


@pytest.mark.parametrize("change", [
    {"backing_index_uuid": None}, {"backing_index_uuid": "uuid/other"},
    {"data_stream_generation": None}, {"data_stream_generation": True},
    {"data_stream_generation": 0}, {"backing_index": "../outside"},
    {"backing_index": "a?x=y"}, {"backing_index": "a%2Foutside"},
    {"layout": "DATA_STREAM"}, {"backend": Backend.WAZUH_INDEXER_OPEN_SEARCH},
])
def test_data_stream_spec_requires_explicit_safe_typed_membership_fields(change):
    selected = replace(data_stream_spec(), **change)
    with pytest.raises(StoreTargetError):
        data_stream_observation(selected)


@pytest.mark.parametrize("change", [
    lambda row: row.update(name="soc-alerts-other"),
    lambda row: row.update(timestamp_field="event.ingested"),
    lambda row: row.update(generation=True),
    lambda row: row.update(generation=3),
    lambda row: row.update(index_mode="time_series"),
    lambda row: row.update(system=True),
    lambda row: row.update(replicated=True),
    lambda row: row.update(rollover_on_write=True),
    lambda row: row.update(indices=[]),
    lambda row: row["indices"][-1].update(index_uuid="different-write-uuid"),
    lambda row: row["indices"][-1].update(index_name=".ds-soc-alerts-other-2026.11.25-000002"),
    lambda row: row["indices"].reverse(),
    lambda row: row["indices"].append(dict(row["indices"][-1])),
    lambda row: row.update(unreviewed="metadata"),
])
def test_hash_pinned_stream_descriptor_still_requires_exact_identity_and_supported_mode(change):
    selected = data_stream_spec()
    observed = data_stream_observation(selected)
    change(observed.data_stream_descriptor)
    with pytest.raises(StoreTargetError):
        prepared(selected, observed)


def test_stream_membership_names_are_opaque_and_not_derived_from_dot_ds_date_or_generation():
    # Elastic explicitly says shrink/restore can change backing names. The safe
    # observed name+UUID, membership and external hash are the binding authority.
    selected = replace(data_stream_spec(), backing_index="restored-synthetic-write-index")
    target = prepared(selected, data_stream_observation(selected))
    assert target.metadata_receipt()["backing_index"] == "restored-synthetic-write-index"


def test_stream_role_separates_create_on_stream_from_read_of_exact_reviewed_backing():
    selected = data_stream_spec()
    roles = role_descriptors(selected)
    assert roles[selected.writer_role]["indices"] == [
        {"names": [selected.alias], "privileges": ["create_doc"], "allow_restricted_indices": False},
        {"names": [selected.backing_index], "privileges": ["read"], "allow_restricted_indices": False},
    ]
    assert roles[selected.reader_role]["indices"][0]["field_security"]["grant"] == list(METADATA_READER_FIELDS)
    assert "*" not in json.dumps(roles)


def test_stream_selection_cannot_be_smuggled_into_an_alias_observation_or_vice_versa():
    selected = data_stream_spec()
    observed = data_stream_observation(selected)
    with pytest.raises(StoreTargetError, match="DATA_STREAM_MUST_NOT_USE_ALIAS_DESCRIPTOR"):
        prepared(selected, replace(observed, alias_descriptor={"unreviewed": {}}))
    alias = spec()
    with pytest.raises(StoreTargetError, match="TARGET_ALIAS_DESCRIPTOR_DIFFERS"):
        prepared(alias, replace(observation(alias), data_stream_descriptor=observed.data_stream_descriptor))


def test_old_backing_membership_mutation_requires_a_new_external_observation_commitment():
    selected = data_stream_spec()
    observed = data_stream_observation(selected)
    digest = hashlib.sha256(observation_bytes(observed)).hexdigest()
    observed.data_stream_descriptor["indices"][0]["index_uuid"] = "changed-old-uuid"
    with pytest.raises(StoreTargetError, match="TARGET_OBSERVATION_HASH_DIFFERS"):
        prepare_target(selected, observed, expected_observation_sha256=digest, now=NOW)
