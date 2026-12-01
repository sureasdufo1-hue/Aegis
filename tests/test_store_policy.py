"""SYNTHETIC policy fixtures; not authentication, DLP or backend evidence."""
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
import hashlib
import json
import traceback

import pytest

from analyzer.store_policy import (
    OriginalApproval, PolicyPrincipal, ReviewedStorePolicy, StorePolicyError, StoreReview,
)

NOW = datetime(2026, 11, 25, 8, 0, tzinfo=UTC)
RAW = b'{"data_provenance":"SYNTHETIC","message":"harmless-marker"}\n'


def prepared(*, raw=RAW, role="INGEST_WRITER", clock=lambda: NOW, extra_guard=None):
    digest = hashlib.sha256(raw).hexdigest()
    approved = OriginalApproval("sha256:" + digest, "synthetic-policy:000001", len(raw),
                                "SYNTHETIC", "synthetic-document-01", "synthetic-content-review")
    review = StoreReview("synthetic-review", "synthetic-reviewer", NOW - timedelta(minutes=1),
                         NOW + timedelta(minutes=1), "soc-alerts-synthetic-policy",
                         ("soc-alerts-synthetic-policy-000001",), "synthetic-policy",
                         "1" * 64, "2" * 64, (approved,), "INTERNAL")
    principal = PolicyPrincipal("synthetic-writer" if role == "INGEST_WRITER" else "synthetic-reader",
                                role, "synthetic-auth-context")
    policy = ReviewedStorePolicy(principal, review, clock, extra_guard)
    commitment = {"run_id": review.archive_run_id, "manifest_sha256": review.manifest_sha256,
                  "seal_sha256": review.seal_sha256, "observation_id": approved.observation_id}
    fragment = {"raw_event_ref": approved.raw_event_ref, "data_provenance": "SYNTHETIC",
                "original_present": True, "archive_export_commitment": commitment}
    metadata = {"requested_alias": review.alias, "document_id": approved.document_id,
                "fragment_metadata": fragment, "raw_event_ref": approved.raw_event_ref,
                "original_bytes": len(raw), "original_sha256": digest,
                "actual_index": review.concrete_indices[0]}
    return policy, metadata, commitment


def test_data_stream_review_requires_explicit_layout_and_exact_backing():
    policy, metadata, _ = prepared()
    backing = ".ds-soc-alerts-synthetic-opaque"
    with pytest.raises(StorePolicyError):
        replace(policy.review, concrete_indices=(backing,))
    stream_review = replace(policy.review, target_layout="DATA_STREAM", concrete_indices=(backing,))
    selected = replace(policy, review=stream_review)
    metadata = {**metadata, "target_layout": "DATA_STREAM", "actual_index": backing}
    assert selected("READBACK", metadata, None)
    metadata["target_layout"] = "REGULAR_ALIAS"
    assert not selected("READBACK", metadata, None)


def create_arguments(policy, metadata, raw=RAW):
    document = json.dumps({"@timestamp": "2026-11-25T08:00:00Z",
                           "event": {"original": raw.decode("utf-8")},
                           "aegis": {"raw_event_ref": metadata["raw_event_ref"],
                                     "data_provenance": "SYNTHETIC"}},
                          ensure_ascii=False).encode("utf-8")
    supplied = {**metadata, "document_bytes": len(document),
                "document_sha256": hashlib.sha256(document).hexdigest()}
    return supplied, document


def test_exact_writer_export_create_readback_and_original_are_admitted():
    policy, metadata, commitment = prepared()
    approved = policy.review.originals[0]
    initial = {"scope": "ARCHIVED_ALERT_PREPARATION_ONLY", "requested_alias": policy.review.alias,
               "document_id": approved.document_id, "raw_event_ref": approved.raw_event_ref,
               "observation_id": approved.observation_id, "data_provenance": "SYNTHETIC",
               "archive_export_commitment": commitment}
    assert policy("EXPORT_ORIGINAL", initial, None)
    assert policy("EXPORT_ORIGINAL", metadata, None)
    supplied, document = create_arguments(policy, metadata)
    assert policy("CREATE", supplied, document)
    assert policy("READBACK", metadata, None)
    assert policy("VERIFY_READBACK", metadata, RAW)
    assert RAW.endswith(b"\n")
    assert policy.metadata_receipt()["runtime_verified"] is False
    assert policy.metadata_receipt()["backend_rbac_verified"] is False


@pytest.mark.parametrize("change", [
    {"requested_alias": "soc-alerts-other"}, {"document_id": "another-document"},
    {"actual_index": "soc-alerts-unreviewed-000001"}, {"original_bytes": True},
    {"raw_event_ref": "sha256:" + "0" * 64}, {"original_sha256": "0" * 64},
])
def test_exact_targets_originals_and_typed_lengths_cannot_be_changed(change):
    policy, metadata, _ = prepared()
    assert not policy("READBACK", {**metadata, **change}, None)


@pytest.mark.parametrize("action,raw", [("DELETE", None), ("UPDATE", None), ("", None),
                                        ("EXPORT_ORIGINAL", RAW), ("READBACK", RAW),
                                        ("VERIFY_READBACK", None)])
def test_unknown_actions_or_unexpected_raw_payloads_deny(action, raw):
    policy, metadata, _ = prepared()
    assert not policy(action, metadata, raw)


@pytest.mark.parametrize("key,value", [("run_id", "another-run"),
                                        ("manifest_sha256", "0" * 64),
                                        ("seal_sha256", "0" * 64),
                                        ("observation_id", "synthetic-policy:000002")])
def test_fragment_commitments_bind_each_exact_archive_observation(key, value):
    policy, metadata, _ = prepared()
    metadata["fragment_metadata"]["archive_export_commitment"][key] = value
    assert not policy("EXPORT_ORIGINAL", metadata, None)


def test_provenance_label_alone_cannot_authorize_an_unknown_original():
    policy, metadata, _ = prepared()
    metadata["fragment_metadata"]["data_provenance"] = "RUNTIME"
    assert not policy("EXPORT_ORIGINAL", metadata, None)
    assert not policy("EXPORT_ORIGINAL", {"data_provenance": "RUNTIME"}, None)


@pytest.mark.parametrize("instant", [NOW - timedelta(minutes=2), NOW + timedelta(minutes=1)])
def test_future_review_and_exact_expiry_boundary_are_denied(instant):
    policy, metadata, _ = prepared(clock=lambda: instant)
    assert not policy("EXPORT_ORIGINAL", metadata, None)


def test_clock_exceptions_and_non_utc_observations_deny_without_leaking():
    def broken():
        raise RuntimeError("SYNTHETIC_PRIVATE_CALLBACK_CONTENT")
    policy, metadata, _ = prepared(clock=broken)
    assert not policy("EXPORT_ORIGINAL", metadata, None)
    policy = replace(policy, clock=lambda: NOW.replace(tzinfo=None))
    assert not policy("EXPORT_ORIGINAL", metadata, None)


@pytest.mark.parametrize("raw", [
    b'{"password":"SYNTHETIC-DO-NOT-USE"}',
    b'{"message":"password=SYNTHETIC-DO-NOT-USE"}',
    b'{"message":"-----BEGIN OPENSSH PRIVATE KEY-----"}',
    b'{"message":"AKIA0000000000000000"}',
    b'{"message":"ghp_000000000000000000000000000000000000"}',
    b'{"message":"Bearer SYNTHETIC-TOKEN-ONLY"}',
    b'{"message":"synthetic@example.invalid"}',
    b'{"message":"010-0000-0000"}',
    b'{"message":"000000-1000000"}',
    b'{"message":"M00000000"}',
    b'{"message":"00-00-000000-00"}',
    b'{"message":"synthetic\\u0040example.invalid"}',
    b'{"api\\u005fkey":"SYNTHETIC"}',
    b'{"authorization":"Basic U1lOVEhFVElDOk9OTFk="}',
    b'{"data_provenance":"SYNTHETIC","data_provenance":"RUNTIME"}',
])
def test_sensitive_or_ambiguous_bytes_deny_even_with_an_exact_hash_approval(raw):
    policy, metadata, _ = prepared(raw=raw)
    supplied, document = create_arguments(policy, metadata, raw)
    assert not policy("CREATE", supplied, document)
    assert not policy("VERIFY_READBACK", metadata, raw)


def test_source_newline_and_original_byte_changes_are_not_silently_normalized():
    policy, metadata, _ = prepared()
    assert not policy("VERIFY_READBACK", metadata, RAW.rstrip(b"\n"))
    supplied, document = create_arguments(policy, metadata, RAW.rstrip(b"\n"))
    assert not policy("CREATE", supplied, document)


def test_document_snapshot_digest_and_top_level_sensitive_fields_are_checked():
    policy, metadata, _ = prepared()
    supplied, document = create_arguments(policy, metadata)
    assert not policy("CREATE", {**supplied, "document_sha256": "0" * 64}, document)
    changed = json.loads(document)
    changed["password"] = "SYNTHETIC-DO-NOT-USE"
    raw = json.dumps(changed).encode()
    supplied.update(document_bytes=len(raw), document_sha256=hashlib.sha256(raw).hexdigest())
    assert not policy("CREATE", supplied, raw)


def test_optional_guard_only_restricts_the_builtin_rejector_and_exceptions_deny():
    policy, metadata, _ = prepared(extra_guard=lambda _: False)
    assert not policy("VERIFY_READBACK", metadata, RAW)
    policy, metadata, _ = prepared(raw=b'{"password":"SYNTHETIC"}', extra_guard=lambda _: True)
    assert not policy("VERIFY_READBACK", metadata, b'{"password":"SYNTHETIC"}')
    def broken(_):
        raise RuntimeError("SYNTHETIC_PRIVATE_CALLBACK_CONTENT")
    policy, metadata, _ = prepared(extra_guard=broken)
    assert not policy("VERIFY_READBACK", metadata, RAW)


def test_sealed_archive_guard_requires_exact_observation_and_review():
    policy, _, _ = prepared()
    approval = policy.review.originals[0]
    metadata = {"classification": "INTERNAL", "review_reference": policy.review.review_id,
                "record": {"observation_id": approval.observation_id,
                           "record_sha256": approval.raw_event_ref[7:],
                           "record_byte_length": len(RAW),
                           "record_hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING"}}
    assert policy.archive_guard("EXPORT_METADATA", metadata, None)
    assert policy.archive_guard("RESOLVE", metadata, None)
    assert policy.archive_guard("RELEASE", metadata, RAW)
    assert not policy.archive_guard("STORE", metadata, RAW)
    assert not policy.archive_guard("RELEASE", {**metadata, "classification": "RESTRICTED"}, RAW)
    assert not policy.archive_guard("RELEASE", {**metadata, "review_reference": "other-review"}, RAW)
    metadata["record"]["observation_id"] = "synthetic-policy:000002"
    assert not policy.archive_guard("RESOLVE", metadata, None)


def test_dashboard_role_is_metadata_only_and_cannot_store_or_export_originals():
    policy, metadata, _ = prepared(role="DASHBOARD_READER")
    for action in ("EXPORT_ORIGINAL", "CREATE", "READBACK", "VERIFY_READBACK"):
        assert not policy(action, metadata, None)
    assert policy.metadata_query_allowed(policy.review.alias, ("@timestamp", "rule.id"))
    assert not policy.metadata_query_allowed(policy.review.alias, ("event.original",))
    assert not policy.metadata_query_allowed(policy.review.alias, ("*",))
    assert not policy.metadata_query_allowed(policy.review.alias, ("rule.id", "rule.id"))
    assert not policy.metadata_query_allowed(policy.review.alias, ())
    assert not policy.metadata_query_allowed("soc-alerts-another", ("rule.id",))
    writer, _, _ = prepared()
    assert not writer.metadata_query_allowed(writer.review.alias, ("rule.id",))


@pytest.mark.parametrize("principal", ["admin", "root", "elastic", "svc-admin", "administrator"])
def test_admin_and_builtin_superusers_are_refused(principal):
    with pytest.raises(StorePolicyError, match="^EXPLICIT_NONADMIN_PRINCIPAL_REQUIRED$"):
        PolicyPrincipal(principal, "INGEST_WRITER", "synthetic-auth")


def test_configuration_is_frozen_and_broad_or_empty_grants_are_refused():
    policy, _, _ = prepared()
    with pytest.raises(FrozenInstanceError):
        policy.review.alias = "soc-alerts-another"
    for changes in ({"alias": "soc-alerts-*"}, {"concrete_indices": ()},
                    {"concrete_indices": ("soc-alerts-*",)}, {"originals": ()},
                    {"classification": "RESTRICTED"}, {"expires_at": NOW - timedelta(days=1)}):
        with pytest.raises(StorePolicyError):
            replace(policy.review, **changes)
    invalid_reference = "SYNTHETIC_PRIVATE_CONFIG_VALUE"
    with pytest.raises(StorePolicyError, match="EXACT_REVIEWED_ORIGINAL_APPROVAL_REQUIRED") as error:
        replace(policy.review.originals[0], raw_event_ref=invalid_reference)
    assert invalid_reference not in "".join(traceback.format_exception(error.value))
