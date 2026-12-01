"""Explicit archived-alert to create-only storage bridge; no default deployment.

Calling this function can read an authorized original and write a real document.
The caller owns archive/transport/policy setup and deployment gates. Merely
constructing an ArchivedBatch or choosing replay does not authorize either.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from analyzer.ecs import IngestContext, build_ecs_fragment
from analyzer.ecs_store import ECSStoreTransport, StorePolicyGuard, StoreReceipt, create_and_verify_event
from analyzer.ingestion import ArchivedBatch
from analyzer.raw_archive import RawArchive


class ECSPipelineError(ValueError):
    """Fixed local preparation errors; transport/store errors retain uncertainty."""


def store_archived_alert(
    batch: ArchivedBatch, *, archive: RawArchive, alert_id: str,
    context: IngestContext, index: str, document_id: str,
    transport: ECSStoreTransport, policy_guard: StorePolicyGuard,
    endpoint_reference: str | None = None,
    unified_additions: Mapping[str, Any] | None = None,
    target_layout: str = "REGULAR_ALIAS", expected_backing_index: str | None = None,
) -> StoreReceipt:
    """Bind one retained observation to a fragment and an explicit destination.

    There is no automatic batch upload, ID-from-digest deduplication, new index,
    native Wazuh path replacement, analyst verdict or original response payload.
    A failed/uncertain create is never retried or removed by this bridge.
    """
    try:
        if not isinstance(batch, ArchivedBatch) or not isinstance(archive, RawArchive):
            raise ECSPipelineError("EXPLICIT_ARCHIVED_BATCH_REQUIRED")
        if (len(batch.alerts) != len(batch.bindings) or not 0 < len(batch.alerts) <= 128 or
                batch.seal.run_id != archive.run_id):
            raise ECSPipelineError("BATCH_ARCHIVE_IDENTITY_DIFFERS")
        alerts = [row for row in batch.alerts if row.id == alert_id]
        bindings = [row for row in batch.bindings if row.alert_id == alert_id]
        if len(alerts) != 1 or len(bindings) != 1:
            raise ECSPipelineError("EXACT_ARCHIVED_ALERT_REQUIRED")
        alert, binding = alerts[0], bindings[0]
        evidence = alert.raw_evidence
        if (evidence is None or binding.raw_event_ref != "sha256:" + evidence.sha256 or
                binding.engine != alert.engine or binding.data_provenance != alert.data_provenance):
            raise ECSPipelineError("ARCHIVED_ALERT_BINDING_DIFFERS")
        evidence.assert_record(alert.raw_data)
        if not callable(policy_guard):
            raise ECSPipelineError("SOURCE_EXPORT_POLICY_DENIED") from None
        try:
            allowed = policy_guard("EXPORT_ORIGINAL", {
                "scope": "ARCHIVED_ALERT_PREPARATION_ONLY", "alert_id": alert.id,
                "raw_event_ref": binding.raw_event_ref, "observation_id": binding.observation_id,
                "requested_alias": index, "document_id": document_id,
                "target_layout": target_layout,
                "data_provenance": binding.data_provenance.value,
                "archive_export_commitment": {
                    "run_id": batch.seal.run_id,
                    "manifest_sha256": batch.seal.manifest_sha256,
                    "seal_sha256": batch.seal.seal_sha256,
                    "observation_id": binding.observation_id,
                },
            }, None)
        except Exception:
            raise ECSPipelineError("SOURCE_EXPORT_POLICY_GUARD_FAILED") from None
        if allowed is not True:
            raise ECSPipelineError("SOURCE_EXPORT_POLICY_DENIED")
        # The archive checks its trusted external seal, record FD/hash and its
        # own export policy before releasing exact bytes, including framing.
        raw_export = archive.export_event(binding.raw_event_ref, binding.observation_id,
                                           expected_seal=batch.seal, include_original=True)
    except ECSPipelineError:
        raise
    except Exception:
        raise ECSPipelineError("ARCHIVED_EVENT_PREPARATION_REJECTED") from None

    # Preserve the adapter's fixed time-window reason and safe rejection receipt.
    fragment = build_ecs_fragment(alert, context, raw_export=raw_export)
    # Preserve StoreError side-effect uncertainty if PUT was attempted. Do not
    # collapse a possibly-created document into a harmless preparation failure.
    options = {"endpoint_reference": endpoint_reference}
    if unified_additions is not None:
        options["unified_additions"] = unified_additions
    if target_layout != "REGULAR_ALIAS" or expected_backing_index is not None:
        options.update(target_layout=target_layout, expected_backing_index=expected_backing_index)
    return create_and_verify_event(fragment, index=index, document_id=document_id,
                                   transport=transport, policy_guard=policy_guard, **options)
