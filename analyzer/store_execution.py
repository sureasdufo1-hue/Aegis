"""Opt-in composition of reviewed archive, policy, destination and store journal.

Construction/preparation never authorizes deployment. Calling execute() may read
an approved original and send one real create followed by one readback. The caller
must first satisfy the Lab's storage, recovery, visibility and deployment gates.
No account, index, alias, firewall, VM, native Agent or current dashboard is changed.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
import hashlib
import json
from typing import Any
from urllib.parse import urlsplit

from analyzer.ecs import IngestContext
from analyzer.ecs_pipeline import store_archived_alert
from analyzer.ecs_store import ECSStoreError, StoreReceipt, StoreResponse
from analyzer.ecs_transport import VerifiedLoopbackStoreTransport
from analyzer.evidence import decode_json_object
from analyzer.ingestion import ArchivedBatch
from analyzer.raw_archive import RawArchive
from analyzer.store_journal import JournalAttempt, StoreJournal
from analyzer.store_policy import ReviewedStorePolicy
from analyzer.store_target import Backend, PreparedTarget, TargetIntent, TargetLayout, UNIFIED_CONTRACT


class StoreExecutionError(ValueError):
    def __init__(self, code: str, *, receipt: dict[str, Any]):
        super().__init__(code)
        self._receipt = _encoded(receipt)

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._receipt)


def _encoded(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _need(condition: bool) -> None:
    if not condition:
        raise ValueError("REVIEWED_STORE_DEPENDENCIES_DIFFER") from None


def _now(clock: Callable[[], datetime] | None) -> datetime:
    value = datetime.now(UTC) if clock is None else clock()
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0))
    return value.astimezone(UTC)


@dataclass(frozen=True)
class StoreExecutionReceipt:
    _metadata: bytes = field(repr=False)

    def metadata_receipt(self) -> dict[str, Any]:
        return decode_json_object(self._metadata)


class _BoundTransport:
    def __init__(self, target: PreparedTarget, transport: VerifiedLoopbackStoreTransport,
                 document_id: str, clock: Callable[[], datetime] | None):
        self.target, self.transport, self.document_id, self.clock = target, transport, document_id, clock
        self.external_create_attempted = False
        self.external_read_attempted = False

    def request(self, method: str, path: str, body: bytes | None) -> StoreResponse:
        self.target.ensure_fresh(_now(self.clock))
        spec = self.target.spec
        if method == "PUT":
            required_target = "require_data_stream=true" if spec.layout == TargetLayout.DATA_STREAM else "require_alias=true"
            _need(not self.external_create_attempted and not self.external_read_attempted and
                  path == f"/{spec.alias}/_create/{self.document_id}?{required_target}")
            self.target.validate_document(body)
            self.external_create_attempted = True
        else:
            _need(method == "GET" and self.external_create_attempted and not self.external_read_attempted and
                  path == f"/{spec.backing_index}/_doc/{self.document_id}" and body is None)
            self.external_read_attempted = True
        return self.transport.request(method, path, body)


def execute_reviewed_archived_alert(
    batch: ArchivedBatch, *, archive: RawArchive, alert_id: str, context: IngestContext,
    document_id: str, target: PreparedTarget, policy: ReviewedStorePolicy,
    transport: VerifiedLoopbackStoreTransport, journal: StoreJournal, attempt_id: str,
    unified_additions: Mapping[str, Any] | None = None,
    clock: Callable[[], datetime] | None = None,
) -> StoreExecutionReceipt:
    """One journalled attempt, with no implicit credentials or broad backend roles.

    The supplied principal/authentication reference and observed target descriptors
    are trusted caller context, not independent authentication/RBAC attestations.
    The transport supplies actual CA/hostname TLS verification when invoked.
    OpenSearch writes remain blocked: its index privilege is not create-only.
    Full ADR-017 fields must be explicit additions; no missing source values,
    severity, domain, risk score, trace ID or analyst verdict are fabricated.
    """
    state: dict[str, Any] = {"scope": "REVIEWED_LOCAL_STORE_ATTEMPT_NOT_RUNTIME_ACCEPTANCE",
                            "runtime_verified": False, "create_request_attempted": False,
                            "document_may_exist": False, "journal_intent_recorded": False,
                            "journal_terminal_recorded": False, "automatic_replay": False}
    attempt: JournalAttempt | None = None
    bound: _BoundTransport | None = None
    try:
        _need(type(target) is PreparedTarget and type(policy) is ReviewedStorePolicy and
              type(transport) is VerifiedLoopbackStoreTransport and type(journal) is StoreJournal and
              type(batch) is ArchivedBatch and type(archive) is RawArchive and
              (clock is None or callable(clock)))
        observed_at = _now(clock)
        target.ensure_fresh(observed_at)
        spec, review = target.spec, policy.review
        _need(spec.intent == TargetIntent.CREATE_AND_READBACK and spec.backend == Backend.ELASTICSEARCH and
              spec.contract == UNIFIED_CONTRACT and type(unified_additions) is dict and
              policy.principal.role == "INGEST_WRITER" and
              policy.principal.principal_id == spec.writer_principal == transport.username and
              review.reviewer == spec.reviewer and
              review.target_layout == spec.layout.value and
              review.alias == spec.alias and review.concrete_indices == (spec.backing_index,) and
              review.archive_run_id == archive.run_id == batch.seal.run_id and
              review.manifest_sha256 == batch.seal.manifest_sha256 and
              review.seal_sha256 == batch.seal.seal_sha256)
        origin = urlsplit(spec.endpoint_reference)
        _need(transport.server_name == origin.hostname and transport.port == (origin.port or 443))
        _need(transport.allowed_data_stream_backings ==
              ((spec.backing_index,) if spec.layout == TargetLayout.DATA_STREAM else ()))
        bindings = [row for row in batch.bindings if row.alert_id == alert_id]
        _need(len(bindings) == 1)
        binding = bindings[0]
        approvals = [row for row in review.originals if row.document_id == document_id]
        _need(len(approvals) == 1 and approvals[0].raw_event_ref == binding.raw_event_ref and
              approvals[0].observation_id == binding.observation_id and
              approvals[0].data_provenance == binding.data_provenance.value)
        target_metadata = target.metadata_receipt()
        target_sha = hashlib.sha256(_encoded(target_metadata)).hexdigest()
        # Commit a metadata-only intent BEFORE export, DLP or network operations.
        attempt = journal.begin(attempt_id, document_id=document_id,
            raw_event_ref=binding.raw_event_ref, observation_id=binding.observation_id,
            target_sha256=target_sha, observed_at=observed_at)
        state.update(journal_intent_recorded=True, attempt_id=attempt.attempt_id,
                     intent_sha256=attempt.intent_sha256, target_sha256=target_sha)
        bound = _BoundTransport(target, transport, document_id, clock)

        def guard(action: str, metadata: Mapping[str, Any], raw: bytes | None) -> bool:
            target.ensure_fresh(_now(clock))
            if action == "CREATE":
                target.validate_document(raw)
            return policy(action, metadata, raw)

        stored: StoreReceipt = store_archived_alert(batch, archive=archive, alert_id=alert_id,
            context=context, index=spec.alias, document_id=document_id, transport=bound,
            policy_guard=guard, endpoint_reference=spec.endpoint_reference,
            unified_additions=unified_additions, target_layout=spec.layout.value,
            expected_backing_index=spec.backing_index if spec.layout == TargetLayout.DATA_STREAM else None)
        metadata = stored.metadata_receipt()
        state.update(create_request_attempted=True, document_may_exist=True)
        receipt_sha = hashlib.sha256(_encoded(metadata)).hexdigest()
        state.update(store_receipt=metadata, store_receipt_sha256=receipt_sha)
        terminal = journal.finish(attempt, outcome="EXACT_READBACK_MATCHED", observed_at=_now(clock),
            create_request_attempted=True, document_may_exist=True, receipt_sha256=receipt_sha)
        state["journal_terminal_recorded"] = True
        return StoreExecutionReceipt(_encoded({**state, "store_receipt": metadata,
            "policy_receipt": policy.metadata_receipt(), "target_receipt": target_metadata,
            "journal_result": terminal, "siem_e2e_acceptance": "NOT VERIFIED"}))
    except Exception as error:
        if bound is not None:
            state["create_request_attempted"] = bound.external_create_attempted
            state["document_may_exist"] = bound.external_create_attempted
        if type(error) is ECSStoreError:
            # Preserve response/uncertainty metadata, never arbitrary exception text.
            store_state = error.metadata_receipt()
            state["store_failure_receipt"] = store_state
            # The generic store marks its call into the wrapper as an attempt.
            # The wrapper may still reject before reaching the external client;
            # its boundary flags remain authoritative for possible remote effects.
        if attempt is not None:
            outcome = "STORE_OUTCOME_UNCERTAIN" if state["document_may_exist"] else "REJECTED_BEFORE_STORE"
            try:
                journal.finish(attempt, outcome=outcome, observed_at=_now(clock),
                    create_request_attempted=state["create_request_attempted"],
                    document_may_exist=state["document_may_exist"])
                state["journal_terminal_recorded"] = True
            except Exception:
                # The immutable intent remains the reconciliation anchor. Do not
                # suppress uncertain remote side effects or attempt another PUT.
                state["journal_terminal_recorded"] = False
        raise StoreExecutionError("REVIEWED_STORE_ATTEMPT_REJECTED_OR_UNCERTAIN", receipt=state) from None
