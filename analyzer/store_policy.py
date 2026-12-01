"""Explicit reviewed authorization for retained originals and one store target.

No identity provider, backend role, OS ACL, deployment or DLP completeness is
certified here. A trusted caller supplies an authenticated principal context and
per-original review; labels such as RUNTIME are never evidence of authenticity.
There is no file/network access, automatic grant, default principal or masking.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import hashlib
import re
from typing import Any

from analyzer.evidence import decode_json_object

MAX_ORIGINAL_BYTES = 1024 * 1024
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
_NAMESPACE = r"soc-(?:events|alerts)-[a-z0-9][a-z0-9._-]{0,79}"
_SAFE_ID = r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}"
_SHA = r"[0-9a-f]{64}"
_REF = "sha256:" + _SHA
_RESERVED = {"admin", "administrator", "root", "elastic", "kibanaserver", "wazuh-wui"}
_SECRET_KEYS = {"password", "passwd", "pwd", "client_secret", "api_key", "apikey",
                "access_token", "refresh_token", "private_key", "authorization",
                "cookie", "set-cookie"}
_SENSITIVE = tuple(re.compile(pattern, re.IGNORECASE) for pattern in (
    r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----",
    r"\bAKIA[0-9A-Z]{16}\b", r"\bghp_[0-9A-Za-z]{36}\b",
    r"\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b",
    r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/_=.-]{8,}",
    r"\b(?:password|passwd|client_secret|api_key|access_token|refresh_token)\s*[:=]\s*\S+",
    r"(?<!\d)\d{6}-[1-8]\d{6}(?!\d)",
    r"(?<!\d)010-\d{4}-\d{4}(?!\d)",
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
    r"(?<!\d)\d{2}-\d{2}-\d{6}-\d{2}(?!\d)",
    r"\b[MS]\d{8}\b",
))
_METADATA_FIELDS = frozenset({"@timestamp", "event.id", "event.domain", "event.category",
    "event.type", "event.action", "event.outcome", "event.severity", "event.ingested",
    "event.created", "source.ip", "source.port", "destination.ip", "destination.port",
    "network.transport", "rule.id", "rule.name", "host.name", "aegis.trace_id",
    "aegis.data_provenance", "aegis.raw_event_ref"})


class StorePolicyError(ValueError):
    """Configuration failures use fixed codes, never source/credential content."""


def _need(value: bool, code: str) -> None:
    if not value:
        raise StorePolicyError(code) from None


def _matches(value: Any, pattern: str) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _label(value: Any) -> bool:
    return _matches(value, _SAFE_ID)


def _utc(value: Any) -> bool:
    return (type(value) is datetime and value.tzinfo is not None
            and value.utcoffset() == timedelta(0))


@dataclass(frozen=True)
class PolicyPrincipal:
    principal_id: str
    role: str
    authentication_reference: str

    def __post_init__(self) -> None:
        _need(_label(self.principal_id) and self.principal_id.casefold() not in _RESERVED
              and not ({"admin", "administrator", "root"}
                       & set(re.split(r"[._-]", self.principal_id.casefold())))
              and type(self.role) is str and self.role in {"INGEST_WRITER", "DASHBOARD_READER"}
              and _label(self.authentication_reference), "EXPLICIT_NONADMIN_PRINCIPAL_REQUIRED")


@dataclass(frozen=True)
class OriginalApproval:
    raw_event_ref: str
    observation_id: str
    byte_length: int
    data_provenance: str
    document_id: str
    content_review_reference: str

    def __post_init__(self) -> None:
        _need(_matches(self.raw_event_ref, _REF)
              and _matches(self.observation_id, r"[a-z0-9][a-z0-9-]{0,63}:[0-9]{6}")
              and type(self.byte_length) is int and 0 < self.byte_length <= MAX_ORIGINAL_BYTES
              and type(self.data_provenance) is str and self.data_provenance in {"SYNTHETIC", "RUNTIME"}
              and _matches(self.document_id, _SAFE_ID) and _label(self.content_review_reference),
              "EXACT_REVIEWED_ORIGINAL_APPROVAL_REQUIRED")


@dataclass(frozen=True)
class StoreReview:
    review_id: str
    reviewer: str
    reviewed_at: datetime
    expires_at: datetime
    alias: str
    concrete_indices: tuple[str, ...]
    archive_run_id: str
    manifest_sha256: str
    seal_sha256: str
    originals: tuple[OriginalApproval, ...] = field(repr=False)
    classification: str
    target_layout: str = "REGULAR_ALIAS"

    def __post_init__(self) -> None:
        _need(_label(self.review_id) and _label(self.reviewer) and _utc(self.reviewed_at)
              and _utc(self.expires_at) and self.reviewed_at < self.expires_at,
              "EXPLICIT_TIME_BOUNDED_REVIEW_REQUIRED")
        _need(type(self.target_layout) is str and self.target_layout in {"REGULAR_ALIAS", "DATA_STREAM"},
              "EXPLICIT_POLICY_TARGET_LAYOUT_REQUIRED")
        _need(_matches(self.alias, _NAMESPACE) and type(self.concrete_indices) is tuple
              and 0 < len(self.concrete_indices) <= 32
              and all(name != self.alias and
                      ((_matches(name, _NAMESPACE) and
                        name.startswith("soc-events-" if self.alias.startswith("soc-events-") else "soc-alerts-"))
                       if self.target_layout == "REGULAR_ALIAS" else
                       (_matches(name, r"[a-z0-9.][a-z0-9._-]{0,254}") and name not in {".", ".."}))
                      for name in self.concrete_indices)
              and len(set(self.concrete_indices)) == len(self.concrete_indices),
              "EXACT_ALIAS_AND_CONCRETE_INDICES_REQUIRED")
        _need(self.target_layout != "DATA_STREAM" or len(self.concrete_indices) == 1,
              "EXACT_DATA_STREAM_WRITE_BACKING_REQUIRED")
        _need(_matches(self.archive_run_id, r"[a-z0-9][a-z0-9-]{0,63}")
              and _matches(self.manifest_sha256, _SHA) and _matches(self.seal_sha256, _SHA)
              and type(self.classification) is str and self.classification in {"PUBLIC", "INTERNAL"},
              "REVIEWED_ARCHIVE_COMMITMENT_REQUIRED")
        _need(type(self.originals) is tuple and 0 < len(self.originals) <= 128
              and all(type(row) is OriginalApproval for row in self.originals)
              and len({row.document_id for row in self.originals}) == len(self.originals)
              and len({row.observation_id for row in self.originals}) == len(self.originals)
              and all(row.observation_id.startswith(self.archive_run_id + ":")
                      for row in self.originals), "EXACT_UNIQUE_OBSERVATION_APPROVALS_REQUIRED")


def _sensitive_original(raw: bytes, *, max_bytes: int = MAX_ORIGINAL_BYTES) -> bool:
    """Conservative finite rejector, not complete PII/secret detection or masking."""
    if type(raw) is not bytes or not 0 < len(raw) <= max_bytes:
        return True
    try:
        text = raw.decode("utf-8", errors="strict")
        if any(pattern.search(text) for pattern in _SENSITIVE):
            return True
        # Scan parsed strings too: JSON escape sequences must not hide a match.
        stack: list[tuple[Any, int]] = [(decode_json_object(raw), 0)]
        nodes = 0
        while stack:
            item, depth = stack.pop()
            nodes += 1
            if nodes > 20000 or depth > 32:
                return True
            if type(item) is dict:
                if nodes + len(stack) + len(item) > 20000:
                    return True
                for key, value in item.items():
                    if key.casefold() in _SECRET_KEYS and value not in (None, ""):
                        return True
                    if any(pattern.search(key) for pattern in _SENSITIVE):
                        return True
                    stack.append((value, depth + 1))
            elif type(item) is list:
                if nodes + len(stack) + len(item) > 20000:
                    return True
                stack.extend((value, depth + 1) for value in item)
            elif type(item) is str and any(pattern.search(item) for pattern in _SENSITIVE):
                return True
        return False
    except Exception:
        return True


@dataclass(frozen=True)
class ReviewedStorePolicy:
    principal: PolicyPrincipal
    review: StoreReview
    clock: Callable[[], datetime] = field(repr=False)
    sensitive_content_guard: Callable[[bytes], bool] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _need(type(self.principal) is PolicyPrincipal and type(self.review) is StoreReview
              and callable(self.clock) and (self.sensitive_content_guard is None
                                          or callable(self.sensitive_content_guard)),
              "TYPED_REVIEW_PRINCIPAL_AND_CLOCK_REQUIRED")

    def _active(self, role: str) -> bool:
        observed = self.clock()
        return (self.principal.role == role and _utc(observed)
                and self.review.reviewed_at <= observed < self.review.expires_at)

    def _original_allowed(self, raw: bytes, approved: OriginalApproval) -> bool:
        return (type(raw) is bytes and len(raw) == approved.byte_length
                and hashlib.sha256(raw).hexdigest() == approved.raw_event_ref[7:]
                and not _sensitive_original(raw)
                and (self.sensitive_content_guard is None
                     or self.sensitive_content_guard(raw) is True))

    def _commitment(self, value: Any, approved: OriginalApproval) -> bool:
        return (isinstance(value, Mapping) and value.get("run_id") == self.review.archive_run_id
                and value.get("manifest_sha256") == self.review.manifest_sha256
                and value.get("seal_sha256") == self.review.seal_sha256
                and value.get("observation_id") == approved.observation_id)

    def __call__(self, action: str, metadata: Mapping[str, Any], raw: bytes | None) -> bool:
        """StorePolicyGuard; unknown/expired/malformed/mismatched calls deny."""
        try:
            if metadata.get("target_layout", "REGULAR_ALIAS") != self.review.target_layout:
                return False
            if (action not in {"EXPORT_ORIGINAL", "CREATE", "READBACK", "VERIFY_READBACK"}
                    or not self._active("INGEST_WRITER") or not isinstance(metadata, Mapping)
                    or metadata.get("requested_alias") != self.review.alias):
                return False
            selected = [row for row in self.review.originals
                        if row.document_id == metadata.get("document_id")]
            if len(selected) != 1:
                return False
            approved = selected[0]
            fragment = metadata.get("fragment_metadata")
            if metadata.get("scope") == "ARCHIVED_ALERT_PREPARATION_ONLY":
                if action != "EXPORT_ORIGINAL" or raw is not None:
                    return False
                return (metadata.get("raw_event_ref") == approved.raw_event_ref
                        and metadata.get("observation_id") == approved.observation_id
                        and metadata.get("data_provenance") == approved.data_provenance
                        and self._commitment(metadata.get("archive_export_commitment"), approved))
            if (not isinstance(fragment, Mapping)
                    or fragment.get("raw_event_ref") != approved.raw_event_ref
                    or fragment.get("data_provenance") != approved.data_provenance
                    or fragment.get("original_present") is not True
                    or not self._commitment(fragment.get("archive_export_commitment"), approved)):
                return False
            if action == "EXPORT_ORIGINAL":
                return raw is None
            if (metadata.get("raw_event_ref") != approved.raw_event_ref
                    or type(metadata.get("original_bytes")) is not int
                    or metadata["original_bytes"] != approved.byte_length
                    or metadata.get("original_sha256") != approved.raw_event_ref[7:]):
                return False
            if action == "CREATE":
                if (type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT_BYTES
                        or metadata.get("document_bytes") != len(raw)
                        or metadata.get("document_sha256") != hashlib.sha256(raw).hexdigest()
                        or _sensitive_original(raw, max_bytes=MAX_DOCUMENT_BYTES)):
                    return False
                document = decode_json_object(raw)
                event, aegis = document.get("event"), document.get("aegis")
                return (type(event) is dict and type(aegis) is dict
                        and type(event.get("original")) is str
                        and aegis.get("raw_event_ref") == approved.raw_event_ref
                        and aegis.get("data_provenance") == approved.data_provenance
                        and self._original_allowed(event["original"].encode("utf-8"), approved))
            if metadata.get("actual_index") not in self.review.concrete_indices:
                return False
            if action == "READBACK":
                return raw is None
            return self._original_allowed(raw, approved)
        except Exception:
            return False

    def archive_guard(self, action: str, metadata: Mapping[str, Any], raw: bytes | None) -> bool:
        """RawArchive guard for an already sealed package, never a new STORE."""
        try:
            if (action not in {"EXPORT_METADATA", "RESOLVE", "RELEASE"}
                    or not self._active("INGEST_WRITER") or not isinstance(metadata, Mapping)
                    or metadata.get("classification") != self.review.classification
                    or metadata.get("review_reference") != self.review.review_id):
                return False
            record = metadata.get("record")
            if not isinstance(record, Mapping):
                return False
            selected = [row for row in self.review.originals
                        if row.observation_id == record.get("observation_id")]
            if len(selected) != 1:
                return False
            approved = selected[0]
            if (record.get("record_sha256") != approved.raw_event_ref[7:]
                    or type(record.get("record_byte_length")) is not int
                    or record["record_byte_length"] != approved.byte_length
                    or record.get("record_hash_scope") != "INPUT_RECORD_BYTES_INCLUDING_FRAMING"):
                return False
            return self._original_allowed(raw, approved) if action == "RELEASE" else raw is None
        except Exception:
            return False

    def metadata_query_allowed(self, alias: str, fields: tuple[str, ...]) -> bool:
        """Only an explicit metadata projection; caller must enforce the response."""
        try:
            return (self._active("DASHBOARD_READER") and alias == self.review.alias
                    and type(fields) is tuple and 0 < len(fields) <= len(_METADATA_FIELDS)
                    and all(type(name) is str and name in _METADATA_FIELDS for name in fields)
                    and len(set(fields)) == len(fields))
        except Exception:
            return False

    def metadata_receipt(self) -> dict[str, Any]:
        return {"scope": "REVIEWED_LOCAL_POLICY_CONFIGURATION_NOT_BACKEND_ACCEPTANCE",
                "principal_id": self.principal.principal_id, "role": self.principal.role,
                "authentication_basis": "TRUSTED_CALLER_CONTEXT_NOT_AUTHENTICATED_BY_THIS_MODULE",
                "review_id": self.review.review_id, "reviewer": self.review.reviewer,
                "reviewed_at": self.review.reviewed_at.isoformat(),
                "expires_at": self.review.expires_at.isoformat(), "alias": self.review.alias,
                "target_layout": self.review.target_layout,
                "original_approval_count": len(self.review.originals),
                "backend_rbac_verified": False, "complete_dlp_verified": False,
                "runtime_verified": False}
