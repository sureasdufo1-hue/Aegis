"""One explicitly selected, locally reviewed reference publication.

The existing two-document registry is untouched. No lookup starts a model,
changes a review, extends a validity period, discovers files or follows sources.
"""
from __future__ import annotations

import hashlib
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path

from analyzer.ai.context import WITHHELD_TEXT, bounded_analysis_text
from analyzer.ai.rag.knowledge_store import KnowledgeAdmission, KnowledgeStore
from analyzer.ai.rag.retriever import KnowledgeRetriever
from analyzer.evidence import decode_json_object

PUBLICATION_PATH = "docs/ai/observation-knowledge-publication-2026-11-29.json"
PUBLICATION_SHA256 = "f85090cd812ef8946ffb51b0c7a82d35cfdccbd0b3e8d43fe8f0a1b8896e2311"
PUBLICATION_ID = "auth-observation-boundary-v1"
DOCUMENT_ID = "auth-observation-boundary"
DOCUMENT_PATH = "knowledge/AUTH_OBSERVATION_BOUNDARY_V1.md"
ACCESS_SCOPE = "explicit-auth-observation-reference"
SCOPE = "EXPLICIT_OBSERVATION_REFERENCE_TEXT_ONLY"
_SOURCES = {
    "docs/07-investigation/INV-AUTH-20261129-01.md",
    "docs/04-deployment/AUTH_V2_NATIVE_EXECUTION_2026-11-29.md",
    "docs/04-deployment/ASSET_RUNTIME_OBSERVATION_EXECUTION_2026-11-29.md",
    "playbooks/supplements/04_observation_evidence_scope_2026-11-29.md",
}
_KEYS = {"schema_version", "publication_id", "scope", "publication_status", "review", "validity",
         "applicability", "document", "source_proofs"}
_REVIEW = {"status", "reviewer", "review_reference", "principal_trust", "authenticated_approval", "reviewed_at"}


def _need(value):
    if not value:
        raise ValueError("OBSERVATION_PUBLICATION_UNAVAILABLE")


def _safe(value, maximum):
    _need(type(value) is str and 0 < len(value) <= maximum and value == value.strip() and
          bounded_analysis_text(value, max_chars=maximum) != WITHHELD_TEXT)
    return value


def _hash(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _uuid(value):
    parsed = uuid.UUID(value) if type(value) is str else None
    _need(parsed is not None and parsed.version == 4 and str(parsed) == value)
    return value


def _time(value):
    _need(type(value) is str and len(value) <= 80)
    parsed = datetime.fromisoformat(value)
    _need(parsed.tzinfo is not None and parsed.utcoffset() is not None)
    return parsed


def _load(root):
    with (root / PUBLICATION_PATH).open("rb") as stream:
        raw = stream.read(16385)
    _need(len(raw) <= 16384 and hashlib.sha256(raw).hexdigest() == PUBLICATION_SHA256)
    value = decode_json_object(raw)
    _need(set(value) == _KEYS and type(value["schema_version"]) is int and value["schema_version"] == 1 and
          value["publication_id"] == PUBLICATION_ID and value["scope"] == SCOPE and
          value["publication_status"] in {"DRAFT", "APPROVED"})
    review, validity, document = value["review"], value["validity"], value["document"]
    _need(type(review) is dict and set(review) == _REVIEW and review["status"] in {"CANDIDATE", "APPROVED", "REJECTED"} and
          review["principal_trust"] == "LOCAL_SELF_REPORTED" and review["authenticated_approval"] is False)
    _safe(review["reviewer"], 256)
    _safe(review["review_reference"], 256)
    _need(type(validity) is dict and set(validity) == {"valid_from", "valid_until", "decision_basis"} and
          validity["decision_basis"] in {"UNSET", "USER_EXPLICIT_FOR_THIS_PUBLICATION"})
    _need(type(document) is dict and set(document) == {"document_id", "source_root", "relative_path", "byte_length", "sha256", "source_version"} and
          document["document_id"] == DOCUMENT_ID and document["source_root"] == "detection" and
          document["relative_path"] == DOCUMENT_PATH and type(document["byte_length"]) is int and
          0 < document["byte_length"] <= 262144)
    _hash(document["sha256"])
    _safe(document["source_version"], 128)
    _need(value["applicability"] == {"source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "rule_ids": ["5760"],
                                    "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False})
    sources = value["source_proofs"]
    _need(type(sources) is list and len(sources) == len(_SOURCES) and
          all(type(row) is dict and set(row) == {"path", "byte_length", "sha256"} and
              row["path"] in _SOURCES and type(row["byte_length"]) is int and row["byte_length"] > 0 and
              _hash(row["sha256"]) for row in sources) and {row["path"] for row in sources} == _SOURCES)
    return value


def _base(work_id):
    return {"schema_version": 1, "scope": SCOPE, "status": "NOT_SELECTED", "publication_id": PUBLICATION_ID,
            "document_id": DOCUMENT_ID, "document_sha256": None,
            "selected_work_id": work_id if type(work_id) is str and re.fullmatch(
                r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}", work_id) else None,
            "review": None, "validity": None, "references": [], "knowledge_registration": "PREPARATION_ONLY",
            "authenticated_approval": False, "source_proofs_followed_at_lookup": False,
            "model_calls": 0, "actions_created": 0}


def select_observation_publication(work_id, observation, *, allowed_work_ids=(), root=None, clock=None):
    """Trusted explicit work selector; never accept a manifest/path/window from HTTP.

    NOT_SELECTED and other non-AVAILABLE states must leave the caller's existing
    preparation invocation unchanged, not pass an overriding empty knowledge list.
    The pinned publication holds its explicit registration period. This function
    never manufactures dates, inherits a prior period or renews a publication.
    """
    result = _base(work_id)
    try:
        _need(type(allowed_work_ids) in (tuple, frozenset) and len(allowed_work_ids) <= 16 and
              len(set(allowed_work_ids)) == len(allowed_work_ids))
        for identity in allowed_work_ids:
            _uuid(identity)
        if work_id not in allowed_work_ids:
            return result
        _uuid(work_id)
        _need(type(observation) is dict)
        if (observation.get("source_scope") != "MANAGER_SSH_AUTH_METADATA_ONLY" or
                observation.get("rule_id") != "5760" or observation.get("source_review") != "NOT_VERIFIED" or
                observation.get("counts_as_accepted_alert") is not False):
            result["status"] = "NOT_APPLICABLE"
            return result
        root = Path(root) if root is not None else Path(__file__).resolve().parents[3]
        publication = _load(root)
        review, validity, document = publication["review"], publication["validity"], publication["document"]
        result.update(document_sha256=document["sha256"], review=dict(review), validity=dict(validity))
        if (validity["valid_from"] is None or validity["valid_until"] is None or
                validity["decision_basis"] != "USER_EXPLICIT_FOR_THIS_PUBLICATION"):
            result["status"] = "VALIDITY_NOT_CONFIGURED"
            return result
        if (publication["publication_status"] != "APPROVED" or review["status"] != "APPROVED" or
                review["reviewed_at"] is None):
            result["status"] = "REVIEW_REQUIRED"
            return result
        starts, ends, reviewed = (_time(validity["valid_from"]), _time(validity["valid_until"]), _time(review["reviewed_at"]))
        _need(starts < ends and reviewed <= starts)
        now = clock() if clock is not None else datetime.now(UTC)
        _need(isinstance(now, datetime) and now.tzinfo is not None and now.utcoffset() is not None)
        if now < starts:
            result["status"] = "NOT_YET_VALID"
            return result
        if now >= ends:
            result["status"] = "EXPIRED"
            return result
        admission = KnowledgeAdmission.model_validate({**document, "review_status": "APPROVED",
            "reviewed_by": review["reviewer"], "review_reference": review["review_reference"],
            "reviewed_at": reviewed, "valid_from": starts, "valid_until": ends, "access_scopes": (ACCESS_SCOPE,)})
        store = KnowledgeStore(playbooks_dir=root / "playbooks", docs_dir=root / "docs/06-detection",
                               admissions=[admission], access_scope=ACCESS_SCOPE, clock=clock)
        envelope, citations = KnowledgeRetriever(store).retrieve_for_incident(
            ["SSH sshd Wazuh 5760"], ["Manager Agent"], top_k=8, max_chars_per_chunk=500)
        chunks = decode_json_object(envelope.encode())["chunks"]
        selected = [row for row in chunks if row["text_data"].startswith("## 한계·읽기 전용 다음 조사\n")]
        _need(len(selected) == 1)
        chunk = selected[0]
        citation = next(row for row in citations if row.chunk_id == chunk["chunk_id"])
        _need(citation.sha256 == document["sha256"] and len(chunk["text_data"]) <= 500)
        finished = clock() if clock is not None else datetime.now(UTC)
        _need(isinstance(finished, datetime) and finished.tzinfo is not None and finished >= now)
        if finished >= ends:
            result["status"] = "EXPIRED"
            return result
        result.update(status="AVAILABLE", knowledge_registration="REFERENCE_TEXT_ADMITTED_ONLY", references=[{
            "id": "D1", "kind": "REVIEWED_KNOWLEDGE", "label": chunk["document_title"],
            "sha256": document["sha256"], "hash_scope": "REVIEWED_DOCUMENT_BYTES", "text": chunk["text_data"],
            "chunk_id": citation.chunk_id, "source_version": citation.source_version, "access_scope": ACCESS_SCOPE,
            "use": "PAST_CASE_REFERENCE_NOT_SELECTED_EVENT_PROVENANCE"}])
        return result
    except (OSError, ValueError, TypeError, KeyError, AttributeError, StopIteration, RuntimeError, OverflowError):
        result.update(status="UNAVAILABLE", references=[], knowledge_registration="PREPARATION_ONLY")
        return result
