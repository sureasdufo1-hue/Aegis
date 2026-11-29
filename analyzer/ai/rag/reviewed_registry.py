"""Explicit two-document publication over the existing deny-by-default store.

The catalog hash is a repository publication pin, not a human signature or
runtime/model attestation. No directory discovery, approval write or model I/O.
"""
import hashlib
from datetime import timedelta
from pathlib import Path

from analyzer.ai.rag.knowledge_store import KnowledgeAdmission, KnowledgeStore
from analyzer.ai.rag.retriever import KnowledgeRetriever
from analyzer.evidence import decode_json_object

CATALOG_PATH = "docs/ai/reviewed-knowledge-2026-11-26.json"
CATALOG_SHA256 = "68473f79c40a558e258bd8309394a7e2c1e2c642db0c40320970a38c4cfce8e0"
ACCESS_SCOPE = "retained-case-analysis"
_DOCUMENTS = {
    "web-marker-packet-context": ("knowledge/WEB_MARKER_PACKET_CONTEXT_V1.md", "web-sql-20261125"),
    "diagnostic-classification-boundary": (
        "knowledge/DIAGNOSTIC_CLASSIFICATION_BOUNDARY_V1.md", "diagnostic-20261124"),
}


class ReviewedKnowledgeUnavailable(ValueError):
    """Content-free failure for an unavailable publication or selector."""


def build_reviewed_retriever(*, root: Path | None = None, case_id: str | None = None,
                             clock=None) -> KnowledgeRetriever:
    """Load this exact reviewed publication, with optional exact-case access.

    The caller supplies only a repository root or a known case, not manifests,
    file lists, review assertions or arbitrary access scopes from a request.
    Expired/changed document bytes remain rejected by KnowledgeStore per read.
    """
    if case_id is not None and case_id not in {value[1] for value in _DOCUMENTS.values()}:
        raise ReviewedKnowledgeUnavailable("REVIEWED_KNOWLEDGE_CASE_NOT_REGISTERED")
    root = Path(root) if root is not None else Path(__file__).resolve().parents[3]
    try:
        with (root / CATALOG_PATH).open("rb") as stream:
            raw = stream.read(16385)
        if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != CATALOG_SHA256:
            raise ValueError("CATALOG_PUBLICATION_DIFFERS")
        catalog = decode_json_object(raw)
        if (set(catalog) != {"catalog_version", "review_reference", "review_scope", "decision_basis",
                             "user_validity_days", "documents"}
                or type(catalog["catalog_version"]) is not int or catalog["catalog_version"] != 1
                or catalog["review_reference"] != "KR-20261126-01"
                or catalog["review_scope"] != "RETAINED_CASE_REFERENCE_ONLY"
                or catalog["decision_basis"] != "USER_REQUESTED_REVIEW_REGISTRATION_AND_30_DAY_VALIDITY"
                or type(catalog["user_validity_days"]) is not int or catalog["user_validity_days"] != 30
                or type(catalog["documents"]) is not list or len(catalog["documents"]) != 2):
            raise ValueError("CATALOG_SHAPE_DIFFERS")
        admissions, seen = [], set()
        for row in catalog["documents"]:
            if type(row) is not dict or set(row) != {"case_ids", "admission", "source_evidence"}:
                raise ValueError("DOCUMENT_SHAPE_DIFFERS")
            item = KnowledgeAdmission.model_validate(row["admission"])
            expected = _DOCUMENTS.get(item.document_id)
            if (expected is None or item.document_id in seen or item.source_root != "detection"
                    or item.relative_path != expected[0] or row["case_ids"] != [expected[1]]
                    or item.review_status != "APPROVED" or item.review_reference != catalog["review_reference"]
                    or item.reviewed_at != item.valid_from
                    or item.valid_until - item.valid_from != timedelta(days=30)
                    or item.access_scopes != (ACCESS_SCOPE, expected[1])):
                raise ValueError("DOCUMENT_PUBLICATION_DIFFERS")
            seen.add(item.document_id)
            if case_id is None or case_id == expected[1]:
                admissions.append(item)
        if seen != set(_DOCUMENTS):
            raise ValueError("DOCUMENT_SET_DIFFERS")
        return KnowledgeRetriever(KnowledgeStore(
            playbooks_dir=root / "playbooks", docs_dir=root / "docs/06-detection",
            admissions=admissions, access_scope=case_id or ACCESS_SCOPE, clock=clock,
        ))
    except (OSError, ValueError, TypeError, KeyError, UnicodeError):
        raise ReviewedKnowledgeUnavailable("REVIEWED_KNOWLEDGE_PUBLICATION_UNAVAILABLE") from None
