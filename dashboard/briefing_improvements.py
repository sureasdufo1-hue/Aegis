"""Explicit reviewed-briefing adapter for the retained new web case only.

The trusted launcher supplies the already admitted source/service and private
candidate store. Reading or registering a proposal never runs a model or an
action, changes a review, or imports authority from the older case archive.
"""
from __future__ import annotations

from copy import deepcopy

from fastapi import HTTPException

from analyzer.ai.investigation_briefing import BriefingUnavailable
from analyzer.ai.providers.activation import (
    APPROVED_LOCK_SHA256,
    EXE_SHA256,
    MANIFEST_SHA256,
    MODEL,
    VERSION,
)
from dashboard.case_ai_review import (
    _RECORD_KEYS,
    ReviewUnavailable,
    _digest,
    _text,
    canonical_draft_sha256,
)
from dashboard.case_briefing import CaseBriefingError, CaseBriefingService
from dashboard.case_feedback import (
    CASE_PLAYBOOKS,
    CaseFeedbackStore,
    FeedbackUnavailable,
    _review_binding,
    _sha,
)
from dashboard.case_improvements import CaseImprovementService, read_playbook
from dashboard.reviewed_ai_archive import canonical_sha256

CASE_ID = "web-sql-20261126-01"


def _need(value):
    if not value:
        raise FeedbackUnavailable("BRIEFING_FEEDBACK_BASIS_UNAVAILABLE")


class BriefingImprovementService(CaseImprovementService):
    """Same candidate format, with an explicit native briefing source adapter."""

    def __init__(self, service: CaseBriefingService, store: CaseFeedbackStore):
        if (type(service) is not CaseBriefingService or type(store) is not CaseFeedbackStore or
                CASE_ID not in service.case_ids or store.allowed_case_ids != frozenset({CASE_ID})):
            raise ValueError("EXPLICIT_BRIEFING_FEEDBACK_SOURCES_REQUIRED")
        self.service, self.store = service, store
        self.case_ids = frozenset({CASE_ID})

    def _basis(self, case_id, source):
        try:
            _need(case_id == CASE_ID and case_id not in self.service._inflight)
            card, _ = source(case_id)
            _need(type(card) is dict and card.get("case_id") == case_id and
                  card.get("origin") == "HISTORICAL_MEASURED" and
                  card.get("scope") == "RETAINED_CASE_INTELLIGENCE_ONLY" and
                  card.get("generator") == "REVIEWED_CASE_PROJECTION" and card.get("model_executed") is False)
            source_sha = canonical_sha256(card)
            envelope = self.service.get(case_id)
            draft = envelope.get("briefing_draft")
            _need(envelope.get("case_id") == case_id and envelope.get("status") == "draft" and
                  type(draft) is dict and draft.get("case_id") == case_id and
                  draft.get("kind") == "AI_INVESTIGATION_BRIEFING" and
                  draft.get("source_origin") == "HISTORICAL_MEASURED" and draft.get("model_executed") is True and
                  draft.get("actions_created") == 0 and draft.get("approval_requests") == [] and
                  draft.get("global_gates") == "BLOCKED" and
                  canonical_draft_sha256(draft, allowed_case_ids=self.service.case_ids) == draft.get("draft_sha256"))
            prepared = self.service._prepare(case_id)
            _need(draft["input_sha256"] == prepared["input_sha256"])
            proof, info = draft["runtime_identity"], draft["model_info"]
            _sha(proof["proof_sha256"])
            _need(type(proof) is dict and type(info) is dict and
                  info.get("model_executed") is True and info.get("is_mock") is False and
                  info.get("model_identity_verified") is True and info.get("input_sha256") == draft["input_sha256"] and
                  info.get("runtime_identity") == proof and all(proof.get(key) == value for key, value in {
                      "server_version": VERSION, "model_name": MODEL, "model_manifest_sha256": MANIFEST_SHA256,
                      "executable_sha256": EXE_SHA256, "approved_lock_sha256": APPROVED_LOCK_SHA256,
                      "adr_id": "ADR-019", "model_identity_verified": True,
                  }.items()))
            review = draft.get("review")
            if review is not None:
                _need(type(review) is dict and set(review) == _RECORD_KEYS and
                      review.get("case_id") == case_id and review.get("draft_sha256") == draft["draft_sha256"] and
                      review.get("input_sha256") == draft["input_sha256"] and
                      review.get("runtime_proof_sha256") == proof["proof_sha256"] and
                      review.get("decision") in {"ACCEPT", "REJECT"} and
                      review.get("scope") == "INVESTIGATION_DRAFT_REVIEW_ONLY" and
                      review.get("principal_trust") == "LOCAL_SELF_REPORTED" and
                      review.get("case_verdict_changed") is False and review.get("actions_created") == 0 and
                      review.get("knowledge_promoted") is False and
                      _digest({key: value for key, value in review.items() if key != "entry_sha256"}) == review.get("entry_sha256") and
                      _text(review.get("reviewer"), 80) == review["reviewer"])
                if review["decision"] == "ACCEPT":
                    _review_binding(review, case_id=case_id, draft_sha256=draft["draft_sha256"],
                                    input_sha256=draft["input_sha256"], runtime_proof_sha256=proof["proof_sha256"])
            again, _ = source(case_id)
            _need(canonical_sha256(again) == source_sha and case_id not in self.service._inflight)
            _, playbook_sha = read_playbook(CASE_PLAYBOOKS[case_id])
            return card, {"draft": draft, "review": review, "source_sha256": source_sha,
                          "origin": "HISTORICAL_MEASURED", "model_executed_now": False}, playbook_sha
        except (HTTPException, CaseBriefingError, BriefingUnavailable, ReviewUnavailable,
                KeyError, TypeError, ValueError, OSError, RuntimeError):
            raise FeedbackUnavailable("BRIEFING_FEEDBACK_BASIS_UNAVAILABLE") from None

    def list(self, case_id, source):
        # The same lock is held by generation/review, unlike the legacy app lock.
        with self.service._lock:
            return super().list(case_id, source)

    def accepted_questions(self, case_id, source):
        """Read the exact accepted native questions; no model or candidate write.

        E/R/K references retain their original briefing scope. Recording an
        analyst answer to these questions grants no verdict or action authority.
        """
        with self.service._lock:
            _, meta, _ = self._basis(case_id, source)
            draft, review = meta["draft"], meta["review"]
            _need(type(review) is dict and review.get("decision") == "ACCEPT")
            questions = draft.get("briefing", {}).get("questions")
            _need(type(questions) is list and len(questions) == 2)
            references = {row["id"] for row in draft.get("references", [])}
            for row in questions:
                _need(type(row) is dict and set(row) == {"question", "reason", "evidence_refs"} and
                      _text(row["question"], 160) == row["question"] and
                      _text(row["reason"], 160) == row["reason"] and
                      type(row["evidence_refs"]) is list and row["evidence_refs"] and
                      len(set(row["evidence_refs"])) == len(row["evidence_refs"]) and
                      all(type(ref) is str and ref in references for ref in row["evidence_refs"]))
            return {"binding": {"case_id": case_id, "source_sha256": meta["source_sha256"],
                                "draft_sha256": draft["draft_sha256"], "input_sha256": draft["input_sha256"],
                                "runtime_proof_sha256": draft["runtime_identity"]["proof_sha256"],
                                "review_id": review["review_id"], "review_entry_sha256": review["entry_sha256"]},
                    "questions": deepcopy(questions)}

    def create(self, case_id, source, *, draft_sha256, review_id, kind):
        with self.service._lock:
            return super().create(case_id, source, draft_sha256=draft_sha256, review_id=review_id, kind=kind)
