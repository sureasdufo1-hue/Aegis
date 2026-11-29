"""Case-bound AI investigation drafts using the existing local review journal.

Source resolution is supplied by the console, model activation by a trusted local
launcher. No HTTP configuration, source discovery, model startup or action tool.
"""
from __future__ import annotations

import re
import threading
from collections.abc import Callable, Iterable
from copy import deepcopy
from datetime import UTC, datetime

from analyzer.ai.investigation_briefing import (
    generate_briefing,
    prepare_briefing,
)
from analyzer.investigation import _md
from dashboard.case_ai_review import CaseAIReviewStore, canonical_draft_sha256


class CaseBriefingError(ValueError):
    """Content-free unavailable briefing state."""


class CaseBriefingBusy(CaseBriefingError):
    """One bounded generation is already running in this service."""


class CaseBriefingChanged(CaseBriefingError):
    """The current input or draft is different from the submitted review."""


def _need(value, code="CASE_BRIEFING_UNAVAILABLE"):
    if not value:
        raise CaseBriefingError(code) from None


class CaseBriefingService:
    """One explicit registration scope; cache and reviews never change a case.

    provider_session may yield an already activated provider. Its trusted local
    caller owns model-server startup before exposing HTTP; GET never enters it.
    """

    def __init__(self, *, source_loader: Callable, allowed_case_ids: Iterable[str],
                 review_store: CaseAIReviewStore | None = None,
                 provider_session: Callable | None = None):
        _need(not isinstance(allowed_case_ids, (str, bytes)))
        identities = frozenset(allowed_case_ids)
        _need(0 < len(identities) <= 256 and all(type(value) is str and
              re.fullmatch(r"[a-z][a-z0-9-]{0,79}", value) for value in identities))
        _need(callable(source_loader) and (provider_session is None or callable(provider_session)))
        _need(review_store is None or (type(review_store) is CaseAIReviewStore and
              review_store.allowed_case_ids == identities))
        self.case_ids = identities
        self._source_loader = source_loader
        self._review_store = review_store
        self._provider_session = provider_session
        self._drafts = {}
        self._inflight = set()
        self._lock = threading.RLock()

    def _prepare(self, case_id):
        _need(case_id in self.case_ids, "CASE_BRIEFING_NOT_REGISTERED")
        detail, related = self._source_loader(case_id)
        prepared = prepare_briefing(detail, related)
        _need(prepared["case_id"] == case_id)
        return prepared

    def _generate_prepared(self, provider, prepared):
        """Trusted subclasses may supply another bounded briefing contract."""
        return generate_briefing(provider, prepared)

    def _draft_metadata(self, prepared, result):
        """Legacy defaults stay exact; source-specific authority stays separate."""
        return {"kind": "AI_INVESTIGATION_BRIEFING", "source_origin": "HISTORICAL_MEASURED",
                "context_summary": {
                    "related_case_count": len(prepared["context"]["related_cases"]),
                    "knowledge_count": len(prepared["context"]["reviewed_knowledge"]),
                    "knowledge_status": prepared["knowledge_status"]}}

    def _current(self, case_id, prepared):
        draft = self._drafts.get(case_id)
        if draft is None:
            return None
        if (draft["input_sha256"] != prepared["input_sha256"] or
                draft["draft_sha256"] != canonical_draft_sha256(
                    draft, allowed_case_ids=self.case_ids)):
            self._drafts.pop(case_id, None)
            return None
        return draft

    def _present(self, draft):
        if draft is None:
            return None
        result = deepcopy(draft)
        review = (self._review_store.latest(draft["case_id"], draft["draft_sha256"])
                  if self._review_store is not None else None)
        result.update(review=review, review_writable=self._review_store is not None,
                      review_status=("ACCEPTED" if review["decision"] == "ACCEPT" else "REJECTED")
                      if review else "NOT_REVIEWED")
        return result

    def _envelope(self, case_id, draft):
        return {"status": "generating" if case_id in self._inflight else
                ("draft" if draft is not None else
                 ("ready" if self._provider_session is not None else "unavailable")),
                "case_id": case_id, "briefing_draft": self._present(draft),
                "generation_available": self._provider_session is not None,
                "review_writable": self._review_store is not None, "error": None}

    def get(self, case_id):
        prepared = self._prepare(case_id)
        with self._lock:
            return self._envelope(case_id, self._current(case_id, prepared))

    def generate(self, case_id):
        _need(self._provider_session is not None, "CASE_BRIEFING_MODEL_NOT_CONFIGURED")
        prepared = self._prepare(case_id)
        with self._lock:
            if self._inflight:
                raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
            self._inflight.add(case_id)
            self._drafts.pop(case_id, None)
        try:
            with self._provider_session() as provider:
                result = self._generate_prepared(provider, prepared)
                current = self._prepare(case_id)
                if current["input_sha256"] != prepared["input_sha256"]:
                    raise CaseBriefingChanged("CASE_BRIEFING_CONTEXT_CHANGED")
                identity = result["model_info"]["runtime_identity"]
                _need(type(identity) is dict and re.fullmatch(
                    r"[a-f0-9]{64}", identity.get("proof_sha256", "")))
                _need(result["model_info"].get("model_executed") is True and
                      result["model_info"].get("is_mock") is False and
                      result["model_info"].get("input_sha256") == prepared["input_sha256"])
                draft = {**self._draft_metadata(prepared, result), "case_id": case_id,
                    "status": "DRAFT_NOT_REVIEWED",
                    "model_executed": True, "input_sha256": prepared["input_sha256"],
                    "generated_at_utc": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    "runtime_identity": identity, "briefing": deepcopy(result["briefing"]),
                    "references": deepcopy(prepared["references"]),
                    "model_info": deepcopy(result["model_info"]),
                    "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED"}
                draft["draft_sha256"] = canonical_draft_sha256(
                    draft, allowed_case_ids=self.case_ids)
            with self._lock:
                if self._prepare(case_id)["input_sha256"] != prepared["input_sha256"]:
                    raise CaseBriefingChanged("CASE_BRIEFING_CONTEXT_CHANGED")
                self._drafts[case_id] = draft
                self._inflight.discard(case_id)
                return self._envelope(case_id, draft)
        finally:
            with self._lock:
                self._inflight.discard(case_id)

    def review(self, case_id, body):
        with self._lock:
            _need(self._review_store is not None, "CASE_BRIEFING_REVIEW_NOT_CONFIGURED")
            if case_id in self._inflight:
                raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
            draft = self._current(case_id, self._prepare(case_id))
            if draft is None or draft["draft_sha256"] != body.draft_sha256:
                raise CaseBriefingChanged("CASE_BRIEFING_DRAFT_CHANGED")
            self._review_store.append(case_id=case_id, draft_sha256=draft["draft_sha256"],
                input_sha256=draft["input_sha256"],
                runtime_proof_sha256=draft["runtime_identity"]["proof_sha256"],
                decision=body.decision, reviewer=body.reviewer, reason=body.reason,
                corrected_summary=body.corrected_summary, previous_review_id=body.previous_review_id)
            return self._envelope(case_id, draft)


def append_briefing_markdown(markdown: str, envelope: dict) -> str:
    """Export the exact model draft and separate latest local review."""
    draft = envelope.get("briefing_draft")
    if draft is None:
        return markdown
    result = draft["briefing"]
    state = {"NOT_REVIEWED": "미검토", "ACCEPTED": "채택", "REJECTED": "기각"}
    info = draft.get("model_info", {})
    selected_facts = (draft.get("kind") == "AI_ASSET_INVESTIGATION_BRIEFING" and
                      info.get("summary_mode") == "SOURCE_FACT_SELECTION" and
                      info.get("reason_mode") == "SOURCE_SCOPE_SELECTION" and
                      info.get("questions_mode") == "GENERATED_READ_ONLY_QUESTIONS")
    selected_observation = (draft.get("kind") == "AI_OBSERVATION_INVESTIGATION_BRIEFING" and
                            draft.get("context_summary", {}).get("summary_method") == "SOURCE_DERIVED_SELECTION")
    selected_context_question = (selected_observation and
        draft["context_summary"].get("context_question_method") == "SOURCE_ROLE_SELECTION")
    observation_method = (
        "작성 방식: 인증 관측 요약과 연결 확인 질문은 원천 제공 필드·주소 역할로 정리한 선택지 중 모델이 선택하며, "
        "추가 조사 질문은 모델이 작성합니다. 원천 승인·침해 판정과 별도입니다." if selected_context_question else
        "작성 방식: 인증 관측 요약은 원천 제공 필드로 정리한 선택지 중 모델이 선택하며, "
        "조사 질문은 모델이 작성합니다. 원천 승인·침해 판정과 별도입니다.")
    lines = [markdown.rstrip(), "", "## AI 조사 브리핑 — " +
             state.get(draft["review_status"], "미확인"), "",
             "모델 초안이며 기존 사건 판정과 구분합니다.", "",
             "생성 시각: " + _md(draft["generated_at_utc"]),
             "초안 참조: " + _md(draft["draft_sha256"]), "",
             *([("작성 방식: 관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델이 선택하며, "
                 "조사 질문은 모델이 작성합니다."), ""] if selected_facts else []),
             *([observation_method, ""] if selected_observation else []),
             _md(result["summary"]), "근거: " + _md(", ".join(result["summary_refs"])),
             "", "### 다음 조사 질문", ""]
    for row in result["questions"]:
        lines.extend(["- " + _md(row["question"]), "  - 이유: " + _md(row["reason"]),
                      "  - 근거: " + _md(", ".join(row["evidence_refs"]))])
    lines.extend(["", "### 미확인", ""])
    lines.extend("- " + _md(value) for value in result["unknowns"])
    lines.extend(["", "### 사용한 근거와 검토 참고 지식", ""])
    for row in draft["references"]:
        lines.append("- " + _md(row["id"] + " · " + row["label"]) +
                     " · SHA-256 " + _md(row["sha256"]))
        lines.append("  - 종류/해시 범위: " + _md(row["kind"] + " / " + row.get("hash_scope", "기록 없음")))
        if row.get("case_id"):
            lines.append("  - 원천 사례: " + _md(row["case_id"]))
        if row.get("evidence_refs"):
            lines.append("  - 원천 근거: " + _md(", ".join(row["evidence_refs"])))
        if row.get("text"):
            lines.append("  - 참고 내용: " + _md(row["text"]))
    review = draft.get("review")
    if review is not None:
        lines.extend(["", "### 별도 로컬 검토", "",
                      "검토자 표시: " + _md(review["reviewer"]),
                      "결정: " + _md(review["decision"]), "사유: " + _md(review["reason"]),
                      "로컬 자기 신고 검토이며 원 사건 판정·모델 원문·조치는 변경하지 않습니다."])
        if review.get("corrected_summary"):
            lines.extend(["", "검토자 수정 의견: " + _md(review["corrected_summary"])])
    return "\n".join(lines) + "\n"
