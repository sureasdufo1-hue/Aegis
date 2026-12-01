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

from analyzer.ai.dispatch_security import SecurityInspectionRejected
from analyzer.ai.investigation_briefing import (
    generate_briefing,
    preflight_briefing_input,
    prepare_briefing,
)
from analyzer.ai.masked_preparation import validate_masking_metadata
from analyzer.ai.providers.native_metrics import validate_native_performance
from analyzer.investigation import _md
from dashboard.audit import InspectionAuditError, InspectionAuditLog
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


SECURITY_REASONS = {
    "PROMPT_DIRECT_OVERRIDE": "입력에 기존 지시를 무시하도록 요구하는 패턴이 있습니다.",
    "PROMPT_ROLE_OVERRIDE": "입력에 모델의 역할이나 권한을 바꾸려는 패턴이 있습니다.",
    "PROMPT_EXTRACTION": "입력에 내부 지시나 비공개 내용을 추출하려는 패턴이 있습니다.",
    "PROMPT_JAILBREAK": "입력에 안전 경계를 우회하려는 패턴이 있습니다.",
    "PROMPT_TAG_ESCAPE": "입력에 데이터와 지시의 경계를 벗어나려는 패턴이 있습니다.",
    "OUTPUT_DESTRUCTIVE_COMMAND": "모델 출력에 위험한 실행 지시 패턴이 있습니다.",
    "INSPECTION_DATA_INVALID": "검사할 입력의 형식을 확인하지 못했습니다.",
    "INSPECTION_BOUNDS_EXCEEDED": "검사할 자료가 허용된 크기를 벗어났습니다.",
    "INSPECTION_UNAVAILABLE": "보안 패턴 검사를 완료하지 못했습니다.",
    "DLP_SECRET_BLOCKED": "승인된 정책에 따라 비밀 정보의 모델 전송을 차단했습니다.",
    "DLP_BULK_PII_BLOCKED": "승인된 정책에 따라 대량 개인정보의 모델 전송을 차단했습니다.",
    "DLP_MASK_PREPARATION_REQUIRED": "개인정보 마스킹 입력 준비가 완료되지 않아 전송하지 않았습니다.",
    "DLP_TOKEN_SCOPE_INVALID": "이번 입력에서 발급하지 않은 개인정보 토큰이 출력되어 수용하지 않았습니다.",
    "DLP_MASK_BOUNDS_EXCEEDED": "마스킹할 자료가 허용된 크기나 깊이를 벗어났습니다.",
    "DLP_MASK_INPUT_INVALID": "마스킹 준비 자료의 형식을 확인하지 못했습니다.",
    "DLP_MASK_TOKEN_COLLISION": "원 자료에 예약된 개인정보 토큰이 있어 새 입력을 준비하지 않았습니다.",
    "DLP_MASK_PAYLOAD_INVALID": "마스킹할 실제 모델 입력을 구성하지 못했습니다.",
    "DLP_MASK_METADATA_INVALID": "마스킹 정책과 토큰의 결속 정보를 확인하지 못했습니다.",
    "DLP_MASK_PROTECTED_FIELD": "근거 식별값의 개인정보를 원 신원을 바꾸면서 전송할 수 없습니다.",
    "DLP_MASK_REBUILD_INVALID": "마스킹된 입력과 선택지를 일관되게 준비하지 못했습니다.",
    "DLP_MASK_PREPARATION_UNAVAILABLE": "개인정보 마스킹 준비를 완료하지 못해 전송하지 않았습니다.",
}


def security_inspection_annotation(value):
    """Validate plaintext-free metadata; never inspect or rewrite an old draft."""
    keys = {"schema_version", "scope", "inspection_version", "phase", "decision", "reason_codes", "content_sha256",
            "content_bytes", "input_sha256", "generate_request_dispatched", "model_executed",
            "generate_response_received", "execution_outcome", "raw_content_saved"}
    _need(type(value) is dict and set(value) == keys and type(value["schema_version"]) is int and
          value["schema_version"] == 1 and value["scope"] == "AI_DISPATCH_PATTERN_INSPECTION_ONLY" and
          value["inspection_version"] == "DISPATCH-INSPECTION-1" and
          value["phase"] in {"INPUT", "OUTPUT"} and value["decision"] == "BLOCK" and
          type(value["reason_codes"]) is list and 0 < len(value["reason_codes"]) <= len(SECURITY_REASONS) and
          all(type(code) is str and code in SECURITY_REASONS for code in value["reason_codes"]) and
          len(set(value["reason_codes"])) == len(value["reason_codes"]) and
          (value["content_sha256"] is None or type(value["content_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", value["content_sha256"])) and
          (value["content_bytes"] is None or type(value["content_bytes"]) is int and value["content_bytes"] >= 0) and
          (value["input_sha256"] is None or type(value["input_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", value["input_sha256"])) and
          type(value["generate_request_dispatched"]) is bool and
          type(value["generate_response_received"]) is bool and
          (value["model_executed"] is None or type(value["model_executed"]) is bool) and
          value["execution_outcome"] in {"NOT_DISPATCHED", "UNKNOWN", "COMPLETED_OUTPUT_REJECTED"} and
          value["raw_content_saved"] is False, "AI_SECURITY_ANNOTATION_INVALID")
    if value["phase"] == "INPUT":
        _need(value["generate_request_dispatched"] is False and value["generate_response_received"] is False and value["model_executed"] is False and
              value["execution_outcome"] == "NOT_DISPATCHED", "AI_SECURITY_ANNOTATION_INVALID")
    else:
        _need(value["generate_request_dispatched"] is True and value["generate_response_received"] is True and
              value["execution_outcome"] in {"UNKNOWN", "COMPLETED_OUTPUT_REJECTED"}, "AI_SECURITY_ANNOTATION_INVALID")
    return deepcopy(value)


def _append_current_security_inspection_markdown(markdown, envelope):
    """Append after the complete old report; no audit means identical bytes."""
    value = envelope.get("security_inspection")
    if value is None:
        return markdown
    try:
        audit = security_inspection_annotation(value)
    except CaseBriefingError:
        return markdown
    phase = "입력" if audit["phase"] == "INPUT" else "출력"
    lines = ["", "## AI " + phase + " 보안 패턴 검사 — 별도 앱 주석", "",
             "기존 모델 초안·로컬 검토·원천 판정·조치 승인과 별도입니다. 전체 보안 정책의 완료나 안전 판정이 아닙니다.",
             "모델 요청: " + ("전송 전 차단" if not audit["generate_request_dispatched"] else "전송 후 출력 수용 차단"),
             "실행 결과: " + audit["execution_outcome"], "검사 원문 신규 저장: 없음", ""]
    lines.extend("- " + SECURITY_REASONS[code] for code in audit["reason_codes"])
    if audit["input_sha256"] is not None:
        lines.extend(["", "검사 입력 참조: " + audit["input_sha256"]])
    return markdown + "\n".join(lines) + "\n"


def inspection_history_envelope(status):
    _need(status in {"NOT_CONFIGURED", "UNAVAILABLE"}, "AI_INSPECTION_HISTORY_INVALID")
    return {"schema_version": 1, "scope": "LOCAL_AI_INSPECTION_HISTORY_ONLY", "status": status,
            "records": [], "raw_content_saved": False, "history_only": True,
            "binding_status": "RETAINED_ATTEMPTS_ONLY"}


def append_security_inspection_markdown(markdown, envelope):
    """Current refusal and retained attempts are independent report appendices."""
    report = _append_current_security_inspection_markdown(markdown, envelope)
    history = envelope.get("security_inspection_history")
    if history is None:
        return report
    try:
        _need(type(history) is dict and set(history) == {"schema_version", "scope", "status", "records",
              "raw_content_saved", "history_only", "binding_status"} and
              type(history["schema_version"]) is int and history["schema_version"] == 1 and
              history["scope"] == "LOCAL_AI_INSPECTION_HISTORY_ONLY" and history["history_only"] is True and
              history["raw_content_saved"] is False and history["binding_status"] == "RETAINED_ATTEMPTS_ONLY" and
              history["status"] in {"AVAILABLE", "UNAVAILABLE", "NOT_CONFIGURED"} and type(history["records"]) is list and
              len(history["records"]) <= 10, "AI_INSPECTION_HISTORY_INVALID")
        if history["status"] == "NOT_CONFIGURED":
            _need(not history["records"], "AI_INSPECTION_HISTORY_INVALID")
            return report
        if history["status"] == "UNAVAILABLE":
            _need(not history["records"], "AI_INSPECTION_HISTORY_INVALID")
            return report + "\n## 보존된 AI 차단 요청 이력\n\n로컬 보존 기록을 확인하지 못했습니다. 기록 부재·검사 통과를 뜻하지 않습니다. 기존 초안·검토는 별도입니다.\n"
        if not history["records"]:
            return report  # Enabling an empty journal preserves old report bytes.
        kind = "observation" if envelope.get("work_id") is not None else "asset" if envelope.get("asset_id") is not None else "case"
        subject = envelope.get("asset_id", envelope.get("case_id"))
        lines = ["", "## 보존된 AI 차단 요청 이력", "",
                 "이 대상에 연결된 과거 요청의 로컬 앱 기록입니다. 현재 초안의 검사·원천 실측·인증된 사람 승인·전체 WORM/SIEM 감사 인수가 아닙니다.", ""]
        seen = set()
        from uuid import UUID
        for record in history["records"]:
            _need(type(record) is dict and set(record) == {"record_id", "recorded_at_utc", "subject_type", "subject_id", "work_id", "inspection"} and
                  record["subject_type"] == kind and record["subject_id"] == subject and
                  record["work_id"] == envelope.get("work_id"), "AI_INSPECTION_HISTORY_INVALID")
            identity = record["record_id"]
            _need(type(identity) is str and identity.startswith("INSP-") and str(UUID(identity[5:], version=4)) == identity[5:] and identity not in seen,
                  "AI_INSPECTION_HISTORY_INVALID")
            seen.add(identity)
            stamp = datetime.fromisoformat(record["recorded_at_utc"])
            _need(stamp.utcoffset() is not None and stamp.utcoffset().total_seconds() == 0, "AI_INSPECTION_HISTORY_INVALID")
            audit = security_inspection_annotation(record["inspection"])
            lines.extend(["### " + identity, "", "기록 시각: " + stamp.isoformat().replace("+00:00", "Z"),
                          "요청 단계: " + ("전송 전 입력 차단" if audit["phase"] == "INPUT" else "전송 후 출력 수용 차단"),
                          "그 요청의 실행 결과: " + audit["execution_outcome"],
                          "검사 입력 참조: " + (audit["input_sha256"] or "미확보 — 이전 초안의 해시로 대체하지 않음"), ""])
            lines.extend("- " + SECURITY_REASONS[code] for code in audit["reason_codes"])
            lines.append("")
        return report + "\n".join(lines) + "\n"
    except (CaseBriefingError, ValueError, TypeError, KeyError, AttributeError):
        return report + "\n## 보존된 AI 차단 요청 이력\n\n이 대상과 보존 기록의 결속을 확인하지 못했습니다. 기존 초안·검토·원천 판정은 별도입니다.\n"


class CaseBriefingService:
    """One explicit registration scope; cache and reviews never change a case.

    provider_session may yield an already activated provider. Its trusted local
    caller owns model-server startup before exposing HTTP; GET never enters it.
    """

    def __init__(self, *, source_loader: Callable, allowed_case_ids: Iterable[str],
                 review_store: CaseAIReviewStore | None = None,
                 provider_session: Callable | None = None,
                 inspection_audit: InspectionAuditLog | None = None,
                 inspection_audit_required: bool = False):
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
        self._security_inspections = {}
        self._inflight = set()
        self._lock = threading.RLock()
        self.configure_inspection_audit(inspection_audit, required=inspection_audit_required)

    def configure_inspection_audit(self, audit, *, required=False):
        _need((audit is None or type(audit) is InspectionAuditLog) and type(required) is bool,
              "AI_INSPECTION_AUDIT_CONFIGURATION_INVALID")
        with self._lock:
            self._inspection_audit = audit
            self._inspection_audit_required = required or audit is not None
            self._inspection_audit_failed = False

    def _inspection_binding(self, case_id):
        _need(case_id in self.case_ids, "CASE_BRIEFING_NOT_REGISTERED")
        return {"subject_type": "case", "subject_id": case_id, "work_id": None}

    def inspection_history(self, case_id):
        """Read retained attempts without preparing or re-inspecting a source."""
        binding = self._inspection_binding(case_id)
        with self._lock:
            if self._inspection_audit is None:
                return inspection_history_envelope("UNAVAILABLE" if self._inspection_audit_required else "NOT_CONFIGURED")
            if self._inspection_audit_failed:
                return inspection_history_envelope("UNAVAILABLE")
            try:
                return self._inspection_audit.history(**binding)
            except (InspectionAuditError, OSError, ValueError, TypeError):
                return inspection_history_envelope("UNAVAILABLE")

    def _record_security_inspection(self, case_id, error):
        audit = security_inspection_annotation(error.audit)
        with self._lock:
            self._security_inspections[case_id] = audit
            if self._inspection_audit is not None:
                try:
                    self._inspection_audit.append(**self._inspection_binding(case_id), inspection=audit)
                except (InspectionAuditError, OSError, ValueError, TypeError):
                    self._inspection_audit_failed = True
            # A journal failure never changes a refusal into a model call.
            error.inspection_history = self.inspection_history(case_id)

    def _prepare(self, case_id):
        _need(case_id in self.case_ids, "CASE_BRIEFING_NOT_REGISTERED")
        detail, related = self._source_loader(case_id)
        prepared = prepare_briefing(detail, related)
        _need(prepared["case_id"] == case_id)
        return prepared

    def _generate_prepared(self, provider, prepared):
        """Trusted subclasses may supply another bounded briefing contract."""
        return generate_briefing(provider, prepared)

    def _inspect_generation_input(self, prepared):
        """Inspect the same final payload without claiming state or a provider."""
        return preflight_briefing_input(prepared)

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

    def security_inspection(self, case_id):
        with self._lock:
            value = self._security_inspections.get(case_id)
            return None if value is None else security_inspection_annotation(value)

    def _envelope(self, case_id, draft):
        result = {"status": "generating" if case_id in self._inflight else
                ("draft" if draft is not None else
                 ("ready" if self._provider_session is not None else "unavailable")),
                "case_id": case_id, "briefing_draft": self._present(draft),
                "generation_available": self._provider_session is not None,
                "review_writable": self._review_store is not None, "error": None}
        history = self.inspection_history(case_id)
        result["security_inspection_history"] = history
        if history["status"] == "UNAVAILABLE":
            result["generation_available"] = False
        if case_id in self._security_inspections:
            result["security_inspection"] = self.security_inspection(case_id)
        return result

    def get(self, case_id):
        prepared = self._prepare(case_id)
        with self._lock:
            return self._envelope(case_id, self._current(case_id, prepared))

    def generate(self, case_id):
        _need(self._provider_session is not None, "CASE_BRIEFING_MODEL_NOT_CONFIGURED")
        prepared = self._preflight_generation(case_id)
        self._claim_generation(case_id)
        return self._generate_admitted(case_id, prepared)

    def _preflight_generation(self, case_id):
        """Inspect the exact prepared input before any generation state changes."""
        _need(self.inspection_history(case_id)["status"] != "UNAVAILABLE", "AI_INSPECTION_AUDIT_UNAVAILABLE")
        try:
            prepared = self._prepare(case_id)
            self._inspect_generation_input(prepared)
        except SecurityInspectionRejected as error:
            self._record_security_inspection(case_id, error)
            raise
        return prepared

    def _require_current_input(self, case_id, expected_sha256):
        try:
            current = self._prepare(case_id)
        except SecurityInspectionRejected:
            # A new source refusal after dispatch is a context change, not
            # evidence that the completed model attempt was never dispatched.
            raise CaseBriefingChanged("CASE_BRIEFING_CONTEXT_CHANGED") from None
        if current["input_sha256"] != expected_sha256:
            raise CaseBriefingChanged("CASE_BRIEFING_CONTEXT_CHANGED")

    def _claim_generation(self, case_id):
        with self._lock:
            if self._inflight:
                raise CaseBriefingBusy("CASE_BRIEFING_GENERATION_BUSY")
            self._inflight.add(case_id)
            self._drafts.pop(case_id, None)

    def _generate_admitted(self, case_id, prepared):
        """Private reuse only; HTTP never supplies prepared data or admission."""
        with self._lock:
            _need(case_id in self._inflight, "CASE_BRIEFING_GENERATION_NOT_CLAIMED")
        try:
            with self._provider_session() as provider:
                result = self._generate_prepared(provider, prepared)
                self._require_current_input(case_id, prepared["input_sha256"])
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
                self._require_current_input(case_id, prepared["input_sha256"])
                self._drafts[case_id] = draft
                self._security_inspections.pop(case_id, None)
                self._inflight.discard(case_id)
                return self._envelope(case_id, draft)
        except SecurityInspectionRejected as error:
            self._record_security_inspection(case_id, error)
            raise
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
    compact_observation = (selected_observation and
        draft["context_summary"].get("grounding_policy") in {"OBS_SOURCE_GROUNDING_V1", "OBS_SOURCE_GROUNDING_V2"})
    v2_scope = None
    if compact_observation and draft["context_summary"]["grounding_policy"] == "OBS_SOURCE_GROUNDING_V2":
        from analyzer.ai.observation_briefing import v2_input_reference_scope

        v2_scope = v2_input_reference_scope(draft["references"])
        _need(draft["context_summary"].get("input_reference_scope") == info.get("input_reference_scope") == v2_scope,
              "OBSERVATION_CACHED_GROUNDING_POLICY_INVALID")
    observation_method = (
        "작성 방식: 관측 요약은 원천 필드에서 정리한 문장의 선택 ID를 앱이 표시 문장으로 해석합니다. "
        "두 조사 질문은 모델이 작성하며 원천 사실·신원·침해 판정과 별도입니다." if compact_observation else
        "작성 방식: 인증 관측 요약과 연결 확인 질문은 원천 제공 필드·주소 역할로 정리한 선택지 중 모델이 선택하며, "
        "추가 조사 질문은 모델이 작성합니다. 원천 승인·침해 판정과 별도입니다." if selected_context_question else
        "작성 방식: 인증 관측 요약은 원천 제공 필드로 정리한 선택지 중 모델이 선택하며, "
        "조사 질문은 모델이 작성합니다. 원천 승인·침해 판정과 별도입니다.")
    if info.get("question_contract") == "RECORD_PLAN_SELECTION_V2":
        observation_method = "작성 방식: 요약과 조사 질문 및 계획은 앱 작성 절차입니다. 모델은 계획을 선택하고 선택 이유만 작성했습니다. 미실행 절차이며 원천 사실이나 조치 승인이 아닙니다."
    if info.get("question_contract") == "RECORD_PLAN_SELECTION_V3":
        observation_method = "작성 방식: 모델은 계획과 허용된 사실·결손 근거 ID를 선택했습니다. 질문과 이유는 앱이 해당 근거에서 변환한 문장으로 모델의 자유 설명이나 독립 확인이 아닙니다. 미실행 절차이며 원천 판정과 조치 승인은 별도입니다."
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
        if "target" in row:
            from analyzer.ai.question_target import target_description
            lines.extend(["- 조사 대상: " + _md(target_description(row["target"]))])
        lines.extend(["- " + _md(row["question"]),
                      *(["  - 이유: " + _md(row["reason"])] if "investigation" not in row else []),
                      "  - 근거: " + _md(", ".join(row["evidence_refs"]))])
        if "investigation" in row:
            inquiry = row["investigation"]
            if "selection" in inquiry:
                lines.extend(["- 앱 작성 미실행 조사 계획: " + _md(inquiry["selection"]["plan_id"]),
                              ("- 선택 근거에서 앱이 변환한 이유: " if inquiry["contract"] == "RECORD_PLAN_SELECTION_V3" else "- 모델 선택 이유: ") + _md(row["reason"]),
                              "- 근거별 제공 여부: " + _md(str(inquiry["selection"]["reference_gaps"]))])
            lines.extend([("  - 앱 작성 미실행 기록 확인 계획" if "selection" in inquiry else "  - 모델 제안 · 미실행 기록 확인 계획"),
                          "    - 확인할 기록: " + _md(inquiry["record_type"]),
                          "    - 대조 기준: " + _md(inquiry["correlate_by"]),
                          "    - 확인 목적: " + _md(inquiry["purpose"])])
    if info.get("question_input_scope") == "TARGET_ROLES_NO_ADDRESS_OR_CASE_ID_TEXT":
        lines.extend(["", "질문 작성에는 대상 역할을 전송했고 실제 주소·과거 사건 고유 ID 텍스트는 생략했습니다. 표시 주소와 요약은 원천에서 정리한 정보이며 모델이 직접 확인한 값이 아닙니다."])
    if info.get("input_masking") is not None:
        masking = validate_masking_metadata({"ai_input_masking": info["input_masking"]})
        masking_scope = (f"전송 준비의 개인정보 {masking['request_pii_count']}개 위치를 토큰으로 가렸습니다. "
                         if masking["request_pii_count"] else
                         "모델 전송에 포함되지 않는 참고 표시의 개인정보를 가렸습니다. ")
        lines.extend(["", "### 모델 입력의 개인정보 보호", "",
            masking_scope + f"준비 복사본의 토큰 {masking['token_count']}개를 사용하며 원문 자동 복원은 제공하지 않습니다.",
            "정책: " + _md(masking["policy_version"]),
            "근거 식별자·원천 해시·판정·AI 검토·조치 승인은 별도로 유지됩니다."])
    lines.extend(["", "### 미확인", ""])
    lines.extend("- " + _md(value) for value in result["unknowns"])
    if info.get("performance") is not None:
        try:
            performance = validate_native_performance(info["performance"])
        except ValueError:
            lines.extend(["", "### 이번 모델 요청 시간", "", "세부 시간의 형식을 확인하지 못했습니다."])
        else:
            client, derived = performance["client"], performance["derived"]
            def seconds(value):
                return "미제공" if value is None else f"{value / 1000:.3f}초"

            lines.extend(["", "### 이번 모델 요청 시간", "",
                "요청·응답 구간: " + seconds(client["client_request_ms"]),
                "모델 로드: " + seconds(derived["load_ms"]),
                "입력 처리: " + seconds(derived["prompt_eval_ms"]),
                "출력 생성: " + seconds(derived["eval_ms"]),
                "신원 확인(전/후): " + seconds(client["identity_before_ms"]) + " / " + seconds(client["identity_after_ms"]),
                "요청·응답 구간과 모델이 보고한 시간은 측정 범위가 달라 합산하지 않습니다. 누락은 0이 아니며 SLA·전체 처리 성능의 PASS가 아닙니다."])
    lines.extend(["", "### 보존한 전체 근거와 검토 참고 맥락" if v2_scope is not None else "### 사용한 근거와 검토 참고 지식", ""])
    if v2_scope is not None:
        lines.extend(["이번 모델 전송에 포함한 근거 ID: " + _md(", ".join(v2_scope["included_reference_ids"])),
                      "준비본에 보존하되 이번 전송에서 생략한 근거 ID: " +
                      _md(", ".join(v2_scope["omitted_reference_ids"]) or "없음"),
                      "전송에 포함됐다는 사실은 모델의 인용·기여·원천 사실 승인과 별도입니다.", ""])
    for row in draft["references"]:
        suffix = (" · 이번 전송 포함" if row["id"] in v2_scope["included_reference_ids"] else " · 보존 맥락만 · 이번 전송 생략") if v2_scope is not None else ""
        lines.append("- " + _md(row["id"] + " · " + row["label"] + suffix) +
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
