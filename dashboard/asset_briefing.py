"""Asset source adapter over the existing briefing cache, review and report path."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from copy import deepcopy

from analyzer.ai.asset_briefing import (
    generate_asset_briefing,
    preflight_asset_briefing_input,
    prepare_asset_briefing,
)
from dashboard.case_ai_review import CaseAIReviewStore
from dashboard.case_briefing import (
    CaseBriefingBusy,
    CaseBriefingChanged,
    CaseBriefingError,
    CaseBriefingService,
    _need,
    append_briefing_markdown,
)

AssetBriefingError = CaseBriefingError
AssetBriefingBusy = CaseBriefingBusy
AssetBriefingChanged = CaseBriefingChanged


def attach_asset_kev_briefing(envelope: dict, kev: dict) -> dict:
    """Add a source-bound public-reference annotation outside the native draft.

    KEV has never entered this briefing contract's model input. Keep that fact
    explicit even for future generations under the unchanged v9 contract. The
    existing AI review covers its original draft only, not this annotation.
    """
    code = "ASSET_KEV_BRIEFING_INPUT_INVALID"
    _need(type(envelope) is dict and type(kev) is dict, code)
    _need(type(envelope.get("asset_id")) is str and
          envelope["asset_id"] == kev.get("asset_id") and
          type(envelope.get("context_sha256")) is str and
          envelope["context_sha256"] == kev.get("source_context_sha256"), code)
    _need(kev.get("origin") == "EXTERNAL_PUBLISHED_REFERENCE" and
          kev.get("status") in {"AVAILABLE", "UNAVAILABLE"} and
          kev.get("runtime_verified") is False and
          kev.get("asset_applicability") == kev.get("incident_verdict") == "NOT_EVALUATED" and
          type(kev.get("actions_created")) is int and kev["actions_created"] == 0 and
          kev.get("approval_requests") == [] and type(kev.get("reference_sha256")) is str and
          re.fullmatch(r"[0-9a-f]{64}", kev["reference_sha256"]), code)
    counts, source = kev.get("counts"), kev.get("source")
    if kev["status"] == "AVAILABLE":
        _need(type(counts) is dict and type(source) is dict and
              all(type(counts.get(key)) is int and 0 <= counts[key] <= 4096
                  for key in ("cves", "in_catalog", "not_listed")) and
              counts["cves"] == counts["in_catalog"] + counts["not_listed"], code)
        if counts["cves"]:
            summary = ("선택된 자산 자료의 명시적 CVE " + str(counts["cves"]) +
                       "개 중 " + str(counts["in_catalog"]) +
                       "개가 CISA KEV 고정 공개 목록에 등재되어 있습니다.")
            questions = ["연결된 CVE의 대상 제품과 자산에 기록된 패키지·버전은 일치하나요?",
                         "현재 배포 제품의 버전과 관측 시각은 어떤 기록으로 확인하나요?"]
        else:
            summary = "선택된 자산 자료에는 KEV 조회에 사용할 명시적 CVE 식별자가 없습니다."
            questions = ["자산의 취약점 결과에 명시된 CVE 식별자가 제공되어 있나요?"]
    else:
        _need(counts is None and source is None and kev.get("rows") == [], code)
        summary = "CISA KEV 참고자료 연결을 확인하지 못했습니다. 등재 건수를 산정하지 않습니다."
        questions = ["고정 KEV 사본과 선택 자산 자료의 식별자를 확인할 수 있나요?"]
    citation_fields = ("publisher", "source_url", "catalog_version", "date_released",
                       "retrieved_at_utc", "commit", "sha256")
    citation = None if source is None else {
        key: deepcopy(source.get(key)) for key in citation_fields}
    result = deepcopy(envelope)
    existing = result.get("external_intelligence", {})
    _need(type(existing) is dict, code)
    result["external_intelligence"] = {**existing, "kev": deepcopy(kev)}
    result["reference_annotation"] = {
        "origin": "DETERMINISTIC_PUBLIC_REFERENCE_ANNOTATION",
        "status": kev["status"],
        "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT",
        "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY",
        "reference_sha256": kev["reference_sha256"],
        "source_citation": citation, "summary_ko": summary,
        "next_questions_ko": questions,
        "limitations_ko": ["애플리케이션이 덧붙인 공개 참고자료이며 모델이 작성한 요약·질문과 분리합니다.",
            "공개 목록 등재는 실제 자산 영향·침해·패치 상태의 판정이나 조치 승인이 아닙니다.",
            "미등재도 안전의 근거가 아니며 기존 AI 검토는 원 모델 초안에만 적용됩니다."],
        "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED",
        "model_executed": False, "actions_created": 0, "approval_requests": []}
    return result


class AssetBriefingService(CaseBriefingService):
    """Explicit canonical asset IDs use a separately configured review journal.

    case_id remains the journal's identity field. It contains the canonical
    asset ID here and grants no incident, vulnerability or patch authority.
    The trusted launcher alone owns provider activation before HTTP starts.
    """

    def __init__(self, *, source_loader: Callable, allowed_asset_ids: Iterable[str],
                 review_store: CaseAIReviewStore | None = None, provider_session: Callable | None = None,
                 inspection_audit=None, inspection_audit_required=False):
        super().__init__(source_loader=source_loader, allowed_case_ids=allowed_asset_ids,
                         review_store=review_store, provider_session=provider_session,
                         inspection_audit=inspection_audit, inspection_audit_required=inspection_audit_required)
        self.asset_ids = self.case_ids

    def _inspection_binding(self, asset_id):
        _need(asset_id in self.case_ids, "ASSET_BRIEFING_NOT_REGISTERED")
        return {"subject_type": "asset", "subject_id": asset_id, "work_id": None}

    def _prepare(self, asset_id):
        _need(asset_id in self.asset_ids, "ASSET_BRIEFING_NOT_REGISTERED")
        prepared = prepare_asset_briefing(self._source_loader(asset_id))
        _need(prepared["asset_id"] == asset_id, "ASSET_BRIEFING_SOURCE_ID_CHANGED")
        return prepared

    def _generate_prepared(self, provider, prepared):
        return generate_asset_briefing(provider, prepared)

    def _inspect_generation_input(self, prepared):
        return preflight_asset_briefing_input(prepared)

    def _draft_metadata(self, prepared, result):
        context = prepared["context"]
        return {"kind": "AI_ASSET_INVESTIGATION_BRIEFING", "source_origin": "HISTORICAL_MEASURED",
            "asset_id": prepared["asset_id"], "context_sha256": prepared["context_sha256"],
            "authority_context": deepcopy(context),
            "context_summary": {"soc_case_count": context["result_counts"]["soc_cases"]["measured_total"],
                "vulnerability_finding_count": context["result_counts"]["vulnerability_findings"]["measured_total"],
                "response_case_count": context["result_counts"]["response_cases"]["measured_total"],
                "product_assessment_count": context["result_counts"]["product_assessments"]["measured_total"],
                "result_counts": deepcopy(context["result_counts"]),
                "selection": context["selection"],
                "source_gaps": deepcopy(context["source_gaps"]),
                "judgment_authority": "PRESERVED_PRODUCER_RESULTS_NOT_MODEL_OR_AI_REVIEW",
                "patch_operator_approval": "SEPARATE_NOT_GRANTED_BY_AI_REVIEW"}}

    def _envelope(self, asset_id, draft):
        result = super()._envelope(asset_id, draft)
        result.update(asset_id=asset_id, source_origin="HISTORICAL_MEASURED",
                      context_sha256=draft["context_sha256"] if draft is not None else None,
                      actions_created=0, approval_requests=[])
        return result

    def report(self, asset_id):
        """Use the same source binding and export helper; GET never generates."""
        _need(asset_id in self.asset_ids, "ASSET_BRIEFING_NOT_REGISTERED")
        detail = self._source_loader(asset_id)
        prepared = prepare_asset_briefing(detail)
        _need(prepared["asset_id"] == asset_id and asset_id in self.asset_ids,
              "ASSET_BRIEFING_NOT_REGISTERED")
        with self._lock:
            envelope = self._envelope(asset_id, self._current(asset_id, prepared))
            markdown = append_briefing_markdown(detail["report_markdown"], envelope)
        return markdown
