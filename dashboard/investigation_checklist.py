"""Bound analyst responses to accepted briefing questions; no model/action calls.

With a record inquiry, reason is an exact alias of the model-authored purpose;
the application neither authors that purpose nor treats the plan as executed.
"""
from __future__ import annotations

import json
import re
import uuid

from analyzer.ai.investigation_briefing import BriefingUnavailable
from analyzer.ai.observation_briefing import validate_record_inquiry
from analyzer.ai.question_target import target_description, valid_target
from analyzer.investigation import _md
from dashboard.case_ai_review import ReviewUnavailable, _digest, _encode, _text

STATUSES = frozenset({"NOT_STARTED", "IN_PROGRESS", "EVIDENCE_RECORDED", "UNKNOWN"})
_BINDING = {"case_id", "source_sha256", "draft_sha256", "input_sha256",
            "runtime_proof_sha256", "review_id", "review_entry_sha256"}
_QUESTION = {"question", "reason", "evidence_refs"}
_QUESTION_OPTIONAL = {"target", "investigation"}
_ITEM = _QUESTION | {"question_id", "status", "answer", "answer_evidence_refs"}
_STORED = {"schema_version", "source_context_sha256", "basis_sha256", "binding", "items"}


class ChecklistInvalid(ValueError):
    """Content-free rejection of bounded checklist data."""


def _need(value):
    if not value:
        raise ChecklistInvalid("WORK_QUESTIONS_INVALID")


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _safe(value, maximum, optional=False):
    if optional and (value is None or type(value) is str and not value.strip()):
        return None
    try:
        return _text(value, maximum)
    except ReviewUnavailable:
        raise ChecklistInvalid("WORK_QUESTIONS_INVALID") from None


def _refs(value):
    _need(type(value) is list and len(value) <= 16 and
          all(type(ref) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,239}", ref)
              for ref in value) and len(set(value)) == len(value))
    return value


def admit_basis(value, source_context_sha256, case_id):
    """Validate only the trusted callback projection, never HTTP source facts."""
    _sha(source_context_sha256)
    _need(type(value) is dict and set(value) == {"binding", "questions"})
    binding, questions = value["binding"], value["questions"]
    _need(type(binding) is dict and set(binding) == _BINDING and binding["case_id"] == case_id)
    _need(type(case_id) is str and re.fullmatch(r"[a-z][a-z0-9-]{0,79}", case_id))
    for key in _BINDING - {"case_id", "review_id"}:
        _sha(binding[key])
    try:
        review_id = uuid.UUID(binding["review_id"])
        _need(review_id.version == 4 and str(review_id) == binding["review_id"])
    except (ValueError, TypeError, AttributeError):
        raise ChecklistInvalid("WORK_QUESTIONS_INVALID") from None
    _need(type(questions) is list and 1 <= len(questions) <= 8)
    clean = []
    for question in questions:
        _need(type(question) is dict and _QUESTION <= set(question) <= _QUESTION | _QUESTION_OPTIONAL)
        if "target" in question:
            _need(valid_target(question["target"], question["evidence_refs"]))
        if "investigation" in question:
            try:
                inquiry = validate_record_inquiry(question["investigation"])
            except BriefingUnavailable:
                raise ChecklistInvalid("WORK_QUESTIONS_INVALID") from None
            _need(inquiry["contract"] in {"RECORD_PLAN_SELECTION_V1", "RECORD_PLAN_SELECTION_V2", "RECORD_PLAN_SELECTION_V3"} or question["reason"] == inquiry["purpose"])
            if inquiry["contract"] == "RECORD_PLAN_SELECTION_V3":
                from analyzer.ai.plan_reason_basis import render

                _need(question["reason"] == render(inquiry))
        _need(_safe(question["question"], 1000) == question["question"] and
              _safe(question["reason"], 1000) == question["reason"] and _refs(question["evidence_refs"]))
        clean.append(json.loads(_encode(question)))
    _need(len({_digest(question) for question in clean}) == len(clean))
    basis = {"schema_version": 1, "source_context_sha256": source_context_sha256,
             "binding": json.loads(_encode(binding)), "questions": clean}
    digest = _digest(basis)
    items = [{**question, "question_id": _digest({"basis_sha256": digest, "ordinal": index}),
              "status": "NOT_STARTED", "answer": None, "answer_evidence_refs": []}
             for index, question in enumerate(clean)]
    return {"schema_version": 1, "source_context_sha256": source_context_sha256,
            "basis_sha256": digest, "binding": basis["binding"], "items": items}


def apply_responses(basis, responses):
    _need(type(responses) is list and len(responses) == len(basis["items"]))
    supplied = {}
    for response in responses:
        _need(type(response) is dict and set(response) ==
              {"question_id", "status", "answer", "answer_evidence_refs"})
        question_id = _sha(response["question_id"])
        _need(question_id not in supplied and type(response["status"]) is str and response["status"] in STATUSES)
        supplied[question_id] = response
    _need(set(supplied) == {item["question_id"] for item in basis["items"]})
    result = json.loads(_encode(basis))
    for item in result["items"]:
        response = supplied[item["question_id"]]
        answer = _safe(response["answer"], 2000, optional=True)
        refs = _refs(response["answer_evidence_refs"])
        _need(set(refs) <= set(item["evidence_refs"]))
        status = response["status"]
        _need(status != "NOT_STARTED" or answer is None and not refs)
        _need(status not in {"UNKNOWN", "EVIDENCE_RECORDED"} or answer is not None)
        _need(status != "EVIDENCE_RECORDED" or bool(refs))
        _need(not refs or answer is not None)
        item.update(status=status, answer=answer, answer_evidence_refs=list(refs))
    return result


def _retained_observation(context):
    facts = context.get("native_facts")
    return (context.get("subject_type") == "observation" and context.get("origin") == "unverified" and
            context.get("source_origin") == "NOT_VERIFIED" and type(context.get("subject_id")) is str and
            re.fullmatch(r"obs-[a-f0-9]{64}", context["subject_id"]) is not None and
            context.get("evidence_refs") == [context["subject_id"]] and context.get("signals") == [] and
            type(facts) is dict and facts.get("source_review") == "NOT_VERIFIED" and
            facts.get("counts_as_accepted_alert") is False and facts.get("incident_verdict") in (None, "UNRESOLVED"))


def validate_stored(value, context):
    _need(type(value) is dict and set(value) == _STORED and type(value["schema_version"]) is int and
          value["schema_version"] == 1 and
          (context["subject_type"] == "case" and context["origin"] == "measured" and
           context["source_origin"] == "HISTORICAL_MEASURED" or _retained_observation(context)) and
          value["source_context_sha256"] == context["source_context_sha256"])
    _need(type(value["items"]) is list and all(type(item) is dict and _ITEM <= set(item) <= _ITEM | _QUESTION_OPTIONAL
                                              for item in value["items"]))
    basis = admit_basis({"binding": value["binding"], "questions": [
        {key: item[key] for key in _QUESTION | (_QUESTION_OPTIONAL & set(item))} for item in value["items"]]},
        value["source_context_sha256"], context["subject_id"])
    _need(_sha(value["basis_sha256"]) == basis["basis_sha256"])
    responses = [{key: item[key] for key in ("question_id", "status", "answer", "answer_evidence_refs")}
                 for item in value["items"]]
    _need(apply_responses(basis, responses) == value)
    return json.loads(_encode(value))


def checklist_view(work, basis=None, *, unavailable=False, retained_observation_current=False):
    """Keep current case admission separate from accepted retained-observation review.

    The caller must revalidate the observation's accepted model/review basis
    before opting in. This never changes the work's live source binding or
    promotes its unreviewed provenance. Stored answers remain on their basis.
    """
    stored = work.get("investigation_checklist")
    selected = stored or basis
    context = work["context"]
    if _retained_observation(context):
        # A missing callback cannot activate questions by merely supplying a
        # basis. A revoked/failed review preserves old answers without edits.
        selected = stored
        if unavailable:
            status = "UNAVAILABLE"
        elif retained_observation_current is not True:
            status = "STALE" if stored else "NOT_SUPPORTED"
        else:
            try:
                admitted = validate_stored(basis, context) if basis is not None else None
            except ChecklistInvalid:
                admitted = None
            if admitted is None:
                status = "STALE" if stored else "UNAVAILABLE"
            elif stored and stored["basis_sha256"] != admitted["basis_sha256"]:
                status = "STALE"
            else:
                selected = stored or admitted
                status = "AVAILABLE"
    elif context["subject_type"] != "case" or context["source_origin"] != "HISTORICAL_MEASURED":
        status = "NOT_SUPPORTED"
    elif work["source_binding_status"] == "STALE":
        status = "STALE"
    elif work["source_binding_status"] != "CURRENT" or unavailable:
        status = "UNAVAILABLE"
    elif basis is None:
        status = "STALE" if stored else "UNAVAILABLE"
    elif stored and stored["basis_sha256"] != basis["basis_sha256"]:
        status = "STALE"
    else:
        status = "AVAILABLE"
    return {"status": status, "basis_sha256": selected["basis_sha256"] if selected else None,
            "binding": selected["binding"] if selected else None,
            "items": selected["items"] if selected else [],
            "writable": status == "AVAILABLE" and work["status"] != "CLOSED"}


def checklist_markdown(checklist):
    lines = ["## AI 조사 질문에 대한 분석가 기록", "",
             "로컬 자기 신고 조사 기록입니다. 근거 기록은 검증 PASS·사건 판정·조치 승인·지식 승격이 아닙니다.",
             "브리핑 근거 E1·R1·K1 등은 원 사건 AI 보고서에서 확인합니다. 관련 사건·과거 지식을 현재 사건의 새 실측 결과로 해석하지 않습니다.",
             f"- 체크리스트 상태: {_md(checklist['status'])}",
             f"- 근거 묶음 SHA-256: {_md(checklist['basis_sha256'] or '미확인')}"]
    if checklist["status"] != "AVAILABLE" and checklist["items"]:
        lines.extend(["", "이전 근거에 결속된 질문·응답을 보존한 이력입니다. 현재 조사 결과로 재사용하거나 수정하지 않습니다."])
    binding = checklist["binding"]
    if binding:
        lines.extend([f"- 사건: {_md(binding['case_id'])}",
                      f"- AI 초안 SHA-256: {_md(binding['draft_sha256'])}",
                      f"- 입력 SHA-256: {_md(binding['input_sha256'])}",
                      f"- 모델 실행 근거 SHA-256: {_md(binding['runtime_proof_sha256'])}",
                      f"- 채택 검토: {_md(binding['review_id'])} / {_md(binding['review_entry_sha256'])}"])
    for index, item in enumerate(checklist["items"], 1):
        if "target" in item:
            lines.extend(["", "조사 대상: " + _md(target_description(item["target"]))])
        lines.extend(["", f"### 조사 질문 {index} · {_md(item['status'])}",
                      f"- 질문: {_md(item['question'])}",
                      *([f"- 사유: {_md(item['reason'])}"] if "investigation" not in item else []),
                      f"- 질문 ID: {_md(item['question_id'])}",
                      f"- 브리핑 근거: {_md(', '.join(item['evidence_refs']))}",
                      f"- 분석가 답: {_md(item['answer'] or '미기록')}",
                      f"- 답에서 인용한 기존 브리핑 근거: {_md(', '.join(item['answer_evidence_refs']) or '미기록')}"])
        if "investigation" in item:
            inquiry = item["investigation"]
            if "selection" in inquiry:
                lines.extend(["- 앱 작성 미실행 조사 계획: " + _md(inquiry["selection"]["plan_id"]),
                              ("- 선택 근거에서 앱이 변환한 이유: " if inquiry["contract"] == "RECORD_PLAN_SELECTION_V3" else "- 모델 선택 이유: ") + _md(item["reason"]),
                              "- 근거별 제공 여부: " + _md(str(inquiry["selection"]["reference_gaps"]))])
            lines.extend([("- 앱 작성 미실행 기록 확인 계획" if "selection" in inquiry else "- 모델 제안 · 미실행 기록 확인 계획"),
                          "  - 확인할 기록: " + _md(inquiry["record_type"]),
                          "  - 대조 기준: " + _md(inquiry["correlate_by"]),
                          "  - 확인 목적: " + _md(inquiry["purpose"])])
    if not checklist["items"]:
        lines.extend(["", "현재 채택된 조사 질문을 확인하지 못했습니다."])
    return "\n".join(lines)
