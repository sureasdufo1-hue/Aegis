"""Analyst answers to app-authored record references, independent of AI adoption."""
from __future__ import annotations

import json
import re
from copy import deepcopy

from analyzer.ai.security_response_templates import (
    investigation_template,
    template_catalog,
    template_for_observation,
)
from analyzer.investigation import _md
from dashboard.case_ai_review import ReviewUnavailable, _digest, _encode, _text

SCOPE = "APP_AUTHORED_RECORD_REFERENCE_NOT_AI_ADOPTION"
STATUSES = {"NOT_STARTED", "IN_PROGRESS", "EVIDENCE_RECORDED", "UNKNOWN"}
_BASIS = {"scope", "source_context_sha256", "topic", "template_version", "template_sha256", "record_review", "questions"}
_QUESTION = {"question_id", "record_type", "question", "reason", "evidence_refs"}
_ITEM = _QUESTION | {"status", "answer", "answer_evidence_refs"}


class RecordInvestigationInvalid(ValueError):
    """Content-free invalid manual record-review data."""


def _need(value):
    if not value:
        raise RecordInvestigationInvalid("WORK_RECORD_CHECKS_INVALID")


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _safe(value, maximum=2000, optional=False):
    if optional and (value is None or type(value) is str and not value.strip()):
        return None
    try:
        _need(_text(value, maximum) == value)
    except ReviewUnavailable:
        raise RecordInvestigationInvalid("WORK_RECORD_CHECKS_INVALID") from None
    return value


def _refs(value, allowed):
    _need(type(value) is list and len(value) <= 16 and
          all(type(ref) is str and ref in allowed for ref in value) and len(set(value)) == len(value))
    return value


def catalog_options():
    return [{key: row[key] for key in ("topic", "title", "family")} for row in template_catalog()]


def suggested_topic(context):
    native = context.get("native_facts", {}).get("observation")
    row = template_for_observation(native)
    return row["topic"] if row else None


def build_basis(context, topic):
    rows = [row for row in template_catalog() if row["topic"] == topic]
    _need(len(rows) == 1)
    row = rows[0]
    review = investigation_template(row)["record_review"]
    basis = {"scope": SCOPE, "source_context_sha256": context["source_context_sha256"], "topic": topic,
             "template_version": row["version"], "template_sha256": row["sha256"], "record_review": deepcopy(review)}
    refs = context["evidence_refs"][:8]
    questions = [{"record_type": record, "question": "기존 " + record + "에서 이 관측과 연결되는 값을 확인했나요?",
                  "reason": "기록 존재·수집은 미확인입니다. 제공된 근거의 범위와 남은 공백을 구분합니다.", "evidence_refs": refs}
                 for record in review["record_types"][:4]]
    questions += [
        {"record_type": "연결 기준", "question": ", ".join(review["correlate_by"]) + " 기준으로 자료가 같은 요청·흐름·기간을 가리키나요?",
         "reason": "주소·근접 시각이나 같은 서명만으로 같은 사건을 확정하지 않습니다.", "evidence_refs": refs},
        {"record_type": "판단 범위", "question": "현재 근거로 판단할 수 있는 범위와 미확인 사항은 무엇인가요?",
         "reason": review["purpose"], "evidence_refs": refs}]
    for ordinal, question in enumerate(questions):
        question["question_id"] = _digest({"basis": basis, "ordinal": ordinal, "question": question})
    basis["questions"] = questions
    return basis


def fresh_checklist(basis):
    return {"schema_version": 1, "basis": deepcopy(basis), "basis_sha256": _digest(basis),
            "items": [{**deepcopy(row), "status": "NOT_STARTED", "answer": None, "answer_evidence_refs": []}
                      for row in basis["questions"]]}


def apply_responses(value, responses):
    _need(type(responses) is list and len(responses) == len(value["items"]))
    supplied = {}
    for row in responses:
        _need(type(row) is dict and set(row) == {"question_id", "status", "answer", "answer_evidence_refs"})
        _sha(row["question_id"])
        _need(row["question_id"] not in supplied)
        supplied[row["question_id"]] = row
    _need(set(supplied) == {row["question_id"] for row in value["items"]})
    result = deepcopy(value)
    for item in result["items"]:
        row = supplied[item["question_id"]]
        _need(type(row["status"]) is str and row["status"] in STATUSES)
        answer = _safe(row["answer"], optional=True)
        refs = _refs(row["answer_evidence_refs"], item["evidence_refs"])
        _need(row["status"] != "NOT_STARTED" or answer is None and not refs)
        _need(row["status"] not in {"UNKNOWN", "EVIDENCE_RECORDED"} or answer is not None)
        _need(row["status"] != "EVIDENCE_RECORDED" or bool(refs))
        _need(not refs or answer is not None)
        item.update(status=row["status"], answer=answer, answer_evidence_refs=refs)
    return result


def validate_stored(value, context):
    """Validate a frozen snapshot without consulting today's catalog/helper."""
    _need(type(value) is dict and set(value) == {"schema_version", "basis", "basis_sha256", "items"} and
          type(value["schema_version"]) is int and value["schema_version"] == 1)
    basis = value["basis"]
    _need(type(basis) is dict and set(basis) == _BASIS and basis["scope"] == SCOPE and
          basis["source_context_sha256"] == context["source_context_sha256"] and
          type(basis["topic"]) is str and re.fullmatch(r"[a-z][a-z0-9_]{0,47}", basis["topic"]))
    _sha(basis["source_context_sha256"]); _sha(basis["template_sha256"])
    _safe(basis["template_version"], 128)
    review = basis["record_review"]
    _need(type(review) is dict and set(review) == {"version", "scope", "availability", "record_types", "correlate_by", "purpose"}
          and review["scope"] == "READ_ONLY_RECORD_TYPES_NOT_OBSERVED_CASE_FACTS" and review["availability"] == "NOT_VERIFIED")
    _safe(review["version"], 128); _safe(review["purpose"], 1000)
    for key in ("record_types", "correlate_by"):
        _need(type(review[key]) is list and 1 <= len(review[key]) <= 8 and
              all(type(text) is str for text in review[key]) and len(set(review[key])) == len(review[key]))
        for text in review[key]: _safe(text, 256)
    questions = basis["questions"]
    _need(type(questions) is list and 3 <= len(questions) <= 6)
    core = {key: row for key, row in basis.items() if key != "questions"}
    ids = set()
    for ordinal, question in enumerate(questions):
        _need(type(question) is dict and set(question) == _QUESTION)
        _safe(question["record_type"], 256); _safe(question["question"], 1000); _safe(question["reason"], 1000)
        _refs(question["evidence_refs"], context["evidence_refs"])
        expected = _digest({"basis": core, "ordinal": ordinal,
                            "question": {key: row for key, row in question.items() if key != "question_id"}})
        _need(_sha(question["question_id"]) == expected and expected not in ids)
        ids.add(expected)
    _need(_sha(value["basis_sha256"]) == _digest(basis) and type(value["items"]) is list and
          len(value["items"]) == len(questions))
    for item, question in zip(value["items"], questions, strict=True):
        _need(type(item) is dict and set(item) == _ITEM and {key: item[key] for key in _QUESTION} == question)
    responses = [{key: item[key] for key in ("question_id", "status", "answer", "answer_evidence_refs")} for item in value["items"]]
    _need(apply_responses(fresh_checklist(basis), responses) == value)
    return json.loads(_encode(value))


def record_checks_view(work, topic=None):
    context = work["context"]
    stored = work.get("record_investigation")
    suggestion = suggested_topic(context)
    if stored:
        validate_stored(stored, context)
        _need(topic is None or topic == stored["basis"]["topic"])
        selected = stored["basis"]["topic"]
        selection = "STORED_REFERENCE"
    else:
        selected = topic or suggestion
        selection = "EXPLICIT_REFERENCE" if topic else "EXACT_SID_REFERENCE"
    try:
        current = build_basis(context, selected) if selected else None
    except (RecordInvestigationInvalid, KeyError, TypeError, ValueError):
        if not stored:
            raise
        current = None
    snapshot = stored or (fresh_checklist(current) if current else None)
    stale = bool(stored and _digest(current) != stored["basis_sha256"])
    return {"status": "STALE" if stale else "AVAILABLE" if snapshot else "NOT_SELECTED",
            "writable": snapshot is not None and not stale and work["status"] != "CLOSED",
            "basis_sha256": snapshot["basis_sha256"] if snapshot else None,
            "basis": snapshot["basis"] if snapshot else None, "items": snapshot["items"] if snapshot else [],
            "selection_basis": selection if selected else None, "source_review": "NOT_VERIFIED",
            "available_topics": catalog_options(), "suggested_topic": suggestion}


def record_checks_markdown(checks):
    lines = ["## 앱 조사 기록 확인 · 분석가 답변", "",
             "앱 작성 조사 참고에 대한 LOCAL_SELF_REPORTED 기록입니다. AI 채택·원천 검토·검증 PASS·침해 판정·조치 승인이 아닙니다.",
             "상태: " + _md(checks["status"]), ""]
    if checks["basis"]:
        basis = checks["basis"]
        lines += ["참고 유형: " + _md(basis["topic"]), "기준 SHA-256: " + checks["basis_sha256"],
                  "보존 원천 맥락 SHA-256: " + basis["source_context_sha256"], ""]
    for item in checks["items"]:
        lines += ["### " + _md(item["record_type"]) + " · " + _md(item["status"]),
                  "- 질문: " + _md(item["question"]), "- 사유: " + _md(item["reason"]),
                  "- 분석가 답: " + _md(item["answer"] or "미기록"),
                  "- 답의 기존 근거: " + _md(", ".join(item["answer_evidence_refs"]) or "미기록"), ""]
    lines += ["[앱 조사 기록 확인 보충 절차 초안](/api/console/playbooks/04-app-record-review)",
              "DRAFT_REFERENCE · 수동 조사 참고이며 AI 개선 후보 등록·지식 승인·운영 적용이 아닙니다.", ""]
    return "\n".join(lines) + "\n"
