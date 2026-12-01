"""Saved workflow summaries and proposal appendices; no current-source claims."""
import hashlib
import re
from collections import Counter

from analyzer.investigation import _md
from dashboard.case_improvements import read_playbook

_PLAYBOOK_PATH = "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md"
_PLAYBOOK_ROUTE = "04-observation-reviewed-followup"
_SECTION_REFERENCE_SHA = "6a892e30af61ac9a54caffd229cc888b4bb17df09132e927a321752ec30a9ba6"
_SECTION_TITLES = ("3. 저장된 답에서 PLAYBOOK_UPDATE 후보까지", "4. 향후 비교 기준")
_PUBLISHED_CANDIDATE = "d8e9953aed589c3febec8e6b1129c12b90b52b6db4941c351e6d0d6c92f3c1fa"
_PUBLISHED_WORK = "50b41d07-a8ae-4058-805e-4ccac64b38cb"
_PUBLISHED_PATH = "playbooks/supplements/04_observation_evidence_scope_2026-11-29.md"
_PUBLISHED_ROUTE = "04-observation-evidence-scope"
_PUBLISHED_SHA = "95dc534e00c49daa1f91d1cfe080e2e18a20d4716422e99c837e833856d11ede"


def _review_table_cell(value):
    normalized = str(value).replace("\r\n", "\n").replace("\r", "\n")
    return "<br>".join(_md(line) for line in normalized.split("\n"))


def summarize_saved_followup(works, *, candidate_records=None, candidates_status="NOT_CONFIGURED"):
    """Project already validated journal/store rows without contacting AI or sources."""
    active = [row for row in works if row["status"] != "CLOSED"]
    active_ids = {row["work_id"] for row in active}
    counts, unresolved = Counter(), []
    for row in active:
        questions = (row.get("investigation_checklist") or {}).get("items", [])
        counts.update(item["status"] for item in questions)
        if any(item["status"] in {"NOT_STARTED", "IN_PROGRESS", "UNKNOWN"} for item in questions):
            unresolved.append(row["work_id"])
    candidates = ([row for row in candidate_records if row["work_id"] in active_ids]
                  if candidate_records is not None else None)
    return {"scope": "LOCAL_INVESTIGATION_FOLLOWUP_ONLY", "active_work_only": True,
            "question_counts": {"saved": sum(counts.values()), "not_started": counts["NOT_STARTED"],
                                "in_progress": counts["IN_PROGRESS"], "evidence_recorded": counts["EVIDENCE_RECORDED"],
                                "unknown": counts["UNKNOWN"]},
            "question_scope": "SAVED_ANSWERS_NOT_CURRENT_REVIEW_ATTESTATION",
            "candidate_count": len(candidates) if candidates is not None else None,
            "candidate_scope": "RETAINED_OBSERVATION_CANDIDATES_ONLY",
            "candidate_binding_scope": "STORED_PROPOSALS_NOT_CURRENT_REVIEW_ATTESTATION",
            "candidates_status": candidates_status,
            "unresolved_work_ids": unresolved,
            "proposal_work_ids": list(dict.fromkeys(row["work_id"] for row in candidates)) if candidates else [],
            "actions_created": 0}


def append_observation_feedback(markdown, envelope):
    """Append the current proposal view, keeping the original report exact."""
    lines = [markdown, "\n## 검토 답변과 개선 후보\n",
             "원천 미검토 관측의 조사 절차 개선 후보입니다. 원천 승인·현재 침해 판정·운영 적용·재시험 성공이 아닙니다.",
             "", "후보 작성 근거 상태: " + _md(envelope["basis_status"]),
             "현재 후속 근거 SHA-256: " + _md(envelope.get("basis_sha256") or "미확인"), ""]
    playbook = envelope.get("playbook")
    if playbook:
        lines.extend(["플레이북 보충: " + _md(playbook["path"]), "문서 SHA-256: " + _md(playbook["sha256"] or "미확인"), ""])
    for entry in envelope["candidates"]:
        row = entry["record"]
        lines.extend(["### PLAYBOOK_UPDATE · 미적용 제안", "",
                      "후보 ID: " + _md(row["candidate_id"]),
                      "현재 근거 결속: " + _md(entry["binding_status"]),
                      "상태: PROPOSAL_ONLY · applied=false", "",
                      _md(row["lesson"]), "", _md(row["proposed_change"]), "",
                      "향후 수용 기준: " + _md(row["expected_result"]),
                      "원천/초안/검토: " + _md(row["source_context_sha256"] + " / " + row["draft_sha256"] + " / " + row["review_id"]), ""])
    if not envelope["candidates"]:
        lines.append("표시할 등록 후보가 없습니다. 근거 불가용·저장소 미구성을 후보 전체 0건이나 개선 완료로 해석하지 않습니다.")
    prior = append_candidate_review_snapshots("\n".join(lines) + "\n", envelope)
    return append_published_observation_followup(prior, envelope)


def published_observation_followup(envelope):
    """Project one fixed procedural publication; no source/review authority changes.

    The only I/O is the existing bounded reader for the two fixed playbooks.
    No caller-supplied path, clock, model, journal or candidate mutation is used.
    """
    if (type(envelope) is not dict or envelope.get("scope") != "OBSERVATION_INVESTIGATION_FEEDBACK_ONLY" or
            envelope.get("work_id") != _PUBLISHED_WORK or envelope.get("source_origin") != "NOT_VERIFIED"):
        return None
    original = {"path": _PLAYBOOK_PATH, "route_id": _PLAYBOOK_ROUTE, "sha256": _SECTION_REFERENCE_SHA}
    if envelope.get("playbook") != original:
        return None
    entries = envelope.get("candidates")
    if type(entries) is not list or len(entries) > 128:
        return None
    selected = []
    for entry in entries:
        if type(entry) is not dict or type(entry.get("record")) is not dict:
            return None
        row = entry["record"]
        if row.get("candidate_id") == _PUBLISHED_CANDIDATE:
            selected.append(entry)
    if len(selected) != 1:
        return None
    entry, row = selected[0], selected[0]["record"]
    if (row.get("work_id") != _PUBLISHED_WORK or row.get("playbook") != original or
            entry.get("binding_status") not in {"CURRENT", "STALE", "UNAVAILABLE", "NOT_CHECKED"} or
            row.get("scope") != "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE" or
            row.get("kind") != "PLAYBOOK_UPDATE" or row.get("status") != "PROPOSAL_ONLY" or row.get("applied") is not False or
            row.get("source_origin") != "NOT_VERIFIED" or row.get("incident_verdict") != "UNRESOLVED" or
            row.get("knowledge_promoted") is not False or row.get("case_verdict_changed") is not False or
            row.get("counts_as_accepted_alert") is not False or row.get("approval_requests") != [] or
            type(row.get("actions_created")) is not int or row["actions_created"] != 0):
        return None
    questions = row.get("questions")
    if (type(questions) is not list or len(questions) != 2 or
            any(type(question) is not dict or question.get("status") != "UNKNOWN" or
                question.get("answer_evidence_refs") != [] for question in questions)):
        return None
    try:
        old_raw, old_digest = read_playbook(_PLAYBOOK_PATH)
        raw, digest = read_playbook(_PUBLISHED_PATH)
        if (type(old_raw) is not bytes or old_digest != _SECTION_REFERENCE_SHA or
                hashlib.sha256(old_raw).hexdigest() != _SECTION_REFERENCE_SHA or
                type(raw) is not bytes or not 0 < len(raw) <= 65536 or digest != _PUBLISHED_SHA or
                hashlib.sha256(raw).hexdigest() != _PUBLISHED_SHA):
            return None
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        return None
    return {"schema_version": 1, "scope": "PUBLISHED_OBSERVATION_FOLLOWUP_PROCEDURE_ONLY", "status": "AVAILABLE",
            "publication_status": "PUBLISHED_PROCEDURE_TEXT_ONLY", "candidate_id": _PUBLISHED_CANDIDATE,
            "work_id": _PUBLISHED_WORK, "candidate_binding_status": entry["binding_status"],
            "original_playbook": original,
            "published_playbook": {"path": _PUBLISHED_PATH, "route_id": _PUBLISHED_ROUTE, "sha256": digest, "bytes": len(raw)},
            "review": {"reviewer": "Codex", "principal_trust": "LOCAL_SELF_REPORTED",
                       "scope": "PROCEDURE_TEXT_REVIEW_AND_PUBLICATION_ONLY", "authenticated_approval": False},
            "source_origin": "NOT_VERIFIED", "source_review": "NOT_VERIFIED", "current_identity": "UNKNOWN",
            "incident_verdict": "UNRESOLVED", "effectiveness": "UNKNOWN", "candidate_status": "PROPOSAL_ONLY",
            "candidate_applied": False, "knowledge_promoted": False, "rule_changes": False,
            "new_evidence_created": False, "actions_created": 0, "approval_requests": [], "model_calls": 0,
            "limitations": ["Codex의 로컬 자기기재 절차 문안 검토·게시이며 인증된 사람/운영 승인이 아닙니다.",
                            "현재 자산 신원·원천 신뢰·실제 침해·절차 효과는 미확인입니다.",
                            "원 후보·동결 답·보충04 핀·applied=false를 유지하며 지식 등록·규칙 적용을 수행하지 않습니다."]}


def append_published_observation_followup(markdown, envelope):
    """Append publication separately after the unchanged candidate snapshot report."""
    publication = published_observation_followup(envelope)
    if publication is None:
        return markdown
    playbook = publication["published_playbook"]
    lines = ["", "## 게시된 수동 조사 보충 · 후보 적용과 별도", "",
             "정보성 기록·등록 자산 후보·과거 사건·직접 확인 근거를 구분하는 수동 절차 문안입니다.",
             "검토·게시 주체: Codex · LOCAL_SELF_REPORTED · 인증된 사람/운영 승인 아님.",
             "연결 후보: " + publication["candidate_id"],
             "후보 상태: PROPOSAL_ONLY · applied=false · 현재 결속 표시: " + publication["candidate_binding_status"],
             "원 보충04 핀: " + _SECTION_REFERENCE_SHA,
             "별도 게시 문서: " + playbook["path"], "게시 문서 SHA-256: " + playbook["sha256"],
             f"[게시된 수동 조사 보충 내려받기](/api/console/playbooks/{_PUBLISHED_ROUTE}?sha256={playbook['sha256']})", "",
             "원천 NOT_VERIFIED · 현재/사건 시각 신원 UNKNOWN · 침해 UNRESOLVED · 효과 UNKNOWN.",
             "새 evidence·규칙 적용·지식 등록·조치/승인·모델 호출은 없습니다. 원 후보와 동결 답·이전 보고서는 변경하지 않았습니다.", ""]
    return markdown + "\n".join(lines) + "\n"


def append_candidate_review_snapshots(markdown, envelope):
    """Read frozen candidate answers only; preserve every prior report byte."""
    entries = [entry for entry in envelope.get("candidates", [])
               if entry["record"].get("scope") == "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE" and
               entry["record"].get("kind") == "PLAYBOOK_UPDATE" and
               entry["record"].get("playbook", {}).get("path") == _PLAYBOOK_PATH and
               entry["record"]["playbook"].get("route_id") == _PLAYBOOK_ROUTE]
    if not entries:
        return markdown
    lines = ["", "## 후보 작성 당시 검토 대조", "",
             "후보에 동결된 질문·답이며 현재 질문이나 새 조사 결과가 아닙니다. 원 후보·로컬 검토·핀 문서를 변경하지 않았습니다.", ""]
    for entry in entries:
        row, playbook = entry["record"], entry["record"]["playbook"]
        lines.extend(["### 후보 " + _md(row["candidate_id"]), "",
                      "작성 당시 업무 개정: " + str(row["work_revision"]) + " / 현재 결속 표시: " + _md(entry["binding_status"]),
                      "원 후보의 세부 대상 문단: 미지정. 아래 문단은 앱의 검토 대상 제안이며 원 후보의 지정·적용 기록이 아닙니다.",
                      "후보 결속 문서: " + _md(playbook["path"]), "후보 문서 SHA-256: " + _md(playbook["sha256"]), ""])
        if playbook["sha256"] == _SECTION_REFERENCE_SHA:
            lines.append("앱의 검토 대상 제안(이 SHA의 보존 문서 제목 기준):")
            lines.extend("- " + _md(title) for title in _SECTION_TITLES)
        else:
            lines.append("앱의 문단 제안은 미제공입니다. 확인한 보존 문서 SHA와 달라 같은 문단 제목을 추정하지 않습니다.")
        current = envelope.get("playbook") or {}
        if (current.get("path") == playbook["path"] and current.get("route_id") == playbook["route_id"] and
                current.get("sha256") == playbook["sha256"] and re.fullmatch(r"[a-f0-9]{64}", playbook["sha256"])):
            lines.append(f"[후보에 결속된 보충문서 내려받기](/api/console/playbooks/{_PLAYBOOK_ROUTE}?sha256={playbook['sha256']})")
        else:
            lines.append("현재 문서와 후보 핀의 일치를 확인하지 못해 동일 원문 다운로드 링크를 제공하지 않습니다.")
        question_heading = "후보 당시 질문" if any("investigation" in question for question in row["questions"]) else "후보 당시 질문·이유"
        lines.extend(["", "| " + question_heading + " | 저장 상태 | 동결된 답 | 기존 질문 근거 / 답변 인용 |",
                      "|---|---|---|---|"])
        for question in row["questions"]:
            description = question["question"] + (" / 이유: " + question["reason"] if "investigation" not in question else "")
            lines.append("| " + _review_table_cell(description) + " | " +
                         _review_table_cell(question["status"]) + " | " + _review_table_cell(question["answer"] or "미기록") + " | " +
                         _review_table_cell(", ".join(question["evidence_refs"]) + " / " +
                                            (", ".join(question["answer_evidence_refs"]) or "답변 인용 없음")) + " |")
        lines.append("")
        for question in row["questions"]:
            lines.append("질문 ID: " + _md(question["question_id"]))
            if "investigation" in question:
                inquiry = question["investigation"]
                if "selection" in inquiry:
                    lines.extend(["앱 작성 미실행 조사 계획: " + _md(inquiry["selection"]["plan_id"]),
                                  ("선택 근거에서 앱이 변환한 이유: " if inquiry["contract"] == "RECORD_PLAN_SELECTION_V3" else "모델 선택 이유: ") + _md(question["reason"]),
                                  "근거별 제공 여부: " + _md(str(inquiry["selection"]["reference_gaps"]))])
                lines.extend([("앱 작성 미실행 기록 확인 계획" if "selection" in inquiry else "모델 제안 · 미실행 기록 확인 계획"),
                              "- 확인할 기록: " + _md(inquiry["record_type"]),
                              "- 대조 기준: " + _md(inquiry["correlate_by"]),
                              "- 확인 목적: " + _md(inquiry["purpose"])])
        lines.extend(["", "UNKNOWN은 당시 답에 적힌 미확인 사유이며 절차 문서화 자체의 금지가 아닙니다. EVIDENCE_RECORDED도 검증 성공이 아닙니다.",
                      "판정·승인 보류 범위: 이 자료만으로 현재 자산 신원·실제 침해·운영 효과를 확정하거나 조치를 승인하지 않습니다.",
                      "PROPOSAL_ONLY · applied=false · 원천 NOT_VERIFIED · 침해 UNRESOLVED · 조치/승인0을 유지합니다.", ""])
    return markdown + "\n".join(lines) + "\n"


def published_saved_candidate(record):
    """Verify fixed published text only, without re-attesting source/review state."""
    if record.get("scope") != "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE":
        return None
    return published_observation_followup({
        "scope": "OBSERVATION_INVESTIGATION_FEEDBACK_ONLY", "work_id": record.get("work_id"),
        "source_origin": record.get("source_origin"), "playbook": record.get("playbook"),
        "candidates": [{"record": record, "binding_status": "NOT_CHECKED"}]})
