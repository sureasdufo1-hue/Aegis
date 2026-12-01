"""Read-only handover from one validated journal snapshot; no source/model calls."""
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime

from analyzer.investigation import _md
from dashboard.investigation_timeline import ASSESSMENT_SCOPE, VERDICTS

ORDER = {"URGENT": 0, "HIGH": 1, "SOURCE_REVIEW": 2, "CONTEXT_REVIEW": 3, "NORMAL": 4, "ROUTINE": 5}
LIMIT = 50
NOTICE = "저장된 조사 업무의 교대 요약입니다. 현재 수집·원천 일치·침해·AI 검토·조치 승인을 확인한 결과가 아닙니다."
CHANNELS = {"AUTHENTICATION": "SSH 인증", "WEB_ACCESS": "웹 서비스", "AI_CANARY": "AI Canary · Gateway",
            "ELK_METADATA": "ELK 수신 사본", "CASE": "보존 사건", "ASSET": "자산 조사", "OTHER": "기타 관측"}


def _observation(row):
    value = row["context"]["native_facts"].get("observation")
    return value if type(value) is dict else {}


def _synthetic(row):
    context = row["context"]
    return (context["origin"] == "synthetic" or context["source_origin"] == "SYNTHETIC" or
            _observation(row).get("synthetic_marker_present") is True)


def _channel(row):
    context, observation = row["context"], _observation(row)
    if context["subject_type"] == "case":
        return "CASE"
    if context["subject_type"] == "asset":
        return "ASSET"
    scope = observation.get("source_scope")
    known = {"MANAGER_SSH_AUTH_METADATA_ONLY": "AUTHENTICATION", "MANAGER_WEB_ACCESS_METADATA_ONLY": "WEB_ACCESS",
             "ELK_WAZUH_ALERT_METADATA_ONLY": "ELK_METADATA"}
    if type(scope) is str and scope in known:
        return known[scope]
    signature, rule = observation.get("signature"), observation.get("rule_id")
    canary = context["native_facts"].get("canary_sha256")
    if (type(signature) is str and type(rule) is str and (signature, rule) in
            {("AI_DECEPTION_CANARY_LEAK", "100136"), ("AI_DECEPTION_CANARY_CHECKED", "100135")} and
            type(canary) is str and re.fullmatch(r"[a-f0-9]{64}", canary)):
        return "AI_CANARY"
    return "OTHER"


def _saved_assessment(row):
    timeline = row.get("investigation_timeline")
    value = timeline.get("analyst_assessment") if type(timeline) is dict else None
    if (type(value) is not dict or value.get("scope") != ASSESSMENT_SCOPE or
            value.get("principal_trust") != "LOCAL_SELF_REPORTED" or type(value.get("verdict")) is not str or
            value["verdict"] not in VERDICTS or type(value.get("evidence_work_ids")) is not list or
            not 1 <= len(value["evidence_work_ids"]) <= 9):
        return None
    return {"scope": ASSESSMENT_SCOPE, "principal_trust": "LOCAL_SELF_REPORTED",
            "verdict": value["verdict"], "evidence_work_count": len(value["evidence_work_ids"]),
            "reassessed": False}


def build_handover(rows, *, include_synthetic=False, now=None):
    selected = [r for r in rows if include_synthetic or not _synthetic(r)]
    counts = Counter(r["status"] for r in selected)
    pending = [r for r in selected if r["status"] != "CLOSED"]
    pending.sort(key=lambda r: (r["recorded_at_utc"], r["work_id"]), reverse=True)
    pending.sort(key=lambda r: ORDER[r["priority"]["level"]])
    priorities = Counter(r["priority"]["level"] for r in pending)
    questions = Counter(q["status"] for r in pending for q in r.get("investigation_checklist", {}).get("items", []))
    works = []
    for row in pending[:LIMIT]:
        context = row["context"]
        items = row.get("investigation_checklist", {}).get("items", [])
        works.append({"work_id": row["work_id"], "revision": row["revision"],
                      "entry_sha256": row["entry_sha256"], "recorded_at_utc": row["recorded_at_utc"],
                      "title": context["title"], "subject_type": context["subject_type"],
                      "subject_id": context["subject_id"], "origin": context["origin"],
                      "source_origin": context["source_origin"], "source_binding_status": "NOT_CHECKED",
                      "channel": _channel(row), "input_origin": ("SYNTHETIC_DECLARED" if _synthetic(row) else
                          "UNKNOWN_DECLARED" if _observation(row).get("unknown_marker_present") is True else "NOT_PROVIDED"),
                      "status": row["status"], "assignee": row["assignee"], "next_action": row["next_action"],
                      "recorded_priority": row["priority"],
                      "saved_analyst_assessment": _saved_assessment(row),
                      "evidence_refs": context["evidence_refs"][:8],
                      "evidence_refs_truncated": len(context["evidence_refs"]) > 8,
                      "questions_recorded": "investigation_checklist" in row,
                      "questions": [{"question": q["question"], "status": q["status"]} for q in items]})
    snapshot = {"include_synthetic": include_synthetic,
                "counts": {"total": len(selected), "open": len(pending), "closed": counts["CLOSED"],
                           "new": counts["NEW"], "in_progress": counts["IN_PROGRESS"], "waiting": counts["WAITING"],
                           "unassigned": sum(r["assignee"] is None for r in pending),
                           "next_action_missing": sum(not r["next_action"] for r in pending),
                           "questions_not_recorded": sum("investigation_checklist" not in r for r in pending),
                           "local_assessments_recorded": sum(_saved_assessment(r) is not None for r in pending),
                           "local_assessments_missing": sum(_saved_assessment(r) is None for r in pending)},
                "source_origin_counts": dict(Counter(r["context"]["source_origin"] for r in selected)),
                "channel_counts": {key: sum(_channel(r) == key for r in pending) for key in CHANNELS},
                "synthetic_excluded_count": sum(_synthetic(r) for r in rows) if not include_synthetic else 0,
                "recorded_priority_counts": dict(priorities), "registered_question_counts": dict(questions),
                "works": works, "displayed": len(works), "truncated": len(pending) > LIMIT}
    digest = hashlib.sha256(json.dumps(snapshot, ensure_ascii=False, sort_keys=True,
                                      separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    view = {**snapshot, "scope": "STORED_WORK_HANDOVER_ONLY", "generated_at_utc": (now or datetime.now(UTC)).isoformat(),
            "snapshot_sha256": digest, "notice": NOTICE, "writable": False,
            "model_calls": 0, "actions_created": 0, "approval_status": "NOT_ASSESSED",
            "source_binding_status": "NOT_CHECKED"}
    report = handover_markdown(view)
    return {**view, "report_markdown": report,
            "report_sha256": hashlib.sha256(report.encode()).hexdigest()}


def handover_markdown(view):
    c = view["counts"]
    lines = ["# 관제 교대 요약", "", NOTICE, "", f"조회 시각: {_md(view['generated_at_utc'])}",
             f"저장 스냅샷 SHA-256: {view['snapshot_sha256']}",
             f"합성 포함: {'예' if view['include_synthetic'] else '아니오'}", "",
             f"저장 업무 {c['total']} / 미종결 {c['open']} / 업무 종결 {c['closed']}",
             f"미배정 {c['unassigned']} / 다음 작업 미기록 {c['next_action_missing']} / AI 채택 질문 묶음 미등록 {c['questions_not_recorded']}",
             "종결은 업무 상태이며 침해 해결/조치 완료의 증명이 아닙니다. 우선순위는 기록 당시 권고입니다.",
             "AI 채택 질문만 집계하며 수동 ‘기록 확인’은 별도입니다. AI 채택 질문의 근거 기록은 검증 PASS가 아니며, AI 채택 질문 묶음 미등록을 미확인 질문 0건으로 해석하지 않습니다.", ""]
    lines += [f"기본 제외된 합성 선언 업무: {view['synthetic_excluded_count']}",
              "미종결 업무 채널: " + " / ".join(f"{label} {view['channel_counts'][key]}" for key, label in CHANNELS.items()),
              "채널은 보존 자료의 종류이며 고유 사건 수·현재 수집 상태·같은 공격의 증명이 아닙니다.", ""]
    lines += [f"미종결 업무의 로컬 결론 기록 {c['local_assessments_recorded']} / 미기록 {c['local_assessments_missing']}",
              "결론은 저장 당시 LOCAL_SELF_REPORTED 의견이며 판정 대상·근거·한계는 해당 업무에서 확인합니다. 원천/침해 판정·현재 재검토·AI 채택·조치 승인이 아닙니다.", ""]
    if view["truncated"]:
        lines += [f"미종결 {c['open']}건 중 앞 {view['displayed']}건만 표시합니다.", ""]
    if not view["works"]:
        lines += ["선택한 저장 범위에 미종결 업무가 없습니다. 현재 경보 0건을 뜻하지 않습니다.", ""]
    for row in view["works"]:
        lines += [f"## {_md(row['title'])}", f"- 업무: {row['work_id']} / 개정 {row['revision']}",
                  f"- 기록 SHA-256: {row['entry_sha256']}",
                  f"- 자료 구분: {_md(row['source_origin'])} / 원천 현재 일치 미확인",
                  f"- 업무 채널: {CHANNELS[row['channel']]} / 입력 선언: {row['input_origin']}",
                  f"- 업무 상태: {_md(row['status'])} / 기록 당시 우선순위: {_md(row['recorded_priority']['level'])}",
                  f"- 담당: {_md(row['assignee'] or '미배정')}", f"- 다음 작업: {_md(row['next_action'] or '미기록')}"]
        assessment = row["saved_analyst_assessment"]
        if assessment is not None:
            lines.append(f"- 저장된 로컬 결론: {_md(assessment['verdict'])} / 근거 업무 {assessment['evidence_work_count']}개 / 현재 재검토 아님")
        else:
            lines.append("- 로컬 결론 미기록: 미기록은 무해·침해 없음·조사 완료가 아닙니다.")
        for reason in row["recorded_priority"]["reasons"]:
            lines.append(f"- 기록 당시 조사 이유: {_md(reason['text'])}")
        lines.append(f"- 기존 근거 참조: {_md(', '.join(row['evidence_refs']) or '미기록')}")
        if row["evidence_refs_truncated"]:
            lines.append("- 근거 참조는 앞8개만 표시합니다. 전체는 해당 업무에서 확인하세요.")
        if not row["questions_recorded"]:
            lines.append("- AI 채택 질문 묶음 미등록: 수동 ‘기록 확인’의 작성 여부나 전체 질문/답변/검토 상태를 추정하지 않습니다.")
        for question in row["questions"]:
            lines.append(f"- 저장된 AI 채택 질문 [{_md(question['status'])}]: {_md(question['question'])}")
        lines += ["- 조사·개선 인계와 AI 검토·보고서는 해당 업무에서 별도로 확인합니다.", ""]
    return "\n".join(lines)
