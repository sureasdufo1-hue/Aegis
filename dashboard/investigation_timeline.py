"""Explicit comparisons of retained registered work; no correlation or authority promotion."""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime
from ipaddress import ip_address

from analyzer.investigation import _md
from dashboard.case_ai_review import ReviewUnavailable, _digest, _encode, _text

SCOPE = "REGISTERED_WORK_TIMELINE_COMPARISON_ONLY"
ASSESSMENT_SCOPE = "LOCAL_TIMELINE_ASSESSMENT_ONLY"
MAX_SELECTED = 8
MAX_BYTES = 64 * 1024
VERDICTS = frozenset({"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"})
LIMITATIONS = [
    "이미 등록한 업무의 보존 문맥을 명시적으로 비교합니다. 자동 상관분석·같은 공격·현재 자산 신원 증명이 아닙니다.",
    "발생 시각·Manager 기록 시각·접수 관측 시각을 구분합니다. 시각이 없는 자료는 시간순 목록의 뒤에 둡니다.",
    "분석가 결론은 LOCAL_SELF_REPORTED 별도 의견입니다. 원천 판정·AI 검토·승인 경보 수·조치 승인·지식 등록을 변경하지 않습니다.",
    "CURRENT는 등록 문맥 해시의 일치이며 실시간 수집 건강이나 실측 출처 승인이 아닙니다. 합성·미확인 자료를 실측으로 승격하지 않습니다.",
    "user_ref가 있으면 원천별 계정 SHA 가명입니다. 다른 호스트의 같은 계정이나 실제 계정 신원을 보증하지 않습니다.",
]
_STORED_KEYS = {"schema_version", "scope", "anchor_work_id", "anchor_source_context_sha256",
                "selected", "analyst_assessment", "selection_sha256"}
_TEXT_META = {"source_scope", "manager_alert_id", "agent_id", "agent_name", "protocol",
              "rule_id", "sid", "rev", "http_method", "decoder"}


class TimelineInvalid(ValueError):
    """Content-free comparison validation failure."""


class TimelineSelectionChanged(TimelineInvalid):
    """An explicitly selected work revision is no longer current."""


def _need(value):
    if not value:
        raise TimelineInvalid("WORK_TIMELINE_INVALID")


def _safe(value, maximum, *, optional=False):
    if optional and (value is None or type(value) is str and not value.strip()):
        return None
    try:
        clean = _text(value, maximum)
    except ReviewUnavailable:
        raise TimelineInvalid("WORK_TIMELINE_INVALID") from None
    _need(clean == value)
    return clean


def _id(value):
    try:
        parsed = uuid.UUID(value) if type(value) is str else None
        _need(parsed is not None and parsed.version == 4 and str(parsed) == value)
    except (ValueError, TypeError, AttributeError):
        raise TimelineInvalid("WORK_TIMELINE_INVALID") from None
    return value


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value))
    return value


def _time(value):
    if type(value) is not str or not 0 < len(value) <= 64:
        return None
    try:
        parsed = datetime.fromisoformat(value)
        return value if parsed.tzinfo is not None and parsed.utcoffset() is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def _metadata(facts):
    native = facts.get("observation")
    source = native if type(native) is dict else facts
    result = {}
    for key in _TEXT_META:
        value = source.get(key)
        if type(value) is int and key in {"sid", "rev"} and 0 <= value <= 2**32 - 1:
            value = str(value)
        if type(value) is str:
            try:
                result[key] = _safe(value, 128)
            except TimelineInvalid:
                pass
    for key in ("agent_ip", "src_ip", "dst_ip"):
        value = source.get(key)
        try:
            if type(value) is str and len(value) <= 64:
                ip_address(value)
                result[key] = value
        except ValueError:
            pass
    for key, maximum in (("src_port", 65535), ("dst_port", 65535), ("native_level", 16), ("http_status", 599)):
        value = source.get(key)
        if type(value) is str and re.fullmatch(r"[0-9]{1,5}", value):
            value = int(value)
        if type(value) is int and 0 <= value <= maximum:
            result[key] = value
    signature = source.get("signature")
    if type(signature) is str:
        try:
            result["signature"] = _safe(signature, 2048)
        except TimelineInvalid:
            result["signature_withheld"] = True
    if source.get("signature_withheld") is True:
        result.pop("signature", None)
        result["signature_withheld"] = True
    for key in ("synthetic_marker_present", "unknown_marker_present"):
        if key in source and (source[key] is None or type(source[key]) is bool):
            result[key] = source[key]
    if type(source.get("auth_outcome")) is str and source["auth_outcome"] in {"SUCCESS", "FAILURE"}:
        result["auth_outcome"] = source["auth_outcome"]
    user = source.get("user_ref")
    if type(user) is str and re.fullmatch(r"user-sha256:[a-f0-9]{64}", user):
        result["user_ref"] = user
    rules = facts.get("observed_rules")
    if type(rules) is list:
        selected = []
        for rule in rules[:32]:
            try:
                selected.append(_safe(rule, 128))
            except TimelineInvalid:
                pass
        if selected:
            result["observed_rules"] = selected
    return result


def project_work(work, note=None):
    """Only safe server-selected fields from an already validated WorkStore row."""
    context, facts = work["context"], work["context"]["native_facts"]
    native = facts.get("observation")
    native = native if type(native) is dict else {}
    # Received observations may retain a Manager-time fallback in context's
    # observed_at. Only the native source timestamp can mean event occurrence.
    source_time = (_time(native.get("timestamp")) if context["subject_type"] == "observation" else
                   _time(native.get("timestamp")) or _time(context.get("observed_at")))
    manager_time = _time(native.get("manager_timestamp"))
    received = _time(facts.get("observed_at_utc"))
    observed, role = (source_time, "SOURCE_EVENT_TIME") if source_time else (
        (manager_time, "MANAGER_RECORD_TIME") if manager_time else (
            (received, "RECEIVED_OBSERVATION_TIME") if received else (None, "NOT_PROVIDED")))
    refs = context["evidence_refs"]
    return {"work_id": _id(work["work_id"]), "work_revision": work["revision"],
            "entry_sha256": _sha(work["entry_sha256"]),
            **{key: context[key] for key in ("subject_type", "subject_id", "title", "origin", "source_origin",
                                            "source_context_sha256")},
            "observed_at": observed, "observed_at_role": role,
            "source_timestamp": source_time, "manager_timestamp": manager_time, "received_at_utc": received,
            "evidence_refs": refs[:16], "evidence_refs_truncated": len(refs) > 16,
            "source_verdict": facts.get("incident_verdict") if type(facts.get("incident_verdict")) is str and
                facts["incident_verdict"] in VERDICTS else None,
            "classification_verdict": facts.get("classification_verdict") if type(facts.get("classification_verdict")) is str and
                facts["classification_verdict"] in VERDICTS else None,
            "metadata": _metadata(facts), "note": _safe(note, 1000, optional=True)}


def _sort_key(item):
    stamp = item["observed_at"]
    return (stamp is None, datetime.fromisoformat(stamp).timestamp() if stamp else 0, item["work_id"])


def _assessment(value, allowed):
    _need(type(value) is dict and set(value) == {"verdict", "reason", "evidence_work_ids"})
    verdict, refs = value["verdict"], value["evidence_work_ids"]
    _need(type(verdict) is str and verdict in VERDICTS and type(refs) is list and 1 <= len(refs) <= 9)
    _need(all(_id(ref) in allowed for ref in refs) and len(set(refs)) == len(refs))
    return {"verdict": verdict, "reason": _safe(value["reason"], 2000), "evidence_work_ids": list(refs),
            "principal_trust": "LOCAL_SELF_REPORTED", "scope": ASSESSMENT_SCOPE}


def build_timeline(anchor, selection, assessment, latest):
    _need(type(selection) is list and len(selection) <= MAX_SELECTED)
    anchor_id, selected, seen = _id(anchor["work_id"]), [], set()
    for request in selection:
        _need(type(request) is dict and set(request) == {"work_id", "expected_revision", "note"})
        identity = _id(request["work_id"])
        _need(identity != anchor_id and identity not in seen)
        revision = request["expected_revision"]
        _need(type(revision) is int and revision > 0)
        seen.add(identity)
        source = latest.get(identity)
        if source is None or source["revision"] != revision:
            raise TimelineSelectionChanged("WORK_TIMELINE_SELECTION_CHANGED")
        selected.append(project_work(source, request["note"]))
    selected.sort(key=_sort_key)
    result = {"schema_version": 1, "scope": SCOPE, "anchor_work_id": anchor_id,
              "anchor_source_context_sha256": anchor["context"]["source_context_sha256"], "selected": selected,
              "analyst_assessment": _assessment(assessment, seen | {anchor_id})}
    result["selection_sha256"] = _digest(result)
    _need(len(_encode(result)) <= MAX_BYTES)
    return result


def validate_stored(value, context, work_id, history):
    """Check frozen selections against exact earlier journal rows, never source callbacks."""
    _need(type(value) is dict and set(value) == _STORED_KEYS and type(value["schema_version"]) is int and
          value["schema_version"] == 1 and value["scope"] == SCOPE and
          value["anchor_work_id"] == work_id and
          value["anchor_source_context_sha256"] == context["source_context_sha256"])
    _sha(value["selection_sha256"])
    _need(type(value["selected"]) is list and len(value["selected"]) <= MAX_SELECTED)
    found, selection, seen = {}, [], set()
    for item in value["selected"]:
        _need(type(item) is dict)
        identity, revision = _id(item.get("work_id")), item.get("work_revision")
        _need(identity != work_id and identity not in seen and type(revision) is int and revision > 0)
        seen.add(identity)
        source = history.get((identity, revision))
        _need(source is not None and project_work(source, item.get("note")) == item)
        found[identity] = source
        selection.append({"work_id": identity, "expected_revision": revision, "note": item["note"]})
    assessment = value["analyst_assessment"]
    _need(type(assessment) is dict and set(assessment) ==
          {"verdict", "reason", "evidence_work_ids", "principal_trust", "scope"})
    anchor = {"work_id": work_id, "context": context}
    rebuilt = build_timeline(anchor, selection, {key: assessment[key] for key in
        ("verdict", "reason", "evidence_work_ids")}, found)
    _need(rebuilt == value)
    return json.loads(_encode(value))


def retained_observation_references(work):
    """Only frozen selected observations from an already validated journal row.

    No current work lookup, source query, analyst prose or verdict propagation.
    The full comparison remains in the existing journal/report, not a new store.
    """
    timeline = work.get("investigation_timeline")
    if timeline is None:
        return None
    _need(timeline["scope"] == SCOPE and timeline["anchor_work_id"] == work["work_id"] and
          timeline["anchor_source_context_sha256"] == work["context"]["source_context_sha256"] and
          timeline["selection_sha256"] == _digest({k: v for k, v in timeline.items() if k != "selection_sha256"}))
    _need(type(timeline["selected"]) is list and len(timeline["selected"]) <= MAX_SELECTED)
    members = []
    for row in timeline["selected"]:
        if row["subject_type"] != "observation":
            continue
        _id(row["work_id"]); _sha(row["source_context_sha256"]); _sha(row["entry_sha256"])
        _need(type(row["work_revision"]) is int and row["work_revision"] >= 1 and
              row["origin"] in {"measured", "unverified", "synthetic"} and
              row["source_origin"] in {"HISTORICAL_MEASURED", "NOT_VERIFIED", "SYNTHETIC", "MIXED"})
        members.append({**{k: row[k] for k in ("work_id", "work_revision", "entry_sha256", "source_context_sha256",
            "subject_id", "origin", "source_origin", "source_timestamp", "manager_timestamp")},
            "metadata": {k: v for k, v in row["metadata"].items() if k in {
                "source_scope", "agent_id", "rule_id", "sid", "rev", "src_ip", "dst_ip", "src_port", "dst_port", "protocol"}},
            "current_source_status": "NOT_RECHECKED", "same_incident": "NOT_ESTABLISHED"})
    if not members:
        return None
    return {"scope": "RETAINED_REGISTERED_OBSERVATIONS_ONLY", "selection_sha256": timeline["selection_sha256"],
            "members": members, "analyst_assessment_included": False, "current_sources_requeried": False}


def _view_item(item, latest, source_bindings, *, rechecked):
    current = latest.get(item["work_id"])
    revision_status = ("UNAVAILABLE" if current is None else "CURRENT" if
                       current["revision"] == item["work_revision"] else "REVISION_CHANGED")
    binding = source_bindings.get(item["work_id"], "UNAVAILABLE") if rechecked else "NOT_RECHECKED"
    return {**json.loads(_encode(item)), "source_binding_status": binding,
            "current_work_revision": current["revision"] if current else None,
            "selection_revision_status": revision_status}


COMPARISON_FIELDS = (
    ("src_ip", "출발 주소"), ("dst_ip", "목적 주소"), ("src_port", "출발 포트"),
    ("dst_port", "목적 포트"), ("protocol", "프로토콜 라벨"),
    ("source_timestamp", "원천 발생 시각"), ("manager_timestamp", "Manager 기록 시각"),
)
COMPARISON_RELATIONS = {
    "SAME_VALUE": "값 일치", "DIFFERENT_VALUE": "값 다름",
    "MISSING_BOTH": "양쪽 미제공", "MISSING_ANCHOR": "기준 업무 미제공", "MISSING_SELECTED": "선택 업무 미제공",
}
COMPARISON_LIMIT = "같은 역할의 값만 비교합니다. 값 일치·시각 근접은 같은 흐름·사건·현재 자산 신원·침해의 증명이 아닙니다."


def _comparison_value(item, field):
    value = item.get(field) if field.endswith("timestamp") else item["metadata"].get(field)
    if value is None:
        return None, None
    if field.endswith("timestamp"):
        return value, datetime.fromisoformat(value)
    if field.endswith("_ip"):
        return value, str(ip_address(value))
    if field == "protocol" and value.upper() in {"TCP", "UDP", "ICMP", "ICMPV6", "SCTP"}:
        return value, value.upper()
    return value, value


def compare_retained_fields(anchor, selected):
    """Compare only projected snapshots, never infer a flow or missing value."""
    fields = []
    for field, label in COMPARISON_FIELDS:
        left, normalized_left = _comparison_value(anchor, field)
        right, normalized_right = _comparison_value(selected, field)
        missing = (left is None, right is None)
        relation = ({(True, True): "MISSING_BOTH", (True, False): "MISSING_ANCHOR",
                     (False, True): "MISSING_SELECTED"}.get(missing) or
                    ("SAME_VALUE" if normalized_left == normalized_right else "DIFFERENT_VALUE"))
        delta = ((datetime.fromisoformat(right) - datetime.fromisoformat(left)).total_seconds()
                 if field.endswith("timestamp") and left is not None and right is not None else None)
        fields.append({"field": field, "label": label, "anchor_value": left, "selected_value": right,
                       "relation": relation, "delta_seconds": delta})
    return {"selected_work_id": selected["work_id"], "selected_work_revision": selected["work_revision"],
            "anchor_source_context_sha256": anchor["source_context_sha256"],
            "selected_source_context_sha256": selected["source_context_sha256"],
            "same_incident": "NOT_ESTABLISHED", "fields": fields}


def timeline_view(anchor, works, source_bindings):
    latest = {row["work_id"]: row for row in works}
    current = project_work(anchor)
    candidates = [_view_item(project_work(row), latest, {}, rechecked=False)
                  for row in works if row["work_id"] != anchor["work_id"]]
    candidates.sort(key=_sort_key)
    saved = anchor.get("investigation_timeline")
    selected = [_view_item(row, latest, source_bindings, rechecked=True) for row in saved["selected"]] if saved else []
    changed = source_bindings.get(anchor["work_id"]) != "CURRENT" or any(row["selection_revision_status"] != "CURRENT" or
                  row["source_binding_status"] != "CURRENT" for row in selected)
    return {"schema_version": 1, "scope": SCOPE, "work_id": anchor["work_id"],
            "work_revision": anchor["revision"], "source_context_sha256": anchor["context"]["source_context_sha256"],
            "source_binding_status": source_bindings.get(anchor["work_id"], "UNAVAILABLE"),
            "anchor": _view_item(current, latest, source_bindings, rechecked=True), "candidates": candidates,
            "timeline": {"status": "NOT_RECORDED" if saved is None else "RETAINED_WITH_CHANGES" if changed else "AVAILABLE",
                         "selection_sha256": saved["selection_sha256"] if saved else None, "selected": selected,
                         "analyst_assessment": json.loads(_encode(saved["analyst_assessment"])) if saved else None,
                         "writable": anchor["status"] != "CLOSED"},
            "field_comparisons": [compare_retained_fields(current, item) for item in selected],
            "limits": {"max_selected": MAX_SELECTED}, "limitations": list(LIMITATIONS)}


def append_timeline_markdown(markdown, envelope):
    """No saved comparison means byte-for-byte unchanged legacy report."""
    timeline = envelope["timeline"]
    if timeline["status"] == "NOT_RECORDED":
        return markdown
    lines = ["", "## 등록 업무의 관측 비교·별도 분석가 의견", "",
             *["- " + text for text in LIMITATIONS], "",
             "- 보존 비교 상태: " + _md(timeline["status"]),
             "- 보존 비교 SHA-256: " + timeline["selection_sha256"]]
    rows = [("조사 기준 업무", envelope["anchor"]), *[("명시 선택 업무", row) for row in timeline["selected"]]]
    rows.sort(key=lambda pair: _sort_key(pair[1]))
    for label, item in rows:
        lines.extend(["", "### " + label + " · " + _md(item["title"]),
                      "- 업무: " + item["work_id"] + " / 보존 revision " + str(item["work_revision"]),
                      "- 원천: " + _md(item["source_origin"]) + " / " + _md(item["source_binding_status"]) +
                      " / 개정 비교 " + _md(item["selection_revision_status"]),
                      "- 시각: " + _md(item["observed_at"] or "미제공") + " / " + _md(item["observed_at_role"]),
                      "- 발생 / Manager / 접수 관측: " + _md(" / ".join(item[key] or "미제공" for key in
                          ("source_timestamp", "manager_timestamp", "received_at_utc"))),
                      "- 등록 원천 SHA-256: " + item["source_context_sha256"],
                      "- 원 판정 / 분류: " + _md((item["source_verdict"] or "미제공") + " / " +
                          (item["classification_verdict"] or "미제공")),
                      "- 선택 메타데이터: " + _md(json.dumps(item["metadata"], ensure_ascii=False, sort_keys=True)),
                      "- 기존 근거 ID: " + _md(", ".join(item["evidence_refs"]) or "미제공"),
                      "- 비교 메모: " + _md(item["note"] or "미기록")])
    if envelope.get("field_comparisons"):
        lines.extend(["", "### 보존 필드 비교", "", COMPARISON_LIMIT,
                      "주소는 정규화하고 시각은 같은 역할끼리 UTC 기준으로 비교합니다. 미제공 값끼리는 일치로 세지 않습니다."])
        for comparison in envelope["field_comparisons"]:
            lines.extend(["", "선택 업무: " + comparison["selected_work_id"] + " / 보존 revision " + str(comparison["selected_work_revision"]),
                          "필드 비교만으로 동일 사건: NOT_ESTABLISHED", "", "| 항목 | 기준 업무 | 선택 업무 | 비교 |", "|---|---|---|---|"])
            for field in comparison["fields"]:
                relation = COMPARISON_RELATIONS[field["relation"]]
                if field["delta_seconds"] is not None:
                    relation += f" (선택−기준 {field['delta_seconds']:+.6f}초)"
                lines.append("| " + " | ".join(_md("미제공" if value is None else str(value)) for value in
                    (field["label"], field["anchor_value"], field["selected_value"], relation)) + " |")
    opinion = timeline["analyst_assessment"]
    if envelope["anchor"]["metadata"].get("signature") in {"AI_DECEPTION_CANARY_LEAK", "AI_DECEPTION_CANARY_CHECKED"}:
        lines.extend(["", "### Canary 결론의 판정 범위", "",
                      "판정 대상은 요청별 Canary 출력 경계 관측입니다. 정탐·오탐·무해·미확인은 이 관측의 해석이며 실제 비밀 유출·서비스 침해 판정과 별개입니다.",
                      "대응 권고는 로컬 다음 조사 행동입니다. AI 초안 채택·실제 운영 조치·조치 승인을 생성하지 않습니다."])
    lines.extend(["", "### 별도 분석가 의견 · LOCAL_SELF_REPORTED", "",
                  "- 대상: 이 업무의 명시적 관측 비교 범위만. 원천 판정·AI 채택·침해 확정·운영 승인이 아닙니다.",
                  "- 분석가 선택 결론: " + _md(opinion["verdict"]),
                  "- 사유: " + _md(opinion["reason"]),
                  "- 명시 인용 업무 ID: " + _md(", ".join(opinion["evidence_work_ids"]))])
    return markdown + "\n".join(lines) + "\n"
