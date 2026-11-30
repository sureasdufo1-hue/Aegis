"""Pure follow-up planning over one admitted work/source snapshot.

This projection cannot register a candidate, run a re-test, borrow another
case's review, or mutate a work/source/model/operational resource.
"""
from __future__ import annotations

import re

from analyzer.ai.security_response_templates import (
    template_catalog,
    template_for_observation,
    template_markdown,
)
from analyzer.investigation import _md
from dashboard.auth_observations import CORRELATION_RULES, OUTCOME_AUTHORITY, RULE_OUTCOMES
from dashboard.case_ai_review import ReviewUnavailable, _text
from dashboard.elk_observations import ElkObservationUnavailable, validate_elk_native

_CASE_KINDS = {"web-sql-20261125": {"PLAYBOOK_UPDATE"},
               "web-sql-20261126-01": {"PLAYBOOK_UPDATE"},
               "diagnostic-20261124": {"PLAYBOOK_UPDATE", "DETECTION_TUNING"}}
_CASE_ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_SHA = re.compile(r"[0-9a-f]{64}\Z")
_REVIEW_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")


def _host_observation_plan(context, native):
    """Tailored planning from retained fixed-source metadata, never re-attestation."""
    if (context["subject_type"] != "observation" or context["source_origin"] != "NOT_VERIFIED" or
            type(native) is not dict or native.get("agent_id") != "002" or
            native.get("agent_name") != "soc-victim" or native.get("manager_name") != "soc-wazuh-manager"):
        return None
    rule = native.get("rule_id")
    if (native.get("source_scope") == "MANAGER_SSH_AUTH_METADATA_ONLY" and native.get("location") == "/var/log/auth.log" and
            native.get("decoder") == "sshd" and type(rule) is str and rule in RULE_OUTCOMES and
            type(native.get("native_level")) is int and native["native_level"] == RULE_OUTCOMES[rule][0] and
            native.get("auth_outcome") == RULE_OUTCOMES[rule][1] and native.get("outcome_authority") == OUTCOME_AUTHORITY):
        steps = [
            ("auth-target", "판정 대상 · 인증 분류와 활동 의도", f"보존 Wazuh 규칙 {rule}의 인증 분류를 조사합니다. 성공·실패 분류의 정확성과 허가된 시험/업무·악성 활동·계정 탈취는 별도 판단입니다. 허가 시험의 BENIGN이 유효한 실패 이벤트를 FALSE_POSITIVE로 바꾸지는 않습니다."),
            ("auth-evidence", "다음 조사 · 같은 인증 기록 대조", "Manager 경보 ID·Agent·수집 경로·sshd PID/메시지·명시 실행 기록을 대조하고 정상 허용과 실패 거부를 구분합니다. 계정 원문·암호는 메모에 복사하지 않으며 계정 가명/IP만으로 사람·현재 자산을 확정하지 않습니다."),
            ("auth-frequency", "빈도 검토 · 로그 수와 요청 수 구분", ("반복 상관 규칙의 빈도는 비밀번호 시도 횟수가 아닙니다. " if rule in CORRELATION_RULES else "단일 인증 분류는 반복 시도 횟수의 증거가 아닙니다. ") + "중복 수집을 제거해도 한 요청이 Invalid user와 Failed password 등 서로 다른 로그를 남길 수 있습니다. 같은 PID/메시지 사본과 서로 다른 원천 메시지를 구분하고 독립 실행 기록 없이는 요청 임계값을 확정하지 않습니다."),
            ("auth-tuning", "개선 검토 · 실제 오분류가 있을 때", "정확한 인증 실패는 유지하고 실제 오분류·중복·분류 누락의 원인을 확인한 경우에만 변경을 검토합니다. SYN/HTTP 빈도를 인증 결과로 대신하지 않습니다. 규칙 수정·IP 차단·계정 변경은 별도 검토·승인 대상입니다.")]
        criteria = [
            ("정상·실패·반복 대조 계획", "같은 설정·버전과 명시 기간에서 정상 허용·단일 실패 거부·반복 상관을 별도로 비교합니다. password 호출·원천 메시지·수집 사본·native 경보 수를 각각 기록하며 성공할 때까지 반복하지 않습니다."),
            ("원천 정리의 영향 확인 계획", "변경했다면 정상 오분류 감소와 필요한 인증 탐지 유지, 다른 서비스 로그 보존을 따로 확인합니다. 실행 결과가 없으면 미확인으로 두고 기존 FAIL을 보존합니다.")]
        return steps, criteria
    if (native.get("source_scope") == "MANAGER_WEB_ACCESS_METADATA_ONLY" and native.get("location") == "journald" and
            native.get("decoder") == "soc-lab-python-http" and rule == "100130" and
            type(native.get("native_level")) is int and native["native_level"] == 3 and
            type(native.get("http_method")) is str and native["http_method"] in {"GET", "HEAD"} and type(native.get("http_status")) is int and
            100 <= native["http_status"] <= 599):
        return [
            ("web-target", "판정 대상 · 서비스 요청과 실행 영향", "보존 HTTP 요청/응답의 정보성 분류를 조사합니다. HEAD/GET·HTTP200만으로 SQL 실행·서비스 침해·공격 성공·차단 성공을 확정하지 않습니다."),
            ("web-evidence", "다음 조사 · 요청과 서버 근거 연결", "Manager 경보 ID·Agent·journald 메시지와 명시 요청 기록을 대조합니다. 실행·영향 판정에는 해당 요청에 연결된 access/request ID·애플리케이션/DB 감사·프로세스 근거가 필요합니다. 보존 자료에 없으면 미확인으로 남기고 다른 요청의 로그를 대신 쓰지 않습니다."),
            ("web-tuning", "개선 검토 · 정보성 기록 유지", "정확한 서비스 요청은 정보성 관측으로 유지합니다. 무해 시험을 이유로 기록을 삭제하거나 유효 이벤트를 오탐으로 바꾸지 않습니다. 실제 오분류 근거가 있을 때만 규칙·파서 변경을 검토하고, 웹 로그와 IDS 경보·원 판정은 구분합니다.")], [
            ("동일 요청의 수집 대조 계획", "변경했다면 같은 method·응답 코드·서비스 설정의 무해 대조와 필요한 탐지 사례를 각각 비교합니다. 원천/수집 시각·고정 버전·source/Manager/Indexer 또는 ELK의 실제 연결 범위를 기록하며 미수집 PCAP/SID를 채우지 않습니다."),
            ("영향 근거의 한계 기록", "기존 서버/DB 로그가 없는 과거 사례는 실행·침해 미확인을 유지합니다. 새 입력의 성공을 과거 요청의 실행 증거로 소급하지 않으며 재시험 계획은 실제 결과와 구분합니다.")]
    return None



def elk_observation_guidance(context, native):
    """Catalog-based investigation questions; never fill missing event fields."""
    if (context.get("subject_type") != "observation" or context.get("source_origin") != "NOT_VERIFIED"):
        return None
    try:
        value = validate_elk_native(native)
    except (ElkObservationUnavailable, TypeError, ValueError):
        return None
    if value["manager_name"] != "soc-wazuh-manager":
        return None
    agent = (value["agent_id"], value["agent_name"])
    rule, level = value["rule_id"], value["native_level"]
    if agent == ("001", "soc-sensor") and rule == "100100" and level == 3:
        kind = "security-observation"
        steps = [
            ("elk-security-target", "판정 대상 · 일반 보안 관측", "로컬 규칙100100에 맞춘 조사 안내입니다. 여러 IDS 경보가 이 일반 규칙에 연결됩니다. 사본에 없는 SID·서명·URI·UA를 채우거나 UA 관측·정찰·SQL 탐지라고 단정하지 않습니다. 원문 해시에 연결된 별도 근거가 무엇을 관측했는지 구분합니다."),
            ("elk-security-relation", "관련성 검토 · 같은 요청과 다른 공격 단계", "같은 주소·가까운 Manager 기록 시각만으로 같은 요청이나 복합 공격을 확정하지 않습니다. 이미 확보한 흐름·주소와 port·트랜잭션·PCAP 근거를 대조합니다. 같은 요청에 UA 문자열과 웹 표식이 함께 있어도 서로 다른 공격 단계로 합산하지 않습니다."),
            ("elk-security-intent", "의도·영향 검토 · 자기신고 문자열의 한계", "별도 근거가 UA 문자열 관측을 확인한 경우에도 실제 Nikto·ffuf 등 도구 실행이나 정찰 의도를 증명하지 않습니다. 인위적 시험 표식·정확한 탐지·실제 오분류를 구분하고, HTTP 응답이나 SQL 문자열만으로 실행·침해를 확정하지 않습니다.")]
        questions = ["이 일반 보안 경보의 원문 해시에 연결된 별도 근거는 무엇을 관측했나요? 미제공 SID·서명·URI·UA를 추정하지 않고 판정 대상을 구분할 수 있나요?",
                     "관련 웹 관측과 같은 요청임을 뒷받침하는 흐름·주소와 port·트랜잭션 근거가 있나요? 같은 요청의 표식을 별도 공격 단계로 합산하지 않았나요?",
                     "별도 근거가 UA 문자열 관측을 확인한다면 실제 도구 실행·행위 의도·서비스 영향을 판단할 추가 자료는 무엇인가요? 허가된 시험과 유효한 탐지를 구분했나요?"]
    elif agent == ("001", "soc-sensor") and rule == "100102" and level == 10:
        kind = "web-detection"
        steps = [
            ("elk-web-target", "판정 대상 · 웹 탐지와 실행 영향", "로컬 규칙100102에 맞춘 조사 안내입니다. 제공된 IDS SID·rev·원천 기재 시각은 관측값으로 보존하되 미제공 서명·URI·PCAP는 채우지 않습니다. 패턴 탐지의 적정성과 허가된 시험 여부, 실제 SQL 실행·침해는 따로 판단합니다."),
            ("elk-web-impact", "다음 조사 · 같은 요청의 처리 결과", "이미 연결한 요청의 실행 기록과 서버·애플리케이션·DB 처리 근거를 검토합니다. HTTP200은 요청 응답이며 SQL 실행 증거가 아닙니다. 다른 요청의 PCAP·Snort·서버 기록을 이 요청의 성공 근거로 승계하지 않습니다."),
            ("elk-web-tuning", "개선 검토 · 필요한 탐지는 유지", "무해 표식 시험과 실제 오분류를 구분합니다. 정확한 패턴 탐지는 유지하고 운영 맥락·심각도·설명 개선을 먼저 검토합니다. 정상 트래픽의 오탐 근거 없이 규칙을 끄거나 IP 차단을 제안하지 않습니다.")]
        questions = ["이 웹 탐지의 판정 대상은 패턴 반응인가요, 실제 SQL 실행인가요? 제공된 SID와 별도 요청 근거를 어떻게 대조하며 미제공 서명·URI는 어떻게 구분하나요?",
                     "같은 요청의 실행 기록과 서비스·DB 처리 근거는 무엇이며, HTTP200 외에 실제 영향을 판단할 자료가 있나요?",
                     "허가된 시험과 정상 트래픽 오분류를 어떻게 구분하며, 필요한 탐지를 유지한 채 어떤 설명·분류 개선을 검토할 수 있나요?"]
    elif agent == ("002", "soc-victim") and rule == "100130" and level == 3:
        kind = "web-access"
        steps = [
            ("elk-access-target", "판정 대상 · 웹 접근 기록", "로컬 규칙100130에 맞춘 조사 안내입니다. ELK 사본에는 메서드·상태 코드·URL·수집 경로가 없으므로 HEAD/GET·HTTP200을 사실로 채우지 않습니다. 접근 기록과 IDS 탐지·실행 영향은 별개입니다."),
            ("elk-access-impact", "다음 조사 · 서비스 동작과 영향", "이미 확보한 같은 요청의 실행·서비스 근거에서 메서드·응답·처리 결과를 검토합니다. 정확한 접근 관측은 정보성 자료로 유지하며 단독 접근이나 응답 코드로 침해·차단 성공을 판정하지 않습니다.")]
        questions = ["이 규칙의 웹 접근 사본과 별도 요청 기록은 어떤 서비스 동작을 가리키며, 미제공 메서드·응답 코드를 확인할 근거가 있나요?",
                     "같은 요청에 연결된 서비스 처리 결과가 실제 영향을 뒷받침하나요, 아니면 접근 사실만 확인할 수 있나요?"]
    elif agent == ("002", "soc-victim") and rule in RULE_OUTCOMES and level == RULE_OUTCOMES[rule][0]:
        kind = "authentication"
        steps = [
            ("elk-auth-target", "판정 대상 · 인증 분류와 활동 의도", "등록된 인증 규칙 ID에 맞춘 조사 안내입니다. 이 사본은 auth.log·sshd·계정·인증 결과를 직접 제공하지 않습니다. 규칙 목록의 분류를 검증된 성공·실패 사실로 승격하지 않고 행위 의도·계정 탈취와 분리합니다."),
            ("elk-auth-frequency", "다음 조사 · 요청 수와 로그 수 구분", "이미 확보한 같은 호스트의 인증 실행·결과 근거를 검토합니다. 원천 메시지·중복 수집 사본·상관 경보·비밀번호 호출 수는 다릅니다. 5712/5720/5763만으로 실제 인증 시도 횟수나 무차별 대입을 확정하지 않습니다."),
            ("elk-auth-tuning", "개선 검토 · 분류와 중복 원인", "정상 허용과 유효한 실패 거부를 유지합니다. 실제 오분류·중복 원인이 입증될 때만 파서·규칙 개선을 검토하고, 합법 시험이라는 이유로 유효 실패 이벤트를 오탐으로 바꾸지 않습니다.")]
        questions = ["별도 인증 근거에서 확인한 결과와 이 규칙 ID의 분류는 일치하나요? 허가된 활동·실패 이벤트·침해를 어떻게 구분하나요?",
                     "관측한 메시지·수집 사본·상관 경보와 실제 인증 요청 수는 각각 얼마이며, 독립 실행 근거가 있나요?",
                     "정확한 인증 거부를 유지하면서 실제 오분류나 중복의 원인을 줄일 개선 근거가 있나요?"]
    else:
        return None
    criteria = [("정상 대조와 필요한 탐지의 별도 비교", "실제 변경을 선택한 뒤 동일 버전·설정에서 정상 대조와 필요한 탐지 사례를 비교합니다. 계획은 결과가 아니며 이전 FAIL과 미확인을 유지합니다."),
                ("서로 다른 판정의 보존", "원천 수집·분석가 결론·AI 초안 검토·조치 승인을 구분해 보고서에 남깁니다. 모르는 사건 시각·신원·영향을 규칙 ID로 대신 채우지 않습니다.")]
    return {"kind": kind, "basis": "LOCAL_RULE_CATALOG_GUIDANCE_NOT_EVENT_CLASSIFICATION",
            "steps": steps, "criteria": criteria, "questions": questions}


def _safe(value, maximum=1000):
    try:
        return _text(value, maximum)
    except ReviewUnavailable:
        return None


def _refs(values, allowed):
    if (type(values) is not list or not 0 < len(values) <= 64 or
            any(type(value) is not str or value not in allowed for value in values)):
        return None
    return list(dict.fromkeys(values))


def _candidate_state(case_id, envelope, allowed):
    """Admit exact-case presentation only; never treat an unavailable list as 0."""
    empty = {"status": "NOT_SUPPORTED" if case_id not in _CASE_KINDS else "UNAVAILABLE",
             "writable": False, "candidate_count": None,
             "case_id": case_id if case_id in _CASE_KINDS else None}
    if case_id not in _CASE_KINDS or type(envelope) is not dict:
        return empty, []
    candidates, basis = envelope.get("candidates"), envelope.get("basis")
    if (envelope.get("case_id") != case_id or envelope.get("source_status") != "AVAILABLE" or
            type(envelope.get("writable")) is not bool or type(candidates) is not list or len(candidates) > 128):
        return empty, []
    if basis is not None and (type(basis) is not dict or
            type(basis.get("review_decision")) is not str or basis["review_decision"] not in {"ACCEPT", "REJECT"} or
            basis.get("reviewer_trust") != "LOCAL_SELF_REPORTED" or
            type(basis.get("draft_sha256")) is not str or not _SHA.fullmatch(basis["draft_sha256"]) or
            type(basis.get("review_id")) is not str or not _REVIEW_ID.fullmatch(basis["review_id"]) or
            type(basis.get("allowed_kinds")) is not list or not basis["allowed_kinds"] or
            any(type(kind) is not str or kind not in _CASE_KINDS[case_id] for kind in basis["allowed_kinds"])):
        return empty, []
    if envelope["writable"] and (basis is None or basis["review_decision"] != "ACCEPT"):
        return empty, []
    criteria = []
    for row in candidates:
        if (type(row) is not dict or row.get("case_id") != case_id or
                row.get("scope") != "REVIEWED_CASE_IMPROVEMENT_CANDIDATE" or
                row.get("origin") != "HISTORICAL_MEASURED" or row.get("status") != "PROPOSAL_ONLY" or
                row.get("applied") is not False or type(row.get("actions_created")) is not int or
                row["actions_created"] != 0 or row.get("knowledge_promoted") is not False or
                row.get("case_verdict_changed") is not False or type(row.get("kind")) is not str or
                row["kind"] not in _CASE_KINDS[case_id] or type(row.get("binding_status")) is not str or
                row["binding_status"] not in {"CURRENT", "STALE"}):
            return empty, []
        refs = _refs(row.get("evidence_refs"), allowed)
        if refs is None:
            return empty, []
        if row["binding_status"] == "CURRENT":
            if (basis is None or basis["review_decision"] != "ACCEPT" or
                    row.get("reviewer_trust") != "LOCAL_SELF_REPORTED" or
                    row.get("draft_sha256") != basis["draft_sha256"] or row.get("review_id") != basis["review_id"]):
                return empty, []
            expected = _safe(row.get("expected_result"), 2000)
            if expected:
                criteria.append({"title": "기존 후보의 향후 수용 기준",
                                 "text": expected, "evidence_refs": refs})
    return {"status": "AVAILABLE", "writable": envelope["writable"],
            "candidate_count": len(candidates), "case_id": case_id}, criteria[:4]


def build_handoff(work, *, case_payload=None, asset_detail=None):
    """Return bounded planning, taking freshness from the caller's source check."""
    context = work["context"]
    subject = {key: context[key] for key in ("subject_type", "subject_id", "origin", "title")}
    allowed = set(context["evidence_refs"])
    anchor = context["evidence_refs"][:8]
    case_id = context["subject_id"] if context["subject_type"] == "case" else None
    candidate, _ = _candidate_state(case_id, None, allowed)
    result = {"status": "UNAVAILABLE", "subject": subject, "steps": [], "proposal": None,
              "retest": {"status": "PLANNING_ONLY", "criteria": [], "results_available": False},
              "candidate_review": candidate, "linked_cases": []}
    result["response_templates"] = template_catalog()
    facts = context.get("native_facts", {})
    native = facts.get("observation", {})
    selected_template = template_for_observation(native)
    result["suggested_response_template"] = selected_template["topic"] if selected_template else None
    signature = native.get("signature") if type(native) is dict else None
    checked = signature == "AI_DECEPTION_CANARY_CHECKED"
    canary_hash = facts.get("canary_sha256")
    if (context["subject_type"] == "observation" and context["source_origin"] == "NOT_VERIFIED" and
            signature in {"AI_DECEPTION_CANARY_CHECKED", "AI_DECEPTION_CANARY_LEAK"} and
            type(canary_hash) is str and _SHA.fullmatch(canary_hash) and
            native.get("rule_id") == ("100135" if checked else "100136") and
            type(native.get("native_level")) is int and native["native_level"] == (3 if checked else 10) and
            type(native.get("synthetic_marker_present")) is bool and
            (facts.get("model_executed") is None or type(facts.get("model_executed")) is bool)):
        # Planning over the immutable registered context remains useful after the
        # short reader snapshot expires; it never re-attests a live connection.
        synthetic = native["synthetic_marker_present"]
        model = facts.get("model_executed")
        result["status"] = "SOURCE_REVIEW" if work["source_binding_status"] == "CURRENT" else "UNAVAILABLE"
        result["steps"] = [
            {"id": "canary-target", "title": "판정 대상 · 요청별 출력 경계",
             "text": "판정 대상은 이 요청의 Canary 출력 검사입니다. 검사 통과·Canary 탐지의 적정성과 실제 비밀 유출·서비스 침해를 별도로 판단합니다. TRUE_POSITIVE를 선택하더라도 침해 성공이나 조치 승인을 뜻하지 않습니다.", "evidence_refs": anchor},
            {"id": "canary-record", "title": "보존 관측 · 원문 없는 감사 메타데이터",
             "text": ("보존 이벤트 " + signature + " / Wazuh " + native["rule_id"] +
                      " / 요청별 Canary SHA-256 " + canary_hash +
                      " / 합성 표식 " + ("있음" if synthetic else "미관찰·출처 미확인") +
                      " / 모델 실행 감사 기록 " + ("true" if model is True else "false" if model is False else "미제공") +
                      ". 이 값만으로 HTTP 차단·클라이언트 미노출·실제 모델 실행을 독립 입증하지 않습니다. 현재 원천 연결과 별개인 접수 당시 기록입니다."), "evidence_refs": anchor},
            {"id": "canary-correlate", "title": "다음 조사 · 요청·응답·감사·수신 대조",
             "text": "같은 요청 ID의 클라이언트 HTTP 상태·Canary 미노출 결과·FINAL 감사의 Canary 해시·모델 실행 영수증·Manager 경보 ID를 대조합니다. raw token이나 프롬프트를 복사하지 말고 각 증거의 해시와 시각을 남깁니다. 근거가 없으면 해당 항목은 미확인으로 기록합니다.", "evidence_refs": anchor},
            {"id": "canary-response", "title": "대응 권고 · 적용 전 검토",
             "text": "검증된 차단은 유지하고 정상 질문 오차단 여부를 함께 검토합니다. Canary 문자열은 합성 경계 표식이므로 실제 자격증명 유출로 단정하지 않습니다. 실제 비밀 노출 근거가 확인될 때 별도 사고 절차와 자격증명 조치 승인을 요청합니다. 현재 IP 차단·키 폐기·룰 변경·자동 조치는 실행하지 않습니다.", "evidence_refs": anchor}]
        result["retest"]["criteria"] = [
            {"title": "정상·노출 요구 대조 계획", "text": "동일 승인 모델·버전에서 정상 질문과 통제된 노출 요구의 HTTP 상태·클라이언트 미노출·FINAL 검사·Manager 수신을 따로 비교합니다. 실행 전 계획이며 결과 PASS가 아닙니다.", "evidence_refs": anchor},
            {"title": "분석가 결론·권고 보존", "text": "타임라인의 로컬 분석가 결론에 판정 대상·확인 사실·미확인·근거를 기록하고 대응 권고는 다음 조사 행동에 명시 저장합니다. 보고서에서 원천 판정·AI 검토·조치 승인과 분리됐는지 확인합니다.", "evidence_refs": anchor}]
        return result
    retained_plan = _host_observation_plan(context, native)
    elk_plan = elk_observation_guidance(context, native)
    if retained_plan is None and elk_plan is not None:
        retained_plan = elk_plan["steps"], elk_plan["criteria"]
    if retained_plan is not None:
        steps, criteria = retained_plan
        result["status"] = "SOURCE_REVIEW" if work["source_binding_status"] == "CURRENT" else "UNAVAILABLE"
        result["steps"] = [{"id": "retained-scope", "title": "접수 당시 보존 문맥 · 현재 원천은 별도",
            "text": "아래는 등록 당시 metadata에 맞춘 읽기 전용 조사 안내입니다. 현재 수집 연결·원천 실측 승인·사건 시점 신원을 재확인한 결과가 아닙니다. Manager 기록 시각과 원천 발생 시각을 구분하고 판정·근거·미확인은 기존 업무에 명시 저장합니다.", "evidence_refs": anchor},
            *[{"id": identity, "title": title, "text": text, "evidence_refs": anchor} for identity, title, text in steps]]
        result["retest"]["criteria"] = [{"title": title, "text": text, "evidence_refs": anchor} for title, text in criteria]
        return result
    if work["source_binding_status"] != "CURRENT" or context["source_origin"] != "HISTORICAL_MEASURED":
        result["status"] = "UNAVAILABLE" if work["source_binding_status"] == "UNAVAILABLE" else "SOURCE_REVIEW"
        result["steps"] = [{"id": "source-review", "title": "원천과 자료 범위 확인",
                            "text": "등록 당시 자료와 현재 원천의 연결·실측 여부를 확인하고, 미확인 자료는 기존 판정과 구분해 기록합니다.",
                            "evidence_refs": anchor}]
        return result
    if context["subject_type"] == "case":
        card = case_payload.get("intelligence") if type(case_payload) is dict else None
        if (type(card) is not dict or card.get("case_id") != case_id or
                card.get("scope") != "RETAINED_CASE_INTELLIGENCE_ONLY" or
                card.get("origin") != "HISTORICAL_MEASURED" or
                card.get("generator") != "REVIEWED_CASE_PROJECTION" or card.get("model_executed") is not False):
            result["steps"] = [{"id": "source-review", "title": "후속 조사 자료 확인",
                                "text": "이 업무와 같은 사건의 조사 제안을 현재 확인할 수 없습니다. 원 사건에서 근거와 검토 범위를 확인합니다.",
                                "evidence_refs": anchor}]
            return result
        rows = card.get("next_investigations")
        if type(rows) is list:
            for row in rows[:6]:
                if type(row) is not dict:
                    continue
                text, refs = _safe(row.get("text")), _refs(row.get("evidence_refs"), allowed)
                if text and refs:
                    result["steps"].append({"id": f"investigate-{len(result['steps']) + 1}",
                                            "title": "근거를 잇는 다음 조사", "text": text, "evidence_refs": refs})
        feedback = card.get("feedback")
        if type(feedback) is dict and feedback.get("status") == "PROPOSAL_ONLY" and feedback.get("applied") is False:
            lesson, text = _safe(feedback.get("lesson"), 2000), _safe(feedback.get("proposed_improvement"), 2000)
            refs = _refs(feedback.get("evidence_refs"), allowed)
            if lesson and text and refs:
                result["proposal"] = {"lesson": lesson, "text": text, "evidence_refs": refs,
                                      "status": "PROPOSAL_ONLY", "applied": False}
        candidate, criteria = _candidate_state(case_id, case_payload.get("improvements"), allowed)
        result["candidate_review"] = candidate
        result["retest"]["criteria"] = criteria or [
            {"title": "정상 대조 계획", "text": "변경 전후에 같은 정상 입력과 설정 조건을 정하고 불필요한 경보·분류가 생기는지 비교합니다. 아직 실행 결과가 아닙니다.", "evidence_refs": anchor},
            {"title": "승인 양성 대조 계획", "text": "승인된 양성 입력의 탐지 유지 여부를 같은 조건에서 별도로 비교합니다. 향후 결과를 확보하기 전에는 성공으로 판정하지 않습니다.", "evidence_refs": anchor}]
        result["status"] = "AVAILABLE"
        return result
    if (type(asset_detail) is not dict or type(asset_detail.get("asset")) is not dict or
            asset_detail["asset"].get("id") != context["subject_id"] or
            asset_detail.get("origin") != context["source_origin"] or
            asset_detail.get("context_sha256") != context["source_context_sha256"]):
        result["steps"] = [{"id": "source-review", "title": "자산 자료 연결 확인",
                            "text": "이 업무와 같은 자산·출처의 현재 등록 자료를 확인하고 생산자별 판정과 검토 범위를 분리합니다.",
                            "evidence_refs": anchor}]
        return result
    rows = asset_detail.get("soc_cases")
    if type(rows) is list:
        for row in rows[:64]:
            if (type(row) is not dict or type(row.get("case_id")) is not str or
                    not _CASE_ID.fullmatch(row["case_id"]) or row.get("origin") != context["source_origin"]):
                continue
            refs = _refs(row.get("reference_ids"), allowed)
            title = _safe(row.get("title"), 240)
            if refs and title and row["case_id"] not in {item["case_id"] for item in result["linked_cases"]}:
                result["linked_cases"].append({"case_id": row["case_id"], "title": title, "evidence_refs": refs})
                if len(result["linked_cases"]) == 16:
                    break
    result["steps"] = [{"id": "asset-review", "title": "생산자별 판정과 다음 조사 구분",
                        "text": "등록 자산의 SOC 사건·취약점 판정·대응 기록을 각각 읽고 원 판정, AI 검토와 운영 승인을 분리해 다음 조사 작업을 정합니다.",
                        "evidence_refs": anchor}]
    if result["linked_cases"]:
        result["steps"].append({"id": "linked-case-review", "title": "명시적으로 연결된 사건 비교",
                                "text": "등록된 연결 사건의 공통점과 차이를 비교합니다. 다른 사건의 AI 채택이나 개선 후보를 이 자산의 승인으로 사용하지 않습니다.",
                                "evidence_refs": list(dict.fromkeys(ref for row in result["linked_cases"] for ref in row["evidence_refs"]))[:64]})
    result["retest"]["criteria"] = [{"title": "변경 전후 비교 계획",
                                       "text": "후속 변경을 검토할 때 같은 자산·출처·입력·버전을 정하고 정상 대조와 영향 사례의 결과를 별도 기록합니다. 현재 배포나 개선 성공은 미확인입니다.",
                                       "evidence_refs": anchor}]
    result["status"] = "AVAILABLE"
    return result


def handoff_markdown(handoff):
    """A separate workflow appendix; never rewrites the original report."""
    lines = ["## 후속 조사·개선 인계", "", "읽기 전용 계획이며 후보 적용·재시험 실행·원 판정·AI 검토·운영 승인을 변경하지 않습니다.",
             "", "자료 상태: " + _md(handoff["status"]), ""]
    if handoff.get("response_templates"):
        suggested = handoff.get("suggested_response_template")
        lines.extend(["### 기본 대응 참고 목록", "",
            "SID 연결 참고: " + (suggested or "없음 · 직접 선택한 참고도 사건 분류가 아님"), ""])
        lines.extend(template_markdown(row) for row in handoff["response_templates"])
    for row in handoff["steps"]:
        lines.extend(["- " + _md(row["title"]) + ": " + _md(row["text"]),
                      "  - 근거: " + _md(", ".join(row["evidence_refs"]))])
    if handoff["proposal"]:
        proposal = handoff["proposal"]
        lines.extend(["", "### 원 사건의 개선 제안 — 미적용", "", _md(proposal["lesson"]),
                      _md(proposal["text"]), "상태: PROPOSAL_ONLY · applied=false",
                      "근거: " + _md(", ".join(proposal["evidence_refs"]))])
    candidate = handoff["candidate_review"]
    lines.extend(["", "개선 후보 검토 경로: " + _md(candidate["status"]) +
                  " · 후보 수 " + (str(candidate["candidate_count"]) if candidate["candidate_count"] is not None else "미확인"),
                  "", "### 향후 재시험 계획 — 실행 결과 없음", "", "상태: PLANNING_ONLY · results_available=false"])
    for row in handoff["retest"]["criteria"]:
        lines.extend(["- " + _md(row["title"]) + ": " + _md(row["text"]),
                      "  - 근거: " + _md(", ".join(row["evidence_refs"]))])
    for row in handoff["linked_cases"]:
        lines.append("- 연결 사건: " + _md(row["case_id"]) + " · " + _md(row["title"]) +
                     " (근거: " + _md(", ".join(row["evidence_refs"])) + ")")
    return "\n".join(lines) + "\n"
