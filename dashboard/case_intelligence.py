"""Presentation over caller-revalidated retained cases; no evidence resolver.

No filesystem, model, tool, registry, action or runtime-gate operation occurs.
The caller must resolve/revalidate the existing case before this projection.
"""
from __future__ import annotations

import re
from typing import Any

from analyzer.investigation import _md

SCOPE = "RETAINED_CASE_INTELLIGENCE_ONLY"
_CASE_ID = re.compile(r"[a-z][a-z0-9-]{0,79}\Z")
_VERDICTS = {"TRUE_POSITIVE", "FALSE_POSITIVE", "BENIGN", "UNRESOLVED"}
_SQL_PATTERN_SIDS = {9010001, 9100010}


def build_case_intelligence(detail: dict) -> dict | None:
    """Explain existing selected facts; never creates an analyst/model decision."""
    if not isinstance(detail, dict) or not isinstance(detail.get("case"), dict):
        return None
    case = detail["case"]
    if (not isinstance(case.get("id"), str) or not _CASE_ID.fullmatch(case["id"]) or
            case.get("origin") != "HISTORICAL_MEASURED" or
            type(case.get("verdict")) is not str or case["verdict"] not in _VERDICTS or
            not isinstance(case.get("evidence_id"), str) or not case["evidence_id"] or
            not isinstance(case.get("reasoning"), str) or not case["reasoning"]):
        return None
    alerts, evidence = detail.get("alerts", []), detail.get("evidence", [])
    if not isinstance(alerts, list) or not isinstance(evidence, list):
        return None
    alerts = [row for row in alerts if isinstance(row, dict) and row.get("case_id") == case["id"]]
    evidence = [row for row in evidence if isinstance(row, dict)]
    alert_ids = [row["id"] for row in alerts if isinstance(row.get("id"), str) and row["id"]]
    if not alerts or not alert_ids:
        return None
    if any(type(row.get("engine")) is not str or not 0 < len(row["engine"]) <= 64 or
           type(row.get("protocol")) is not str or not 0 < len(row["protocol"]) <= 32 or
           type(row.get("sid")) is not int or not 0 < row["sid"] <= 4294967295 or
           type(row.get("rev")) is not int or not 0 < row["rev"] <= 4294967295 or
           ("origin" in row and row["origin"] != "HISTORICAL_MEASURED") for row in alerts):
        return None
    asset_ids = [row["id"] for row in evidence if isinstance(row.get("id"), str) and row["id"]]
    allowed = {case["evidence_id"], *alert_ids, *asset_ids}

    def item(text: str, ids: list[str] | None = None) -> dict:
        refs = list(dict.fromkeys(value for value in (ids or [case["evidence_id"]]) if value in allowed))[:32]
        return {"text": text, "evidence_refs": refs or [case["evidence_id"]]}

    facts = [item(f"이 보존 사례에 결속된 선택 경보는 {len(alerts)}개입니다. 관측창 전체의 분모는 아닙니다.")]
    if isinstance(case.get("observed_at"), str):
        facts.append(item("사례의 원천 관측 시각은 " + case["observed_at"] + "입니다."))
    for alert in alerts[:3]:
        refs = [case["evidence_id"], alert["id"]] if alert.get("id") in allowed else [case["evidence_id"]]
        fields = [str(alert[key]) for key in ("engine", "protocol") if alert.get(key) is not None]
        if alert.get("sid") is not None:
            fields.append("SID " + str(alert["sid"]))
        if alert.get("rev") is not None:
            fields.append("rev " + str(alert["rev"]))
        if fields:
            facts.append(item("선택 경보의 기록: " + " · ".join(fields) + ".", refs))
        if isinstance(alert.get("raw_event_ref"), str):
            facts.append(item("이 경보의 원문 참조는 " + alert["raw_event_ref"] + "입니다.", refs))
        siem = alert.get("siem")
        if isinstance(siem, dict) and isinstance(siem.get("document_id"), str):
            facts.append(item("연결된 SIEM 문서 ID는 " + siem["document_id"] + "입니다.", refs))
    for artifact in evidence[:2]:
        if (artifact.get("kind") == "PCAP" and artifact.get("id") in allowed and
                isinstance(artifact.get("bytes"), int) and isinstance(artifact.get("sha256"), str)):
            facts.append(item(f"보존 PCAP은 {artifact['bytes']}B이며 SHA-256은 {artifact['sha256']}입니다.",
                              [case["evidence_id"], artifact["id"]]))
    packet = detail.get("packet_context")
    if isinstance(packet, dict) and isinstance(packet.get("alert_packet"), dict):
        attachment = packet["alert_packet"]
        if all(type(attachment.get(key)) is int for key in ("bytes", "tcp_flags", "payload_bytes")):
            text = (f"EVE 첨부 프레임은 {attachment['bytes']}B, TCP flags 0x{attachment['tcp_flags']:02x}, "
                    f"payload {attachment['payload_bytes']}B입니다.")
            if attachment["tcp_flags"] == 16 and attachment["payload_bytes"] == 0:
                text += " payload 없는 ACK이며 HTTP 요청 전체가 아닙니다."
            facts.append(item(text, [case["evidence_id"], *asset_ids]))

    # Match observed protocol/rule context rather than a particular case name.
    # The caller remains the sole source-admission authority. This projection
    # neither registers a new case nor extends the separate AI review allowlist.
    diagnostic = (case.get("verdict") == "BENIGN" and
                  case.get("classification_verdict") == "FALSE_POSITIVE" and
                  all(row.get("protocol") == "ICMP" and row.get("sid") == 9000020
                      and row.get("engine") == "Suricata" for row in alerts))
    web = any(row.get("protocol") == "TCP" and row.get("sid") in _SQL_PATTERN_SIDS and
              row.get("engine") in {"Suricata", "Snort"} for row in alerts)
    if diagnostic:
        hypotheses = [item("당시 분류 조건이 정상 진단과 정찰 신호를 충분히 구분하지 못했을 가능성이 있습니다. 정확한 조건은 당시 규칙과 추가 대조해야 합니다.")]
        unknowns = ["현재 배포된 분류 규칙과 서비스 상태는 이 보존 사례만으로 확인되지 않습니다.",
                    "튜닝 적용 여부와 전후 개선 효과는 이 카드에서 새로 검증하지 않았습니다."]
        next_steps = [item("선택 경보의 SID/rev·프로토콜과 당시 Wazuh 분류를 읽기 전용으로 대조합니다.",
                           [case["evidence_id"], *alert_ids]),
                      item("연결된 PCAP의 ICMP 진단과 방향을 확인하고 패킷 판정과 분류 판정을 구분합니다.",
                           [case["evidence_id"], *asset_ids])]
        lesson = "트래픽 자체의 판정과 SIEM 분류의 판정을 별도로 보존해야 합니다."
        improvement = "정상 진단의 정보 탐지는 유지하면서 정찰 분류 조건을 분리하는 개선안을 검토합니다. 적용·재시험은 별도 작업입니다."
    elif web:
        hypotheses = [item("웹 표식과 탐지 규칙의 패턴 조건이 일치했을 가능성을 검토할 수 있습니다. SQL 실행이나 침해 성공은 이 가설에서 도출하지 않습니다.")]
        unknowns = ["실제 SQL 실행·서비스 침해·데이터 유출은 이 자료만으로 확인되지 않습니다.",
                    "공식 ATT&CK 행위 매핑·실행된 대응 효과·튜닝 개선은 미확인입니다."]
        next_steps = [item("연결된 PCAP에서 EVE 첨부 ACK와 HTTP 요청 프레임을 구분해 URI·응답을 대조합니다.",
                           [case["evidence_id"], *asset_ids]),
                      item("선택 원 EVE와 같은 SIEM 문서의 시각·SID/rev·flow 연결을 읽기 전용으로 확인합니다.",
                           [case["evidence_id"], *alert_ids])]
        lesson = "표식의 유효한 탐지와 악성 침해 성공을 구분하고 기존 분석가 판정을 그대로 보존해야 합니다."
        improvement = "보고서와 화면에서 ACK 첨부·HTTP 요청·기존 판정을 나누어 설명하고 정상/표식 대조를 유지하는 개선안을 검토합니다."
    else:
        hypotheses = [item("기록된 프로토콜·탐지 규칙 조건과 관측 행동의 관계를 검토할 수 있습니다. 서명만으로 악성 의도나 침해 성공을 확정하지 않습니다.")]
        unknowns = ["이 선택 자료만으로 다른 자산의 영향이나 전체 관측 구간의 활동을 확인할 수 없습니다.",
                    "공식 ATT&CK 행위 매핑·실행된 대응 효과·튜닝 개선은 미확인입니다."]
        next_steps = [item("같은 출발지·대상 자산·탐지 행동의 보존 사건을 시간순으로 비교합니다.",
                           [case["evidence_id"], *alert_ids]),
                      item("선택 경보의 프로토콜·SID/rev와 연결된 패킷 근거를 대조하고 기존 판정 사유를 확인합니다.",
                           [case["evidence_id"], *asset_ids])]
        lesson = "같은 주소나 서명이 반복돼도 동일 공격으로 단정하지 않고 관측 사실과 기존 판정을 나누어 읽어야 합니다."
        improvement = "관련 사건의 공통점·차이와 조사에 필요한 미확인 자료를 플레이북 검토 항목으로 정리합니다."
    return {"case_id": case["id"], "scope": SCOPE, "origin": "HISTORICAL_MEASURED",
        "generator": "REVIEWED_CASE_PROJECTION", "model_executed": False,
        "facts": facts[:16], "hypotheses": hypotheses, "unknowns": unknowns,
        "next_investigations": next_steps,
        "review": {key: case.get(key) for key in
                   ("verdict", "classification_verdict", "reasoning", "analyst", "decision_basis")},
        "feedback": {"lesson": lesson, "proposed_improvement": improvement, "status": "PROPOSAL_ONLY",
                     "applied": False, "evidence_refs": [case["evidence_id"]]},
        "limitations": ["기존 검증을 통과한 보존 사례의 투영이며 모델을 실행한 결과가 아닙니다.",
                        "가설·추가 조사·개선은 제안이며 기존 판정·현재 운영 상태·gate를 변경하지 않습니다.",
                        "원문·payload·자격 증명은 포함하지 않으며 현재 수집이나 전체 성능을 주장하지 않습니다."]}


def append_intelligence_markdown(markdown: str, card: dict[str, Any] | None) -> str:
    """Append the same card with the existing report escaping; no regeneration."""
    if card is None:
        return markdown
    lines = [markdown.rstrip(), "", "## 보존 사례 인텔리전스", "",
             "생성: REVIEWED_CASE_PROJECTION · 모델 실행 없음 · 보존된 선택 사례만", ""]
    for key, label in (("facts", "관측 사실"), ("hypotheses", "가설 후보"),
                       ("next_investigations", "읽기 전용 다음 조사")):
        lines.extend(["### " + label, ""])
        for row in card[key]:
            lines.append("- " + _md(row["text"]) + " (근거: " + _md(", ".join(row["evidence_refs"])) + ")")
        lines.append("")
    lines.extend(["### 미확인", ""])
    lines.extend("- " + _md(text) for text in card["unknowns"])
    lines.extend(["", "### 기존 검토 판정", ""])
    for key, label in (("verdict", "판정"), ("classification_verdict", "분류 판정"),
                       ("analyst", "작성자"), ("decision_basis", "판정 근거 유형"), ("reasoning", "판정 사유")):
        value = card["review"][key]
        lines.append(label + ": " + _md(value if value is not None else "NOT VERIFIED"))
    feedback = card["feedback"]
    lines.extend(["", "### 개선 제안 — 미적용", "", _md(feedback["lesson"]), "",
                  _md(feedback["proposed_improvement"]), "", "상태: PROPOSAL_ONLY · applied=false",
                  "근거: " + _md(", ".join(feedback["evidence_refs"])), "", "### 제한", ""])
    lines.extend("- " + _md(text) for text in card["limitations"])
    return "\n".join(lines) + "\n"
