"""Reviewed retained cases -> immutable proposals and Markdown; no operational writes."""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

from dashboard.case_ai_review import _identity, _plain, _same_named_fd
from dashboard.case_feedback import (
    CASE_PLAYBOOKS,
    CaseFeedbackStore,
    FeedbackUnavailable,
    build_feedback_candidate,
    candidate_matches_binding,
)
from dashboard.reviewed_ai_archive import ArchivedAIUnavailable, ReviewedAIArchive

ROOT = Path(__file__).resolve().parents[1]
PLAYBOOK_ROUTES = {
    "01-network-scan": "playbooks/01_port_scan_investigation.md",
    "03-web-attack": "playbooks/03_web_attack_investigation.md",
    "03-web-reviewed-questions": "playbooks/supplements/03_web_reviewed_questions_2026-11-28.md",
    "03-web-server-db-followup": "playbooks/supplements/03_web_server_db_followup_2026-11-28.md",
    "04-observation-reviewed-followup": "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md",
    "04-observation-evidence-scope": "playbooks/supplements/04_observation_evidence_scope_2026-11-29.md",
    "04-app-record-review": "playbooks/supplements/04_app_record_review_2026-12-01.md",
}
KINDS = {"web-sql-20261125": ["PLAYBOOK_UPDATE"],
         "diagnostic-20261124": ["PLAYBOOK_UPDATE", "DETECTION_TUNING"],
         "web-sql-20261126-01": ["PLAYBOOK_UPDATE"]}


def read_playbook(relative: str) -> tuple[bytes, str]:
    """Hash and serve the same bounded stable-FD bytes from fixed repository paths."""
    if relative not in PLAYBOOK_ROUTES.values():
        raise FeedbackUnavailable("PLAYBOOK_UNAVAILABLE")
    path = ROOT / relative
    try:
        before = path.lstat()
        if (not _plain(before) or not stat.S_ISREG(before.st_mode)
                or before.st_nlink != 1 or not 0 < before.st_size <= 65536):
            raise FeedbackUnavailable("PLAYBOOK_UNAVAILABLE")
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if not _same_named_fd(before, opened):
                raise FeedbackUnavailable("PLAYBOOK_UNAVAILABLE")
            raw = source.read(65537)
            after = os.fstat(source.fileno())
        named = path.lstat()
        if (_identity(opened) != _identity(after) or not _same_named_fd(named, after)
                or len(raw) != after.st_size or not _plain(named)):
            raise FeedbackUnavailable("PLAYBOOK_UNAVAILABLE")
        raw.decode("utf-8", "strict")
        return raw, hashlib.sha256(raw).hexdigest()
    except (OSError, UnicodeError):
        raise FeedbackUnavailable("PLAYBOOK_UNAVAILABLE") from None


def _template(card: dict, kind: str):
    if card["case_id"] == "web-sql-20261126-01":
        return ("보존된 새 웹 표식의 유효한 탐지와 실제 침해·SQL 실행 판정을 구분한다.",
                "웹 플레이북에 이 사건의 PCAP·탐지 규칙·EVE·같은 Wazuh 문서와 검토된 조사 질문을 연결한다. ACK 첨부와 HTTP 요청을 나누고 기존 BENIGN 판정·미확인 서버 처리를 보존한다.",
                "후속 변경 수용 기준: 이 사건의 정상/승인 표식 입력과 동일 설정을 명시하고 각각의 탐지·분류를 비교한다. HTTP 요청·ACK·연결 근거와 검토 주체를 구분하며, 향후 실측 결과 확보 전에는 개선 성공으로 판정하지 않는다.")
    if card["case_id"] == "web-sql-20261125":
        return ("의도한 웹 표식 탐지와 실제 침해를 구분하고 HTTP 요청과 응답·TCP ACK의 근거 범위를 보존한다.",
                "웹 플레이북에서 Suricata 9010001 rev 3·Snort 9100010 rev 5와 동일 PCAP/EVE/Wazuh 문서를 연결한다. HTTP 상태나 ATT&CK metadata만으로 침해·차단을 단정하지 않는다.",
                "후속 변경 수용 기준: 동일 조건의 정상 웹 트래픽 대상 SID 0건·승인 표식 1건을 비교하고 같은 원문·PCAP·Wazuh 문서를 연결한다. 이는 새 실측 결과가 아닌 향후 기준이다.")
    proposed = ("Wazuh의 진단 오분류 경로만 검토한다. 이미 분리된 구성에는 중복 변경을 적용하지 않는다. Suricata 9000020 rev 2 유효 진단 탐지와 기존 BENIGN 판정을 보존한다."
                if kind == "DETECTION_TUNING" else
                "진단 플레이북에서 유효한 Suricata 탐지·Wazuh 정찰 분류 오류·후속 사례 검토의 FALSE_POSITIVE 판단을 각각 기록한다. 기존 BENIGN 판정과 이전 FAIL을 보존한다.")
    return ("진단 정보의 유효성과 Wazuh 정찰 오분류의 판정 주체를 구분한다.", proposed,
            "후속 변경 수용 기준: 진단 정보 3건 유지·잘못된 정찰 분류 0건·SYN 양성 대상 SID 1건 유지·SYN 음성 0건을 같은 PCAP으로 비교한다. 기존 실측값을 새 결과로 재사용하지 않는다.")


class CaseImprovementService:
    def __init__(self, archive: ReviewedAIArchive, store: CaseFeedbackStore):
        if type(archive) is not ReviewedAIArchive or type(store) is not CaseFeedbackStore:
            raise ValueError("EXPLICIT_CASE_FEEDBACK_SOURCES_REQUIRED")
        self.archive, self.store = archive, store

    def _basis(self, case_id, source):
        card, prepared = source(case_id)
        state = self.archive.resolve(case_id, card=card, prepared=prepared)
        # A fresh displayed draft cannot borrow an older archived ACCEPT.
        if (prepared.get("generation_inflight") is True
                or prepared.get("current_draft_sha256") not in (None, state["draft"]["draft_sha256"])):
            raise FeedbackUnavailable("CASE_FEEDBACK_CURRENT_DRAFT_CHANGED")
        _, playbook_sha = read_playbook(CASE_PLAYBOOKS[case_id])
        return card, state, playbook_sha

    def list(self, case_id, source):
        records = sorted(self.store.list(case_id=case_id), key=lambda row: (row["created_at_utc"], row["candidate_id"]))
        basis, writable, state, playbook_sha = None, False, None, None
        try:
            _, state, playbook_sha = self._basis(case_id, source)
            draft, review = state["draft"], state["review"]
            if review:
                basis = {"draft_sha256": draft["draft_sha256"], "review_id": review["review_id"],
                         "review_decision": review["decision"], "reviewer_trust": review["principal_trust"],
                         "allowed_kinds": KINDS[case_id]}
                writable = review["decision"] == "ACCEPT"
        except (ArchivedAIUnavailable, FeedbackUnavailable, KeyError, ValueError, OSError, RuntimeError):
            state = None
        rows = []
        for record in records:
            current = state is not None and candidate_matches_binding(
                record, source_sha256=state["source_sha256"],
                draft_sha256=state["draft"]["draft_sha256"], input_sha256=state["draft"]["input_sha256"],
                review=state["review"], playbook_sha256=playbook_sha,
                allowed_case_ids=self.store.allowed_case_ids)
            rows.append({**record, "binding_status": "CURRENT" if current else "STALE",
                         "binding_reason": "현재 실측 사건·검토·플레이북과 일치" if current else
                         "원 사건·초안·최신 검토·플레이북 중 하나를 현재 기준으로 확인할 수 없음"})
        return {"case_id": case_id, "candidates": rows,
                "source_status": "AVAILABLE" if state else "UNAVAILABLE", "writable": writable,
                "basis": basis, "limitations": [
                    "후보는 제안 전용이며 규칙 배포·조치·지식 등록·원 판정을 변경하지 않습니다.",
                    "검토자 표시는 로컬 자기 신고이며 인증된 사람의 승인 증명이 아닙니다.",
                    "보존 실측 출력의 재열람이며 현재 모델 실행 또는 전체 운영 게이트 통과를 뜻하지 않습니다."]}

    def create(self, case_id, source, *, draft_sha256, review_id, kind):
        card, state, playbook_sha = self._basis(case_id, source)
        draft, review = state["draft"], state["review"]
        if (kind not in KINDS[case_id] or review is None or review["decision"] != "ACCEPT"
                or draft["draft_sha256"] != draft_sha256 or review["review_id"] != review_id):
            raise FeedbackUnavailable("CASE_FEEDBACK_BASIS_CHANGED")
        lesson, proposed, expected = _template(card, kind)
        payload = build_feedback_candidate(
            case_id=case_id, evidence_refs=card["feedback"]["evidence_refs"], source_sha256=state["source_sha256"],
            draft_sha256=draft_sha256, input_sha256=draft["input_sha256"],
            runtime_proof_sha256=draft["runtime_identity"]["proof_sha256"], review=review, kind=kind,
            lesson=lesson, proposed_change=proposed, expected_result=expected,
            playbook={"path": CASE_PLAYBOOKS[case_id], "sha256": playbook_sha},
            allowed_case_ids=self.store.allowed_case_ids)
        self.store.create(payload)
        return self.list(case_id, source)


def append_feedback_markdown(markdown: str, envelope: dict) -> str:
    def safe(value):
        return str(value).replace("\\", "\\\\").replace("`", "\\`").replace("<", "&lt;").replace(
            ">", "&gt;").replace("[", "\\[").replace("]", "\\]").replace("\n", " ").replace("\r", " ")
    rows = [markdown.rstrip(), "", "## 검토에 연결된 개선 후보", "",
            "후보는 제안 전용이며 배포·자동 조치·지식 승격·사건 판정 변경을 수행하지 않습니다.",
            "검토자는 LOCAL_SELF_REPORTED이며 인증된 사람의 승인 증명이 아닙니다.", ""]
    # Full immutable history remains in the API/store; bound the existing report view.
    if len(envelope["candidates"]) > 16:
        rows.extend([f"전체 {len(envelope['candidates'])}건 중 최근 16건을 표시합니다. 전체 기록은 개선 후보 API에 보존됩니다.", ""])
    ordered = sorted(envelope["candidates"], key=lambda row: (row["created_at_utc"], row["candidate_id"]))
    for candidate in ordered[-16:]:
        rows.extend([f"- 후보: {safe(candidate['candidate_id'])}",
                     f"  - 종류/결속: {safe(candidate['kind'])} / {safe(candidate['binding_status'])}",
                     f"  - 상태: PROPOSAL_ONLY, applied=false — {safe(candidate['binding_reason'])}",
                     f"  - 교훈: {safe(candidate['lesson'])}", f"  - 제안: {safe(candidate['proposed_change'])}",
                     f"  - 향후 수용 기준: {safe(candidate['expected_result'])}",
                     f"  - 근거: {safe(', '.join(candidate['evidence_refs']))}",
                     f"  - 원 사건 SHA-256: {candidate['source_sha256']}",
                     f"  - 초안/입력 SHA-256: {candidate['draft_sha256']} / {candidate['input_sha256']}",
                     f"  - 검토 ID/entry SHA-256: {candidate['review_id']} / {candidate['review_entry_sha256']}",
                     f"  - 플레이북: {candidate['playbook']['path']} / {candidate['playbook']['sha256']}", ""])
    if not envelope["candidates"]:
        rows.extend(["등록된 개선 후보 없음. 새 검증 결과 또는 PASS를 뜻하지 않습니다.", ""])
    return "\n".join(rows)
