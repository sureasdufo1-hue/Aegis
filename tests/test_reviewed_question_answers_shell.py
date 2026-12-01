"""Synthetic supplement rendering checks using the existing candidate UI harness."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_briefing_improvement_shell.py"))
NODE = BASE["NODE"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
run, nodes, text = BASE["run"], BASE["LEGACY"]["nodes"], BASE["LEGACY"]["text"]
CANDIDATE_ID = "98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd"


@pytest.fixture
def sample():
    value = BASE["sample"].__wrapped__()
    candidate = BASE["candidate"](value)
    candidate["candidate_id"] = CANDIDATE_ID
    value["envelope"]["candidates"] = [candidate]
    value["envelope"]["reviewed_answer_notes"] = {
        "status": "AVAILABLE", "schema_version": 1, "scope": "REVIEWED_INVESTIGATION_ANSWERS",
        "case_id": "web-sql-20261126-01", "candidate_id": CANDIDATE_ID, "origin": "HISTORICAL_MEASURED",
        "source_context_sha256": "a" * 64, "basis_sha256": "b" * 64,
        "binding": {key: candidate[key] for key in ("case_id", "source_sha256", "draft_sha256", "input_sha256",
                                                     "runtime_proof_sha256", "review_id", "review_entry_sha256")},
        "work": {"work_id": "11111111-1111-4111-8111-111111111111", "revision": 7, "entry_sha256": "c" * 64},
        "review": {"reviewer": "합성 로컬 검토자", "principal_trust": "LOCAL_SELF_REPORTED",
                   "reviewed_at_utc": "2026-11-28T03:00:00Z", "reason": "선택한 보존 자료만 검토했습니다."},
        "answers": [{"question_id": "d" * 64, "question": "요청과 ACK를 구분했나요?", "reason": "payload 범위를 나눕니다.",
                     "evidence_refs": ["E1", "K1"], "status": "EVIDENCE_RECORDED", "answer": "선택 기록을 대조했습니다.",
                     "answer_evidence_refs": ["E1"], "verified_scope": ["선택한 요청과 ACK만 대조"],
                     "unknowns": ["서버 실행은 미확인"], "evidence_ids": ["EV-INTEL-015"]},
                    {"question_id": "e" * 64, "question": "서버 실행 근거가 있나요?", "reason": "문자열 탐지와 구분합니다.",
                     "evidence_refs": ["E1"], "status": "UNKNOWN", "answer": "서버 자료가 없어 미확인입니다.",
                     "answer_evidence_refs": [], "verified_scope": [], "unknowns": ["서버 처리 결과 미확인"],
                     "evidence_ids": ["EV-INTEL-015"]}],
        "playbook": {"route_id": "03-web-server-db-followup", "path": "playbooks/supplements/03_web_server_db_followup_2026-11-28.md", "sha256": "f" * 64},
        "source_artifacts": [{"id": "EV-INTEL-015", "path": "evidence/EV-INTEL-015/reviewed-answers.json", "sha256": "1" * 64}],
        "actions_created": 0, "case_verdict_changed": False, "candidate_applied": False, "knowledge_promoted": False,
    }
    return value


def test_supplement_shows_bounded_answers_separately_and_uses_digest_document_route(sample):
    result = run(sample)
    assert not result.get("rejected"), result
    content = text(result["section"])
    for label in ("검토한 조사 답·플레이북 보충", "근거 기록", "미확인", "확인한 관측 범위", "남은 미확인",
                  "LOCAL_SELF_REPORTED", "원 판정·AI 검토·후보 적용·운영 조치 승인", "PROPOSAL_ONLY", "applied=false"):
        assert label in content
    links = [row["attributes"]["href"] for row in nodes(result["section"]) if row["tag"] == "a"]
    assert "/api/console/playbooks/03-web-server-db-followup?sha256=" + "f" * 64 in links
    assert not any("/api/console/assets/" in link for link in links)
    assert result["requests"] == []


@pytest.mark.parametrize("change", ["case", "candidate", "binding", "authority", "route", "digest", "foreign-ref", "stale"])
def test_malformed_supplement_is_hidden_while_original_candidate_survives(sample, change):
    value = deepcopy(sample)
    notes = value["envelope"]["reviewed_answer_notes"]
    if change == "case": notes["case_id"] = "other-case"
    elif change == "candidate": notes["candidate_id"] = "2" * 64
    elif change == "binding": notes["binding"]["source_sha256"] = "3" * 64
    elif change == "authority": notes["actions_created"] = 1
    elif change == "route": notes["playbook"]["route_id"] = "03-web-attack"
    elif change == "digest": notes["playbook"]["sha256"] = "INVALID"
    elif change == "foreign-ref": notes["answers"][0]["answer_evidence_refs"] = ["R99"]
    else: value["envelope"]["candidates"][0]["binding_status"] = "STALE"
    result = run(value)
    assert not result.get("rejected"), result
    content = text(result["section"])
    assert "조사 답변 보충자료의 사건·후보·검토 연결을 확인하지 못해 숨겼습니다" in content
    assert "PROPOSAL_ONLY" in content and "선택 기록을 대조했습니다" not in content
    assert not any("03-web-server-db-followup?" in row.get("attributes", {}).get("href", "") for row in nodes(result["section"]))


@pytest.mark.parametrize("mixed", ["evidence", "document"])
def test_old_note_evidence_or_document_cannot_mix_into_current_followup(sample, mixed):
    notes = sample["envelope"]["reviewed_answer_notes"]
    if mixed == "evidence":
        notes["answers"][0]["evidence_ids"] = ["EV-INTEL-014"]
    else:
        notes["playbook"].update(route_id="03-web-reviewed-questions",
                                 path="playbooks/supplements/03_web_reviewed_questions_2026-11-28.md")
    result = run(sample)
    assert not result.get("rejected"), result
    assert "조사 답변 보충자료의 사건·후보·검토 연결을 확인하지 못해 숨겼습니다" in text(result["section"])
    assert "PROPOSAL_ONLY" in text(result["section"])


def test_answer_markup_and_source_paths_are_literal_text(sample):
    literal = '<img src="https://example.invalid/private" onerror="run()">'
    sample["envelope"]["reviewed_answer_notes"]["answers"][0]["answer"] = literal
    result = run(sample)
    assert literal in text(result["section"])
    assert not any(row["tag"] in {"img", "script", "iframe"} for row in nodes(result["section"]))
    assert not any(key.lower().startswith("on") for row in nodes(result["section"]) for key in row.get("attributes", {}))


def test_absent_or_null_notes_keep_existing_legacy_envelope_compatible(sample):
    for remove in (True, False):
        value = deepcopy(sample)
        if remove: value["envelope"].pop("reviewed_answer_notes")
        else: value["envelope"]["reviewed_answer_notes"] = None
        result = run(value)
        assert not result.get("rejected"), result
        assert "PROPOSAL_ONLY" in text(result["section"])
        assert "검토한 조사 답·플레이북 보충" not in text(result["section"])
