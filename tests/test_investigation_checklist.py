"""Synthetic bounded checklist contracts; no live observation, model or gate result."""
import hashlib
import json
from copy import deepcopy

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from dashboard.investigation_work import WorkStore, WorkUnavailable
from dashboard.investigation_work_api import WorkConsole

ORIGIN = "http://127.0.0.1:8878"
BASE = "/api/console/investigation-work"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}
ORIGINAL = "# Synthetic preserved source report\n\nOriginal BENIGN and local ACCEPT remain separate.\n\n"


@pytest.fixture
def system(tmp_path):
    case = {"case": {"id": "fixture-case", "title": "SYNTHETIC retained marker", "origin": "HISTORICAL_MEASURED",
                     "evidence_id": "EV-E2E-999", "verdict": "BENIGN", "classification_verdict": None,
                     "reasoning": "SYNTHETIC test fixture", "alert_count": 1},
            "alerts": [{"id": "fixture-alert", "engine": "Suricata", "sid": 9010001, "rev": 3}],
            "evidence": [{"id": "fixture-pcap", "kind": "PCAP", "sha256": "a" * 64, "bytes": 99}]}
    payload = {"binding": {"case_id": "fixture-case", "source_sha256": "b" * 64,
                           "draft_sha256": "c" * 64, "input_sha256": "d" * 64,
                           "runtime_proof_sha256": "e" * 64,
                           "review_id": "99574e6a-38f8-4aed-ab97-08bd803db883", "review_entry_sha256": "f" * 64},
               "questions": [{"question": "SYNTHETIC 요청과 관련 기록을 어떻게 비교할까요?",
                              "reason": "같은 규칙의 과거 관측과 이번 관측을 구분합니다.", "evidence_refs": ["E1", "R1"]},
                             {"question": "SYNTHETIC 서버 처리를 입증할 근거가 있나요?",
                              "reason": "탐지 문자열과 실제 처리 여부를 구분합니다.", "evidence_refs": ["E1", "K1"]}]}
    state = {"case": case, "payload": payload, "offline": False, "callback_error": False, "calls": 0,
             "change_on_call": None}

    def source(subject_id):
        if state["offline"]:
            raise HTTPException(503, "Synthetic offline")
        assert subject_id == "fixture-case"
        return deepcopy(state["case"])

    def questions(subject_id):
        assert subject_id == "fixture-case"
        state["calls"] += 1
        if state["callback_error"]:
            raise RuntimeError("Synthetic unavailable")
        if state["calls"] == state["change_on_call"]:
            state["payload"]["binding"]["review_entry_sha256"] = "1" * 64
        return deepcopy(state["payload"])

    console = WorkConsole(case_source=source, asset_source=lambda *_: None, case_report=lambda _: ORIGINAL,
                          asset_report=lambda *_: ORIGINAL, case_questions=questions)
    path = tmp_path / "work.json"
    console.configure(WorkStore(path))
    app = FastAPI()
    app.include_router(console.router)
    with TestClient(app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS) as client:
        yield client, console, state, path


def create(client):
    response = client.post(BASE, json={"subject_type": "case", "subject_id": "fixture-case", "origin": "measured",
                                      "actor": "SYNTHETIC analyst", "reason": "Register explicit fixture work"})
    assert response.status_code == 200
    return response.json()["work"]


def view(client, work):
    response = client.get(f"{BASE}/{work['work_id']}/questions")
    assert response.status_code == 200
    return response.json()


def body(work, projection):
    return {"expected_revision": work["revision"], "basis_sha256": projection["checklist"]["basis_sha256"],
            "actor": "SYNTHETIC analyst", "reason": "Record explicit investigation answers",
            "responses": [{"question_id": item["question_id"], "status": "UNKNOWN",
                           "answer": "현재 보존 근거로 서버 실행 여부를 확인할 수 없습니다.", "answer_evidence_refs": []}
                          for item in projection["checklist"]["items"]]}


def save(client, work, request):
    return client.post(f"{BASE}/{work['work_id']}/questions", json=request)


def update(client, work, **fields):
    return client.post(f"{BASE}/{work['work_id']}", json={"expected_revision": work["revision"],
                       "actor": "SYNTHETIC analyst", "reason": "Explicit workflow update", **fields})


def test_read_only_projection_does_not_inject_fields_or_rewrite_legacy_hashes(system):
    client, _, _, path = system
    work = create(client)
    before = path.read_bytes()
    projected = view(client, work)
    assert projected["checklist"]["status"] == "AVAILABLE" and projected["checklist"]["writable"]
    assert all(item["status"] == "NOT_STARTED" and item["answer"] is None for item in projected["checklist"]["items"])
    assert "investigation_checklist" not in work and path.read_bytes() == before
    assert projected["authority"]["actions_created"] == 0
    assert projected["authority"]["case_verdict_changed"] is False


def test_answers_append_once_restart_and_normal_edits_preserve_optional_field(system):
    client, _, state, path = system
    work = create(client)
    original_row = json.loads(path.read_bytes())["records"][0]
    request = body(work, view(client, work))
    request["responses"][0].update(status="EVIDENCE_RECORDED", answer="기존 비교 근거를 인용했으며 새 실측 결과는 아닙니다.",
                                    answer_evidence_refs=["R1"])
    response = save(client, work, request)
    assert response.status_code == 200
    detail = response.json()
    saved = detail["work"]
    assert saved["revision"] == 2 and len(detail["history"]) == 2
    assert detail["history"][0] == original_row
    stored = saved["investigation_checklist"]
    assert stored["items"][0]["status"] == "EVIDENCE_RECORDED"
    assert stored["items"][1]["status"] == "UNKNOWN"
    assert WorkStore(path).get(work["work_id"])["latest"] == detail["history"][-1]
    updated = update(client, saved, status="WAITING", next_action="현재 서버 증거 확인을 기다립니다.")
    assert updated.status_code == 200
    assert updated.json()["work"]["investigation_checklist"] == stored
    assert state["case"]["case"]["verdict"] == "BENIGN"


@pytest.mark.parametrize("invalid", ["foreign_ref", "wrong_id", "duplicate", "missing", "unknown_answer", "no_evidence", "not_started_answer"])
def test_invalid_responses_do_not_change_journal(system, invalid):
    client, _, _, path = system
    work = create(client)
    request = body(work, view(client, work))
    first = request["responses"][0]
    if invalid == "foreign_ref":
        first["answer_evidence_refs"] = ["K1"]
    elif invalid == "wrong_id":
        first["question_id"] = "0" * 64
    elif invalid == "duplicate":
        request["responses"][1] = deepcopy(first)
    elif invalid == "missing":
        request["responses"].pop()
    elif invalid == "unknown_answer":
        first["answer"] = None
    elif invalid == "no_evidence":
        first["status"] = "EVIDENCE_RECORDED"
    else:
        first["status"] = "NOT_STARTED"
    before = path.read_bytes()
    assert save(client, work, request).status_code == 422
    assert path.read_bytes() == before


@pytest.mark.parametrize("change", ["review", "question", "source", "revoked", "exception"])
def test_changed_basis_keeps_previous_responses_read_only_and_report_marks_them(system, change):
    client, _, state, path = system
    work = create(client)
    request = body(work, view(client, work))
    saved = save(client, work, request).json()["work"]
    recorded = saved["investigation_checklist"]
    if change == "review":
        state["payload"]["binding"]["review_entry_sha256"] = "1" * 64
    elif change == "question":
        state["payload"]["questions"][0]["question"] = "SYNTHETIC 변경된 조사 질문인가요?"
    elif change == "source":
        state["case"]["case"]["reasoning"] = "SYNTHETIC changed source"
    elif change == "revoked":
        state["payload"] = None
    else:
        state["callback_error"] = True
    before = path.read_bytes()
    projected = view(client, saved)
    expected = "UNAVAILABLE" if change == "exception" else "STALE"
    assert projected["checklist"]["status"] == expected
    assert not projected["checklist"]["writable"]
    assert projected["checklist"]["binding"] == recorded["binding"]
    assert projected["checklist"]["items"] == recorded["items"]
    request["expected_revision"] = saved["revision"]
    assert save(client, saved, request).status_code in {409, 503}
    report = client.get(f"{BASE}/{work['work_id']}/report").json()["report_markdown"]
    assert expected in report and "이전 근거에 결속된 질문·응답" in report
    assert path.read_bytes() == before


def test_closed_requires_explicit_work_reopen_and_does_not_silently_reopen(system):
    client, _, _, path = system
    work = create(client)
    closed = update(client, work, status="CLOSED", closure_summary="SYNTHETIC 기존 조사를 종료했습니다.").json()["work"]
    projection = view(client, closed)
    assert projection["checklist"]["status"] == "AVAILABLE" and not projection["checklist"]["writable"]
    before = path.read_bytes()
    assert save(client, closed, body(closed, projection)).status_code == 409
    assert path.read_bytes() == before
    reopened = update(client, closed, status="IN_PROGRESS").json()["work"]
    assert reopened["closure_summary"] is None
    assert save(client, reopened, body(reopened, view(client, reopened))).status_code == 200


def test_stale_work_revision_or_old_basis_conflicts_without_retry(system):
    client, _, _, path = system
    work = create(client)
    request = body(work, view(client, work))
    newer = update(client, work, status="WAITING").json()["work"]
    before = path.read_bytes()
    assert save(client, work, request).status_code == 409
    request.update(expected_revision=newer["revision"], basis_sha256="0" * 64)
    assert save(client, newer, request).status_code == 409
    assert path.read_bytes() == before


def test_review_change_between_two_admissions_prevents_commit_without_nested_callback_lock(system):
    client, _, state, path = system
    work = create(client)
    request = body(work, view(client, work))
    state["change_on_call"] = state["calls"] + 2
    before = path.read_bytes()
    assert save(client, work, request).status_code == 409
    assert path.read_bytes() == before


def test_report_has_separate_checklist_and_exact_original_report_suffix(system):
    client, _, _, _ = system
    work = create(client)
    saved = save(client, work, body(work, view(client, work))).json()["work"]
    report = client.get(f"{BASE}/{work['work_id']}/report").json()
    assert report["report_markdown"].endswith(ORIGINAL)
    assert report["base_report_sha256"] == hashlib.sha256(ORIGINAL.encode()).hexdigest()
    assert "AI 조사 질문에 대한 분석가 기록" in report["report_markdown"]
    assert saved["investigation_checklist"]["basis_sha256"] in report["report_markdown"]
    assert "검증 PASS·사건 판정·조치 승인·지식 승격이 아닙니다" in report["report_markdown"]


def test_store_validation_rejects_even_rehashed_foreign_checklist_refs(system):
    client, _, _, path = system
    work = create(client)
    save(client, work, body(work, view(client, work)))
    document = json.loads(path.read_bytes())
    latest = document["records"][-1]
    latest["investigation_checklist"]["items"][0]["answer_evidence_refs"] = ["foreign"]
    from dashboard.case_ai_review import _digest
    latest["entry_sha256"] = _digest({key: value for key, value in latest.items() if key != "entry_sha256"})
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(WorkUnavailable):
        WorkStore(path).get(work["work_id"])


def test_queries_and_extra_source_or_approval_fields_are_rejected(system):
    client, _, _, path = system
    work = create(client)
    request = body(work, view(client, work))
    before = path.read_bytes()
    assert client.get(f"{BASE}/{work['work_id']}/questions?model=other").status_code == 400
    assert client.get(f"{BASE}/{work['work_id']}/questions", headers={"Origin": "https://outside.invalid"}).status_code == 403
    request["binding"] = {"case_id": "other"}
    assert save(client, work, request).status_code == 422
    assert path.read_bytes() == before
