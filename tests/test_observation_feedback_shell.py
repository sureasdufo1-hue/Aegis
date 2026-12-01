"""Synthetic observation-feedback UI checks; no model, service or guest calls."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
OBSERVATION = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,loadWorkObservationFeedback,createWorkObservationFeedback,resetWorkObservationFeedback};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work,row=input.detail.work;
 a.state.view='work';a.state.scope='current';w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=true;
 w.editForm={...a.newWorkForm(row),actor:'KEEP ACTOR',reason:'KEEP REASON',...(input.form||{})};
 if(input.action==='summary')await a.loadInvestigationWorkQueue();
 else if(input.action==='late-read'){
  const pending=a.loadWorkObservationFeedback();a.resetWorkObservationFeedback();w.selected='22222222-2222-4222-8222-222222222222';resolveDeferred();await pending;
 }else if(input.action!=='initial')await a.loadWorkObservationFeedback();
 if(input.action==='dirty-questions'){w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED ANSWER'};}
 if(['create','conflict','dirty-form','dirty-questions','blocked'].includes(input.action)){
  const pending=a.createWorkObservationFeedback();await a.createWorkObservationFeedback();await pending;
 }
 if(input.action==='late-create'){
  const pending=a.createWorkObservationFeedback();a.resetWorkObservationFeedback();w.selected='22222222-2222-4222-8222-222222222222';resolveDeferred();await pending;
 }
 a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({feedback:w.observationFeedback,work:w.detail,form:w.editForm,questionResponses:w.questionResponses,
  questionsDirty:w.questionsDirty,pending:[...w.feedbackMutations],requests,panel:element('work-observation-feedback'),
  summary:element('investigation-work-summary'),list:w.list}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def fixture(*, candidate=False):
    record = OBSERVATION["sample"]()[0]
    row = record["detail"]["work"]
    questions = [{"question_id": str(index + 1) * 64, "question": question, "reason": "미검토 관측과 현재 영향을 구분합니다.",
                  "evidence_refs": ["O1", "A1"], "status": status, "answer": answer,
                  "answer_evidence_refs": ["O1"] if status == "EVIDENCE_RECORDED" else []}
                 for index, (question, status, answer) in enumerate([
                     ("관측 사실은 무엇인가요?", "EVIDENCE_RECORDED", "<script>TEST ONLY literal observation</script>"),
                     ("현재 자산 영향을 입증했나요?", "UNKNOWN", "현재 자산 신원·실제 영향 근거가 없어 미확인으로 남깁니다.")])]
    playbook = {"path": "playbooks/supplements/04_observation_reviewed_followup_2026-11-28.md", "sha256": "3" * 64,
                "route_id": "04-observation-reviewed-followup"}
    envelope = {"schema_version": 1, "scope": "OBSERVATION_INVESTIGATION_FEEDBACK_ONLY", "work_id": row["work_id"],
                "work_revision": row["revision"], "observation_id": row["context"]["subject_id"],
                "source_context_sha256": row["context"]["source_context_sha256"], "source_origin": "NOT_VERIFIED",
                "basis_status": "AVAILABLE", "basis_sha256": "4" * 64, "candidate_writable": True,
                "allowed_kinds": ["PLAYBOOK_UPDATE"], "candidates": [], "questions": questions, "playbook": playbook,
                "actions_created": 0, "approval_requests": []}
    frozen = {"schema_version": 1, "scope": "REVIEWED_OBSERVATION_IMPROVEMENT_CANDIDATE", "source_origin": "NOT_VERIFIED",
              "work_id": row["work_id"], "work_revision": row["revision"], "observation_id": row["context"]["subject_id"],
              "source_context_sha256": row["context"]["source_context_sha256"], "basis_sha256": envelope["basis_sha256"],
              "intelligence_context_sha256": "e" * 64, "draft_sha256": "5" * 64, "input_sha256": "6" * 64,
              "runtime_proof_sha256": "7" * 64, "review_id": "33333333-3333-4333-8333-333333333333", "review_entry_sha256": "8" * 64,
              "reviewer": "Synthetic analyst", "reviewer_trust": "LOCAL_SELF_REPORTED", "question_basis_sha256": "a" * 64,
              "answers_sha256": "b" * 64, "references_sha256": "d" * 64, "questions": deepcopy(questions),
              "kind": "PLAYBOOK_UPDATE", "status": "PROPOSAL_ONLY", "applied": False, "lesson": "미확인 자산 영향은 단정하지 않습니다.",
              "proposed_change": "<img src=x onerror=TEST_ONLY> 조사 한계와 다음 행동을 절차에 보존합니다.",
              "expected_result": "후속 조사에서 누락된 근거를 구분합니다. 아직 적용·검증한 결과가 아닙니다.", "playbook": deepcopy(playbook),
              "actions_created": 0, "approval_requests": [], "case_verdict_changed": False, "knowledge_promoted": False,
              "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED", "candidate_id": "9" * 64,
              "created_at_utc": "2026-11-28T15:00:00Z"}
    if candidate:
        envelope["candidates"] = [{"record": frozen, "binding_status": "CURRENT"}]
    return record, envelope, frozen


def ok(value, **extra):
    return {"status": 200, "body": value, **extra}


def run(action="initial", *, record=None, responses=None, **extra):
    record = record or fixture()[0]
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"), str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps({"action": action, "detail": record["detail"], "responses": responses or [], **extra}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def test_feedback_is_explicit_and_uses_retained_answers_without_source_promotion():
    record, envelope, _ = fixture()
    initial = run(record=record)
    assert initial["requests"] == [] and "검토 답변과 개선 후보" in text(initial["panel"])
    result = run("read", record=record, responses=[ok(envelope)])
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/improvements")
    for expected in ("UNKNOWN 사유도 조사 한계", "원천 NOT_VERIFIED", "현재 수신 연결과 별도", "<script>TEST ONLY literal observation</script>"):
        assert expected in text(result["panel"])
    link = next(item for item in nodes(result["panel"]) if item.get("tag") == "a")
    assert link["attributes"]["href"] == "/api/console/playbooks/04-observation-reviewed-followup?sha256=" + "3" * 64
    assert result["work"] == record["detail"]


def test_candidate_is_one_explicit_identity_only_post_and_remains_unapplied():
    record, before, frozen = fixture()
    after = deepcopy(before); after["candidates"] = [{"record": frozen, "binding_status": "CURRENT"}]
    result = run("create", record=record, responses=[ok(before), ok(after)])
    assert [item["method"] for item in result["requests"]] == ["GET", "POST"]
    post = result["requests"][-1]
    assert post["headers"]["X-Aegis-Review"] == "local"
    assert json.loads(post["body"]) == {"expected_revision": 1, "basis_sha256": "4" * 64, "kind": "PLAYBOOK_UPDATE"}
    assert result["feedback"]["data"]["candidates"][0]["record"] == frozen
    for expected in ("PROPOSAL_ONLY", "applied=false", "기대 결과 · 아직 검증하지 않음", "<img src=x onerror=TEST_ONLY>"):
        assert expected in text(result["panel"])
    assert result["work"] == record["detail"] and result["form"]["reason"] == "KEEP REASON"


@pytest.mark.parametrize("mutation", ["revision", "source", "applied", "origin", "answer", "playbook"])
def test_mismatched_or_promoted_candidate_response_fails_closed(mutation):
    record, envelope, _ = fixture(candidate=True)
    if mutation == "revision":
        envelope["work_revision"] = 2
    elif mutation == "source":
        envelope["candidates"][0]["record"]["source_context_sha256"] = "f" * 64
    elif mutation == "applied":
        envelope["candidates"][0]["record"]["applied"] = True
    elif mutation == "origin":
        envelope["candidates"][0]["record"]["source_origin"] = "HISTORICAL_MEASURED"
    elif mutation == "answer":
        envelope["candidates"][0]["record"]["questions"][1]["answer"] = "DIFFERENT ANSWER"
    else:
        envelope["playbook"]["route_id"] = "unexpected-route"
    result = run("read", record=record, responses=[ok(envelope)])
    assert result["feedback"]["data"] is None and result["feedback"]["error"]
    assert result["work"] == record["detail"] and len(result["requests"]) == 1


@pytest.mark.parametrize("action,form", [("dirty-form", {"next_action": "KEEP UNSAVED WORK"}), ("dirty-questions", {})])
def test_unsaved_inputs_are_preserved_and_prevent_candidate_post(action, form):
    record, envelope, _ = fixture()
    result = run(action, record=record, responses=[ok(envelope)], form=form)
    assert len(result["requests"]) == 1 and "미저장 업무 본문·질문 답변을 보존" in text(result["panel"])
    if form:
        assert result["form"]["next_action"] == "KEEP UNSAVED WORK"
    else:
        assert result["questionsDirty"] is True and result["questionResponses"] == {"KEEP": "UNSAVED ANSWER"}


def test_conflict_keeps_inputs_and_prior_candidates_readonly_without_retry():
    record, envelope, _ = fixture(candidate=True)
    result = run("conflict", record=record, responses=[ok(envelope), {"status": 409, "body": {"detail": "PRIVATE_EXCEPTION"}}])
    assert len(result["requests"]) == 2 and result["feedback"]["needsRefresh"] is True
    assert result["form"]["reason"] == "KEEP REASON" and result["feedback"]["data"]["candidates"] == envelope["candidates"]
    assert "이전 조회 · 현재 근거 재조회 필요" in text(result["panel"]) and "PRIVATE_EXCEPTION" not in text(result["panel"])


@pytest.mark.parametrize("basis", ["NOT_ACCEPTED", "NOT_CONFIGURED", "STALE", "UNAVAILABLE"])
def test_unavailable_basis_is_readonly_and_never_sends_a_candidate_post(basis):
    record, envelope, _ = fixture()
    envelope.update(basis_status=basis, candidate_writable=False, allowed_kinds=[])
    if basis == "UNAVAILABLE":
        envelope["playbook"]["sha256"] = None
    result = run("blocked", record=record, responses=[ok(envelope)])
    assert len(result["requests"]) == 1
    assert result["feedback"]["data"]["basis_status"] == basis
    if basis == "UNAVAILABLE":
        assert not any(item.get("tag") == "a" for item in nodes(result["panel"]))


def test_stale_candidate_keeps_creation_revision_and_answers_and_closed_work_is_readonly():
    record, envelope, frozen = fixture(candidate=True)
    record["detail"]["work"]["revision"] = 2
    record["detail"]["history"].append({**deepcopy(record["detail"]["history"][0]), "revision": 2})
    envelope.update(work_revision=2, basis_sha256="f" * 64)
    envelope["candidates"][0]["binding_status"] = "STALE"
    result = run("read", record=record, responses=[ok(envelope)])
    assert result["feedback"]["data"]["candidates"][0]["record"] == frozen
    assert "이전 근거 · 읽기 전용" in text(result["panel"]) and "생성 당시 개정 1" in text(result["panel"])
    record["detail"]["work"].update(status="CLOSED", closure_summary="Synthetic closure")
    envelope["candidate_writable"] = False
    closed = run("blocked", record=record, responses=[ok(envelope)])
    assert len(closed["requests"]) == 1 and "종료 업무의 답변·후보는 읽기 전용" in text(closed["panel"])


@pytest.mark.parametrize("action", ["late-read", "late-create"])
def test_late_read_or_post_cannot_replace_another_selected_work(action):
    record, envelope, _ = fixture()
    responses = [ok(envelope, deferred=True)] if action == "late-read" else [ok(envelope), ok(envelope, deferred=True)]
    result = run(action, record=record, responses=responses)
    assert result["feedback"] is None and result["pending"] == [] and result["work"] == record["detail"]


def summary_fixture():
    record, _, _ = fixture()
    value = deepcopy(record["list"])
    identity = value["works"][0]["work_id"]
    value["followup_summary"] = {"scope": "LOCAL_INVESTIGATION_FOLLOWUP_ONLY", "question_counts": {
        "saved": 2, "not_started": 0, "in_progress": 0, "evidence_recorded": 1, "unknown": 1}, "candidate_count": 1,
        "question_scope": "SAVED_ANSWERS_NOT_CURRENT_REVIEW_ATTESTATION", "candidate_binding_scope": "STORED_PROPOSALS_NOT_CURRENT_REVIEW_ATTESTATION", "active_work_only": True,
        "candidate_scope": "RETAINED_OBSERVATION_CANDIDATES_ONLY", "candidates_status": "AVAILABLE",
        "unresolved_work_ids": [identity], "proposal_work_ids": [identity], "actions_created": 0}
    return record, value


def test_followup_summary_uses_saved_status_counts_and_existing_work_links():
    record, value = summary_fixture()
    result = run("summary", record=record, responses=[ok(value)])
    content = text(result["summary"])
    assert "저장된 AI 채택 질문 2" in content and "미확인 1" in content and "관측 개선 후보 1" in content
    assert "근거 기록’은 조사 완료·검증 성공 판정이 아닙니다" in content
    assert "수동 ‘기록 확인’은 별도이며 이 수치에 포함하지 않습니다" in content
    links = [item for item in nodes(result["summary"]) if item.get("attributes", {}).get("data-work-action") == "open"]
    assert links and all(item["attributes"]["data-work-id"] == value["works"][0]["work_id"] for item in links)
    assert len(result["requests"]) == 1


def test_optional_or_invalid_followup_summary_never_hides_valid_work_counts():
    record, value = summary_fixture()
    del value["followup_summary"]
    old = run("summary", record=record, responses=[ok(value)])
    assert "전체 1" in text(old["summary"]) and "저장된 AI 채택 질문" not in text(old["summary"])
    _, value = summary_fixture()
    value["followup_summary"]["question_counts"]["saved"] = 999
    invalid = run("summary", record=record, responses=[ok(value)])
    assert "전체 1" in text(invalid["summary"]) and "집계는 미확인" in text(invalid["summary"])
    assert "999" not in text(invalid["summary"])


def test_ai_question_zero_label_does_not_claim_manual_records_are_missing():
    record, value = summary_fixture()
    value["works"][0]["record_investigation"] = {"items": [{"status": "UNKNOWN"}]}
    value["followup_summary"]["question_counts"] = dict.fromkeys(
        ("saved", "not_started", "in_progress", "evidence_recorded", "unknown"), 0)
    value["followup_summary"]["unresolved_work_ids"] = []
    result = run("summary", record=record, responses=[ok(value)])
    content = text(result["summary"])
    assert "저장된 AI 채택 질문 0" in content
    assert "수동 ‘기록 확인’은 별도이며 이 수치에 포함하지 않습니다" in content
    assert len(result["requests"]) == 1


def test_unconfigured_candidate_count_is_unknown_instead_of_zero():
    record, value = summary_fixture()
    value["followup_summary"].update(candidate_count=None, candidates_status="NOT_CONFIGURED", proposal_work_ids=[])
    result = run("summary", record=record, responses=[ok(value)])
    assert "관측 개선 후보 수 미확인" in text(result["summary"]) and "관측 개선 후보 0" not in text(result["summary"])
