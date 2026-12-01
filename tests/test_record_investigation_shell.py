"""Synthetic manual record-check UI contracts; no native logs, model or live gates."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard.record_investigation import record_checks_view

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,"
    "loadWorkRecordChecks,selectWorkRecordTopic,updateWorkRecordCheck,saveWorkRecordChecks,"
    "cancelWorkRecordChecksRead,resetWorkRecordChecks,newWorkRecordResponses,saveWorkQuestions,updateWorkTimeline};"
).replace(
    "vm.runInContext(source.split(marker)[0]+`",
    "const listeners={};context.document.addEventListener=(name,listener)=>{listeners[name]=listener;};\n"
    "vm.runInContext(source.split(marker)[0]+source.slice(source.indexOf(marker),"
    "source.indexOf('    byId(\"scope-select\").addEventListener'))+`"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work,row=input.detail.work;
 a.state.view='work';w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=input.detail.writable;
 w.editForm={...a.newWorkForm(row),actor:'Local display name',reason:'Record manual review',next_action:'KEEP UNSAVED BODY',...(input.form||{})};
 if(input.action==='late-read'){
  const pending=a.loadWorkRecordChecks();a.cancelWorkRecordChecksRead();w.selected='22222222-2222-4222-8222-222222222222';
  w.editForm.next_action='KEEP OTHER WORK';resolveDeferred();await pending;
 }else if(input.action!=='initial')await a.loadWorkRecordChecks();
 if(input.action==='select')a.selectWorkRecordTopic(input.topic);
 if(input.action==='select-load'){a.selectWorkRecordTopic(input.topic);await a.loadWorkRecordChecks();}
 if(input.edit&&w.recordChecks){
  const id=w.recordChecks.record_checks.items[0].question_id;
  if(input.wired){
   listeners.change({target:{dataset:{workRecordId:id,workRecordField:'status'},value:input.status||'UNKNOWN'}});
   listeners.input({target:{dataset:{workRecordId:id,workRecordField:'answer'},value:input.answer??'Existing metadata does not establish server log existence.'}});
  }else{
   a.updateWorkRecordCheck(id,'status',input.status||'UNKNOWN');
   a.updateWorkRecordCheck(id,'answer',input.answer??'Existing metadata does not establish server log existence.');
  }
  if(input.ref)a.updateWorkRecordCheck(id,'evidence',input.ref,true);
 }
 if(input.action==='dirty-read')await a.loadWorkRecordChecks();
 if(input.action==='dirty-switch')await a.loadInvestigationWorkDetail('22222222-2222-4222-8222-222222222222');
 if(input.action==='dirty-work-save')await a.saveInvestigationWork('edit');
 if(input.action==='questions-dirty'){w.questionsDirty=true;w.questionResponses={KEEP:'UNSAVED'};}
 if(input.action==='timeline-dirty')w.timeline={dirty:true,error:null};
 if(input.action==='changed-revision')w.detail={...w.detail,work:{...row,revision:row.revision+1}};
 if(input.action==='click-save'){
  a.renderInvestigationWork();const rendered=element('iw-record-save');
  const target={dataset:{workAction:rendered.attributes['data-work-action']},closest(selector){return selector.includes('data-work-action')?this:null;}};
  listeners.click({target});listeners.click({target});
  for(let tick=0;tick<128&&(w.saving||w.recordChecksLoading);tick++)await Promise.resolve();
 }
 if(['save','conflict','questions-dirty','timeline-dirty','changed-revision','closed'].includes(input.action)){
  const pending=a.saveWorkRecordChecks();await a.saveWorkRecordChecks();await pending;
 }
 if(input.action==='late-save'){
  const pending=a.saveWorkRecordChecks();a.cancelWorkRecordChecksRead();w.selected='22222222-2222-4222-8222-222222222222';
  w.editForm.next_action='KEEP OTHER WORK';resolveDeferred();await pending;
 }
 if(input.action==='dirty-ai-save'){w.questionsDirty=true;await a.saveWorkQuestions();}
 if(input.action==='discard'){a.resetWorkRecordChecks();await a.loadWorkRecordChecks();}
 a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({work:w,requests,root:element('investigation-work-root'),pending:[...w.mutations]}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def sample(binding="CURRENT"):
    value = BASE["sample"].__wrapped__()
    row = value["detail"]["work"]
    row["source_binding_status"] = binding
    if binding != "CURRENT":
        row["priority"]["level"] = "SOURCE_REVIEW"
        row["current_context_sha256"] = None
    return value


def dto(data, topic="sqli"):
    row = data["detail"]["work"]
    return {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "authority": deepcopy(data["detail"]["authority"]),
            "work_id": row["work_id"], "work_revision": row["revision"],
            "source_context_sha256": row["context"]["source_context_sha256"], "source_binding_status": row["source_binding_status"],
            "record_checks": record_checks_view(row, topic)}


def response(body, status=200, **fields):
    return {"status": status, "body": body, **fields}


def run(data, action="read", **values):
    responses = values.pop("responses") if "responses" in values else [response(dto(data))]
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps({"detail": data["detail"], "action": action, "responses": responses, **values}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert not value.get("rejected"), value
    return value


def controls(value, action):
    return [row for row in nodes(value["root"]) if row.get("attributes", {}).get("data-work-action") == action]


def saved_detail(data, checks):
    result = deepcopy(data["detail"])
    stored = {"schema_version": 1, **{key: deepcopy(checks["record_checks"][key]) for key in ("basis", "basis_sha256", "items")}}
    stored["items"][0].update(status="UNKNOWN", answer="Existing metadata does not establish server log existence.")
    result["work"]["revision"] += 1
    result["work"]["record_investigation"] = stored
    history = deepcopy(result["work"])
    for key in ("updated_at_utc", "source_binding_status", "current_context_sha256", "recorded_priority"):
        history.pop(key, None)
    result["history"].append(history)
    return result


def test_initial_panel_is_explicit_and_keeps_ai_questions_separate():
    result = run(sample(), "initial")
    assert not result["requests"]
    body = text(result["root"])
    for label in ("기록 확인", "AI 질문 체크리스트", "LOCAL_SELF_REPORTED", "NOT_VERIFIED", "19종", "DRAFT", "실제 존재 여부는 미확인"):
        assert label in body
    assert controls(result, "record-checks-load") and controls(result, "questions-load")
    assert not controls(result, "record-checks-save")
    links = [row["attributes"].get("href") for row in nodes(result["root"]) if row["tag"] == "a"]
    assert "/api/console/playbooks/04-app-record-review" in links


@pytest.mark.parametrize("binding", ["CURRENT", "UNAVAILABLE", "STALE"])
def test_real_backend_dto_renders_all_topics_and_retained_source_can_record_unknown(binding):
    data = sample(binding)
    result = run(data, edit=True, wired=True)
    checks = result["work"]["recordChecks"]["record_checks"]
    assert checks["writable"] and result["work"]["recordChecksDirty"]
    assert len(checks["available_topics"]) == 19
    assert len(checks["items"]) >= 3
    assert not controls(result, "record-checks-save")[0]["disabled"]
    body = text(result["root"])
    for label in ("확인할 기록:", "대조 기준:", "확인 목적:", "가이드 전체 보기", "실측 PASS·침해 확정이 아닙니다"):
        assert label in body
    if binding != "CURRENT":
        assert "현재 원천은 미확인 또는 변경" in body
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED BODY"
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


def test_unknown_topic_requires_explicit_selection_and_a_separate_get():
    data = sample()
    empty = dto(data, None)
    selected = run(data, "select", topic="ssrf", responses=[response(empty)])
    assert len(selected["requests"]) == 1
    assert selected["work"]["recordChecksTopic"] == "ssrf"
    assert selected["work"]["recordChecks"]["record_checks"]["status"] == "NOT_SELECTED"
    assert not controls(selected, "record-checks-save")
    loaded = run(data, "select-load", topic="ssrf", responses=[response(empty), response(dto(data, "ssrf"))])
    assert loaded["requests"][1]["url"].endswith("/record-checks?topic=ssrf")
    assert loaded["work"]["recordChecks"]["record_checks"]["basis"]["topic"] == "ssrf"
    assert "사건 분류·탐지 결과를 변경하지 않으며" in text(loaded["root"])


@pytest.mark.parametrize("change", ["revision", "context", "binding", "authority", "refs", "answer-refs", "scope", "guide", "question", "pass-status", "topic"])
def test_malformed_or_foreign_manual_reference_is_rejected_without_replacing_input(change):
    data = sample()
    value = dto(data)
    checks = value["record_checks"]
    if change == "revision": value["work_revision"] += 1
    elif change == "context": value["source_context_sha256"] = "b" * 64
    elif change == "binding": value["source_binding_status"] = "STALE"
    elif change == "authority": value["authority"]["knowledge_promoted"] = True
    elif change == "refs": checks["items"][0]["evidence_refs"] = ["FOREIGN"]
    elif change == "answer-refs": checks["items"][0].update(status="EVIDENCE_RECORDED", answer="Claim", answer_evidence_refs=["FOREIGN"])
    elif change == "scope": checks["basis"]["scope"] = "REVIEWED_RETAINED_CASE_AI_QUESTIONS"
    elif change == "guide": checks["basis"]["record_review"]["availability"] = "VERIFIED"
    elif change == "question": checks["items"][0]["question"] = "Different question"
    elif change == "pass-status": checks["items"][0]["status"] = "PASS"
    else: checks["basis"]["topic"] = "unregistered"
    result = run(data, responses=[response(value)])
    assert result["work"]["recordChecks"] is None and result["work"]["recordChecksError"]
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED BODY"
    assert len(result["requests"]) == 1


def test_late_read_cannot_attach_to_different_work():
    data = sample()
    result = run(data, "late-read", responses=[response(dto(data), deferred=True)])
    assert result["work"]["recordChecks"] is None
    assert result["work"]["editForm"]["next_action"] == "KEEP OTHER WORK"


@pytest.mark.parametrize("action", ["dirty-read", "dirty-switch", "dirty-work-save", "dirty-ai-save"])
def test_unsaved_manual_answers_prevent_overwrite_navigation_or_other_writes(action):
    result = run(sample(), action, edit=True)
    assert len(result["requests"]) == 1
    assert result["work"]["recordChecksDirty"]
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED BODY"
    assert result["work"]["selected"] == result["work"]["detail"]["work"]["work_id"]


@pytest.mark.parametrize("action", ["questions-dirty", "timeline-dirty", "changed-revision"])
def test_conflicting_panel_edits_or_changed_revision_never_post_manual_answers(action):
    result = run(sample(), action, edit=True)
    assert len(result["requests"]) == 1 and result["work"]["recordChecksDirty"]
    assert result["work"]["recordChecksError"]


@pytest.mark.parametrize("status,answer,ref", [("UNKNOWN", "", None), ("NOT_STARTED", "Claim", None),
    ("EVIDENCE_RECORDED", "Claim", None), ("IN_PROGRESS", "", "fixture-case")])
def test_incomplete_answers_are_blocked_before_post(status, answer, ref):
    result = run(sample(), "save", edit=True, status=status, answer=answer, ref=ref)
    assert len(result["requests"]) == 1 and result["work"]["recordChecksError"]


def test_conflict_keeps_manual_answers_and_does_not_retry_or_change_ai_authority():
    data = sample()
    result = run(data, "conflict", edit=True, responses=[response(dto(data)), response({}, 409)])
    assert len(result["requests"]) == 2
    request = result["requests"][1]
    body = json.loads(request["body"])
    assert request["method"] == "POST" and request["headers"]["X-Aegis-Review"] == "local"
    assert body["expected_revision"] == 1 and body["basis_sha256"] == dto(data)["record_checks"]["basis_sha256"]
    assert body["topic"] == "sqli" and body["actor"] == "Local display name"
    assert body["responses"][0]["status"] == "UNKNOWN"
    assert set(body) == {"expected_revision", "basis_sha256", "topic", "actor", "reason", "responses"}
    assert result["work"]["recordChecksDirty"] and result["work"]["needsRefresh"]
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED BODY"
    assert not result["pending"]


@pytest.mark.parametrize("action", ["save", "click-save"])
def test_save_uses_existing_form_preserves_body_and_explicitly_reloads_saved_manual_record(action):
    data = sample("UNAVAILABLE")
    first = dto(data)
    saved = saved_detail(data, first)
    saved_dto = dto({"detail": saved})
    result = run(data, action, edit=True, wired=True,
                 responses=[response(first), response(saved), response(saved_dto)])
    assert [request["method"] for request in result["requests"]] == ["GET", "POST", "GET"]
    assert result["work"]["detail"]["work"]["revision"] == 2
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED BODY"
    assert result["work"]["editForm"]["reason"] == "Record manual review"
    assert not result["work"]["recordChecksDirty"] and not result["pending"]
    checks = result["work"]["recordChecks"]["record_checks"]
    assert checks["selection_basis"] == "STORED_REFERENCE" and checks["items"][0]["status"] == "UNKNOWN"
    assert result["work"]["questions"] is None
    assert "AI 채택·원 판정·조치 승인은 변경되지 않았습니다" in result["work"]["notice"]


def test_stale_template_is_retained_read_only_without_automatic_rebase():
    data = sample()
    value = dto(data)
    value["record_checks"].update(status="STALE", writable=False, selection_basis="STORED_REFERENCE")
    value["record_checks"]["items"][0].update(status="UNKNOWN", answer="<img src=x onerror=run()>")
    result = run(data, edit=True, responses=[response(value)])
    assert not result["work"]["recordChecksDirty"]
    assert controls(result, "record-checks-save")[0]["disabled"]
    assert "이전 기록을 읽기 전용으로 보존" in text(result["root"])
    assert not any(row["tag"] in {"img", "script", "iframe"} for row in nodes(result["root"]))
    answers = [row["value"] for row in nodes(result["root"]) if row.get("attributes", {}).get("data-work-record-field") == "answer"]
    assert "<img src=x onerror=run()>" in answers
    assert len(result["requests"]) == 1


def test_closed_work_is_read_only_and_stored_topic_cannot_be_reselected():
    data = sample()
    data["detail"]["work"]["status"] = "CLOSED"
    value = dto(data)
    value["record_checks"]["selection_basis"] = "STORED_REFERENCE"
    result = run(data, "closed", edit=True, responses=[response(value)])
    assert not result["work"]["recordChecksDirty"] and len(result["requests"]) == 1
    assert controls(result, "record-checks-save")[0]["disabled"]
    select = next(row for row in nodes(result["root"]) if row.get("attributes", {}).get("id") == "iw-record-topic")
    assert select["disabled"]


def test_late_save_result_cannot_replace_new_selection_or_unsaved_body():
    data = sample()
    first = dto(data)
    result = run(data, "late-save", edit=True, responses=[response(first), response(saved_detail(data, first), deferred=True)])
    assert len(result["requests"]) == 2 and not result["pending"]
    assert result["work"]["detail"]["work"]["revision"] == 1
    assert result["work"]["editForm"]["next_action"] == "KEEP OTHER WORK"
