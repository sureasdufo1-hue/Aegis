"""Synthetic question UI/transport checks; no model calls or runtime gate claims."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
WORK_ID = "11111111-1111-4111-8111-111111111111"
QUESTION_ID = "b" * 64
AUTHORITY = {"principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_WORK_ONLY",
             "actions_created": 0, "approval_requests": [], "case_verdict_changed": False, "knowledge_promoted": False}


def detail(revision=1, status="IN_PROGRESS"):
    source = {"subject_type": "case", "subject_id": "web-sql-20261126-01", "origin": "measured",
              "source_origin": "HISTORICAL_MEASURED", "title": "Synthetic retained case",
              "source_context_sha256": "a" * 64, "native_facts": {}, "signals": [],
              "evidence_refs": ["EV-SYNTHETIC-1"], "observed_at": "2026-11-27T01:00:00Z"}
    priority = {"version": "WORK_PRIORITY_V1", "level": "CONTEXT_REVIEW", "reasons": [],
                "missing_criteria": [], "context_authority": "LOCAL_SELF_REPORTED"}
    history = [{"work_id": WORK_ID, "revision": index, "status": status, "actor": "Local analyst",
                "reason": "Synthetic record", "context": deepcopy(source), "priority": deepcopy(priority),
                "assignee": None, "next_action": None, "closure_summary": "Local closure" if status == "CLOSED" else None,
                "context_reason": None, "manual_criticality": "UNKNOWN", "exposure": "UNKNOWN",
                "recorded_at_utc": "2026-11-28T01:00:00Z"} for index in range(1, revision + 1)]
    row = {**deepcopy(history[-1]), "source_binding_status": "CURRENT", "current_context_sha256": "a" * 64,
           "recorded_priority": deepcopy(priority)}
    return {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "store_status": "AVAILABLE", "writable": True,
            "work": row, "history": history, "authority": deepcopy(AUTHORITY)}


def questions(status="AVAILABLE", closed=False):
    return {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "work_id": WORK_ID, "work_revision": 1,
            "source_context_sha256": "a" * 64, "source_binding_status": "CURRENT", "authority": deepcopy(AUTHORITY),
            "basis_scope": "REVIEWED_RETAINED_CASE_AI_QUESTIONS",
            "checklist": {"status": status, "basis_sha256": "c" * 64,
                          "binding": {"case_id": "web-sql-20261126-01", "source_sha256": "d" * 64,
                                      "draft_sha256": "e" * 64, "input_sha256": "f" * 64,
                                      "runtime_proof_sha256": "1" * 64,
                                      "review_id": "22222222-2222-4222-8222-222222222222", "review_entry_sha256": "2" * 64},
                          "items": [{"question_id": QUESTION_ID, "question": "서버 측 처리 근거가 있나요?",
                                     "reason": "문자열 탐지만으로 실행을 확정하지 않습니다.", "evidence_refs": ["E1", "K1"],
                                     "status": "NOT_STARTED", "answer": None, "answer_evidence_refs": []}],
                          "writable": status == "AVAILABLE" and not closed}}


HARNESS = r'''
const fs=require('fs'),vm=require('vm'),input=JSON.parse(fs.readFileSync(0,'utf8')),requests=[],elements=new Map();
let resolveDeferred;
class Node {
 constructor(tag){this.tag=tag;this.tagName=tag.toUpperCase();this.children=[];this.attributes={};this.textContent='';this.value='';this.disabled=false;this.classList={toggle(){},add(){}};}
 setAttribute(k,v){this.attributes[k]=String(v);if(k==='id')elements.set(v,this);}
 removeAttribute(k){delete this.attributes[k];}append(...items){this.children.push(...items);}replaceChildren(...items){this.children=items;}
 focus(){} set innerHTML(v){throw new Error('Unsafe HTML');}
}
const element=id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);};
const queue=[...(input.responses||[])],context={Intl,Date,AbortController,URLSearchParams,setTimeout:()=>1,clearTimeout(){},
 document:{createElement:tag=>new Node(tag),getElementById:element,querySelectorAll:()=>[]},
 fetch:(url,options)=>{requests.push({url,method:options.method,headers:options.headers,body:options.body||null});
  const row=queue.shift();if(!row)throw new Error('Unexpected request');
  const result={ok:row.status>=200&&row.status<300,status:row.status,headers:{get:()=>null},text:async()=>JSON.stringify(row.body)};
  return row.deferred?new Promise(resolve=>{resolveDeferred=()=>resolve(result);}):Promise.resolve(result);}};
vm.createContext(context);vm.runInContext(fs.readFileSync(process.argv[2],'utf8'),context);
vm.runInContext(fs.readFileSync(process.argv[1],'utf8').split('    document.addEventListener("click", event => {')[0]+`
 globalThis.contract={state,newWorkForm,newWorkQuestionResponses,renderInvestigationWork,loadWorkQuestions,
 updateWorkQuestion,saveWorkQuestions,saveInvestigationWork,resetWorkQuestions,loadInvestigationWorkDetail};
})();`,context);
(async()=>{const a=context.contract,w=a.state.work,row=input.detail.work;
 a.state.view='work';w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=true;
 w.editForm={...a.newWorkForm(row),actor:'KEEP ACTOR',reason:'KEEP REASON',...(input.form||{})};
 if(input.questions){w.questions=input.questions;w.questionResponses=a.newWorkQuestionResponses(input.questions);}
 const edit=()=>{for(const change of input.changes||[])a.updateWorkQuestion(change.id||input.questionId,change.field,change.value,change.checked);};
 if(input.action==='load')await a.loadWorkQuestions();
 if(input.action==='load-then-save'){await a.loadWorkQuestions();edit();await a.saveWorkQuestions();}
 if(input.action==='late-load') {const pending=a.loadWorkQuestions();w.selected='33333333-3333-4333-8333-333333333333';++w.detailEpoch;w.editForm.reason='KEEP OTHER WORK';resolveDeferred();await pending;}
 if(input.action==='edit'){edit();}
 if(input.action==='save'||input.action==='conflict'){edit();await a.saveWorkQuestions();if(input.action==='conflict')await a.saveWorkQuestions();}
 if(input.action==='dirty-load'){edit();await a.loadWorkQuestions();}
 if(input.action==='normal-save'){edit();await a.saveInvestigationWork('edit');}
 if(input.action==='refresh-dirty'){edit();await a.loadInvestigationWorkDetail(row.work_id);}
 if(input.action==='late-save'){edit();const pending=a.saveWorkQuestions();++w.detailEpoch;w.selected='33333333-3333-4333-8333-333333333333';w.editForm.reason='KEEP OTHER WORK';resolveDeferred();await pending;}
 a.renderInvestigationWork();process.stdout.write(JSON.stringify({work:w,requests,root:element('investigation-work-root')}));
})().catch(error=>{process.stderr.write(String(error.stack));process.exitCode=1;});
'''


def run(action="render", **values):
    payload = {"action": action, "detail": detail(), "questionId": QUESTION_ID, **values}
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(payload),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(value):
    yield value
    for child in value.get("children", []):
        yield from nodes(child)


def text(value):
    return " ".join(item.get("textContent", "") for item in nodes(value))


def changes(status="EVIDENCE_RECORDED", answer="기존 근거의 관측 범위를 기록합니다."):
    return [{"field": "status", "value": status}, {"field": "answer", "value": answer},
            {"field": "evidence", "value": "E1", "checked": True}]


def test_no_automatic_question_read_or_model_request_before_explicit_open():
    result = run()
    assert result["requests"] == []
    assert "AI 질문 체크리스트" in text(result["root"])


def test_explicit_get_binds_same_work_preserves_form_and_native_aliases():
    result = run("load", responses=[{"status": 200, "body": questions()}])
    assert result["requests"][0]["url"] == f"/api/console/investigation-work/{WORK_ID}/questions"
    assert result["requests"][0]["method"] == "GET" and len(result["requests"]) == 1
    assert result["work"]["questions"] == questions()
    assert result["work"]["editForm"]["reason"] == "KEEP REASON"
    assert "E1, K1" in text(result["root"])


@pytest.mark.parametrize("basis_scope", [None, "CURRENT_SOURCE_HEALTH", "RETAINED_OBSERVATION_AI_REVIEW_ONLY"],
                         ids=["null", "unrecognized", "observation-scope-on-case"])
def test_case_question_get_rejects_wrong_explicit_basis_scope(basis_scope):
    value = questions()
    value["basis_scope"] = basis_scope
    result = run("load", responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] is None and result["work"]["questionsError"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


@pytest.mark.parametrize("mutation", ["missing-binding", "source-unavailable", "unverified-origin"])
def test_case_scope_tag_cannot_promote_invalid_available_basis(mutation):
    value, work = questions(), detail()
    if mutation == "missing-binding":
        value["checklist"]["binding"] = None
    elif mutation == "source-unavailable":
        value["source_binding_status"] = work["work"]["source_binding_status"] = "UNAVAILABLE"
    else:
        work["work"]["context"]["origin"] = "unverified"
        work["work"]["context"]["source_origin"] = "NOT_VERIFIED"
    result = run("load", detail=work, responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] is None and result["work"]["questionsError"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


@pytest.mark.parametrize("basis_scope", ["REVIEWED_RETAINED_CASE_AI_QUESTIONS", None, "CURRENT_SOURCE_HEALTH"],
                         ids=["case-scope-on-observation", "null", "unrecognized"])
def test_observation_question_get_cannot_borrow_case_scope(basis_scope):
    value, work = questions(), detail()
    for item in [work["work"], *work["history"]]:
        item["context"].update(subject_type="observation", subject_id="obs-" + "3" * 64,
                               origin="unverified", source_origin="NOT_VERIFIED")
        # The observation renderer also reads its native container before the GET completes.
        item["context"]["native_facts"] = {
            "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
            "observed_at_utc": "2026-11-28T01:00:00Z", "incident_verdict": "UNRESOLVED",
            "observation": {"manager_alert_id": "synthetic-observation", "source_review": "NOT_VERIFIED",
                            "counts_as_accepted_alert": False},
        }
    value.update(basis_scope=basis_scope, source_binding_status="UNAVAILABLE")
    work["work"]["source_binding_status"] = "UNAVAILABLE"
    value["checklist"]["binding"].update(case_id=work["work"]["context"]["subject_id"], source_sha256="a" * 64)
    value["checklist"]["items"][0]["evidence_refs"] = ["O1", "A1"]
    result = run("load", detail=work, responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] is None and result["work"]["questionsError"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


@pytest.mark.parametrize("change", ["revision", "case", "refs", "authority"])
def test_invalid_question_binding_or_authority_never_attaches(change):
    value = questions()
    if change == "revision":
        value["work_revision"] = 2
    elif change == "case":
        value["checklist"]["binding"]["case_id"] = "other-case"
    elif change == "refs":
        value["checklist"]["items"][0]["answer_evidence_refs"] = ["FOREIGN"]
    else:
        value["authority"]["actions_created"] = 1
    result = run("load", responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] is None and result["work"]["questionsError"]


def test_late_get_cannot_replace_other_selected_work_or_its_notes():
    result = run("late-load", responses=[{"status": 200, "body": questions(), "deferred": True}])
    assert result["work"]["questions"] is None
    assert result["work"]["editForm"]["reason"] == "KEEP OTHER WORK"


def test_question_save_is_one_explicit_post_preserves_unsaved_normal_fields():
    result = run("save", questions=questions(), changes=changes(), form={"next_action": "KEEP UNSAVED NORMAL ACTION", "status": "WAITING"},
                 responses=[{"status": 200, "body": detail(2)}])
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "POST"
    payload = json.loads(result["requests"][0]["body"])
    assert payload["expected_revision"] == 1 and payload["basis_sha256"] == "c" * 64
    assert payload["actor"] == "KEEP ACTOR" and payload["reason"] == "KEEP REASON"
    assert payload["responses"][0]["answer_evidence_refs"] == ["E1"]
    assert not {"status", "next_action", "context", "binding"}.intersection(payload)
    assert result["work"]["revision"] == 2 and result["work"]["questions"] is None
    assert result["work"]["editForm"]["next_action"] == "KEEP UNSAVED NORMAL ACTION"
    assert result["work"]["editForm"]["status"] == "WAITING"


def test_revision_conflict_keeps_answers_and_never_retries_automatically():
    result = run("conflict", questions=questions(), changes=changes(), responses=[{"status": 409, "body": {"detail": "PRIVATE"}}])
    assert len(result["requests"]) == 1 and result["work"]["needsRefresh"] is True
    assert result["work"]["questionResponses"][QUESTION_ID]["answer"] == changes()[1]["value"]
    assert "PRIVATE" not in text(result["root"])


@pytest.mark.parametrize("status,answer", [("UNKNOWN", ""), ("EVIDENCE_RECORDED", ""), ("NOT_STARTED", "Unfinished note")])
def test_required_answers_or_unstarted_consistency_are_checked_before_post(status, answer):
    result = run("save", questions=questions(), changes=changes(status, answer))
    assert result["requests"] == [] and result["work"]["questionsError"]


def test_foreign_refs_cannot_be_selected_and_unsaved_questions_block_normal_save():
    result = run("normal-save", questions=questions(), changes=changes() + [{"field": "evidence", "value": "FOREIGN", "checked": True}])
    assert result["requests"] == [] and result["work"]["questionsDirty"] is True
    assert result["work"]["questionResponses"][QUESTION_ID]["answer_evidence_refs"] == ["E1"]
    assert "미저장 질문" in result["work"]["error"]


def test_dirty_question_reload_is_explicitly_blocked_instead_of_discarding_input():
    result = run("dirty-load", questions=questions(), changes=changes())
    assert result["requests"] == [] and result["work"]["questionResponses"][QUESTION_ID]["answer"]
    assert "먼저 질문 기록을 저장" in result["work"]["questionsError"]


def test_refresh_after_conflict_preserves_old_question_input_as_readonly():
    result = run("refresh-dirty", questions=questions(), changes=changes(), responses=[{"status": 200, "body": detail(2)}])
    assert result["work"]["questions"]["work_revision"] == 1
    assert result["work"]["questionResponses"][QUESTION_ID]["answer"] == changes()[1]["value"]
    assert "이전 입력을 읽기 전용" in text(result["root"])
    assert next(item for item in nodes(result["root"]) if item.get("attributes", {}).get("id") == "iw-questions-save")["disabled"] is True


def test_closed_work_and_stale_basis_are_readonly_without_authority_promotion():
    for value, work in [(questions(closed=True), detail(status="CLOSED")), (questions("STALE"), detail())]:
        result = run("save", questions=value, detail=work, changes=changes())
        assert result["requests"] == []
        assert all(item["disabled"] for item in nodes(result["root"]) if item.get("tag") == "fieldset" and item.get("className") == "iw-question-fields")
        content = text(result["root"])
        assert "원 판정·AI 검토·조치 승인" in content and "새 실측 증거가 아닙니다" in content
    assert "명시적으로 재개" in text(run(questions=questions(closed=True), detail=detail(status="CLOSED"))["root"])


def test_closed_work_question_read_is_still_allowed():
    value = questions(closed=True)
    recorded = value["checklist"]["items"][0]
    recorded.update(status="EVIDENCE_RECORDED", answer="비교한 요청의 관측 범위만 기록합니다.",
                    answer_evidence_refs=["E1"])
    unknown = {**deepcopy(recorded), "question_id": "4" * 64, "question": "실행을 확정할 추가 근거가 있나요?",
               "status": "UNKNOWN", "answer": "서버 실행의 근거는 제공 범위에서 미확인입니다.", "answer_evidence_refs": []}
    value["checklist"]["items"].append(unknown)
    result = run("load-then-save", detail=detail(status="CLOSED"), changes=changes(),
                 responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] == value and result["work"]["questionsError"] is None
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["work"]["questionResponses"][QUESTION_ID]["answer"] == recorded["answer"]
    assert result["work"]["questionResponses"][unknown["question_id"]]["answer"] == unknown["answer"]
    fieldsets = [item for item in nodes(result["root"]) if item.get("className") == "iw-question-fields"]
    assert len(fieldsets) == 2 and all(item["disabled"] for item in fieldsets)
    assert next(item for item in nodes(result["root"]) if item.get("attributes", {}).get("id") == "iw-questions-save")["disabled"] is True
    answers = {item.get("attributes", {}).get("id"): item.get("value") for item in nodes(result["root"])
               if item.get("tag") == "textarea"}
    assert answers[f"iw-question-{QUESTION_ID}-answer"] == recorded["answer"]
    assert answers[f"iw-question-{unknown['question_id']}-answer"] == unknown["answer"]
    assert "명시적으로 재개" in text(result["root"]) and result["work"]["questionsDirty"] is False


def test_temporarily_unavailable_source_keeps_previous_answers_readonly():
    value = questions("UNAVAILABLE")
    value["checklist"]["items"][0].update(status="UNKNOWN", answer="서버 근거 미확인", answer_evidence_refs=[])
    result = run("load", responses=[{"status": 200, "body": value}])
    assert result["work"]["questions"] == value and result["work"]["questionsError"] is None
    assert "서버 근거 미확인" == result["work"]["questionResponses"][QUESTION_ID]["answer"]
    assert "현재 브리핑·검토 근거를 확인하지 못했습니다" in text(result["root"])


def test_late_post_response_never_applies_to_new_selection():
    result = run("late-save", questions=questions(), changes=changes(), responses=[{"status": 200, "body": detail(2), "deferred": True}])
    assert result["work"]["revision"] == 1 and result["work"]["editForm"]["reason"] == "KEEP OTHER WORK"


def test_question_text_is_literal_and_never_injects_markup():
    value = questions(); literal = '<img src="https://example.invalid/private" onerror="run()">'
    value["checklist"]["items"][0]["question"] = literal
    result = run(questions=value)
    assert literal in text(result["root"])
    assert not any(item.get("tag") in {"script", "img", "iframe"} for item in nodes(result["root"]))
    assert not any(key.lower().startswith("on") for item in nodes(result["root"]) for key in item.get("attributes", {}))
