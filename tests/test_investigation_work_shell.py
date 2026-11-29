"""Synthetic local-work DOM/transport contracts, not actual durable store evidence."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for investigation work contract")

HARNESS = r'''
const fs=require('fs'),vm=require('vm'),input=JSON.parse(fs.readFileSync(0,'utf8'));
const elements=new Map(),requests=[],downloads=[];let resolveDeferred;
class Node{
 constructor(tag){this.tag=tag;this.tagName=tag.toUpperCase();this.children=[];this.attributes={};this.textContent='';this.className='';this.value='';this.disabled=false;this.classList={toggle:()=>{},add:()=>{}};}
 setAttribute(k,v){this.attributes[k]=String(v);if(k==='id')elements.set(v,this);}
 removeAttribute(k){delete this.attributes[k];}
 append(...items){this.children.push(...items);}
 replaceChildren(...items){this.children=items;}
 focus(){} remove(){} click(){downloads.push(this.attributes);}
 querySelector(){return new Node('span');}
 set innerHTML(_value){throw new Error('Unsafe HTML');}
 get innerHTML(){throw new Error('Unsafe HTML');}
}
const element=id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);};
const response=row=>({ok:row.status>=200&&row.status<300,status:row.status,headers:{get:()=>null},text:async()=>JSON.stringify(row.body)});
const queue=[...(input.responses||[])];
const context={Intl,Date,AbortController,URLSearchParams,performance:{now:()=>0},setTimeout:()=>1,clearTimeout:()=>{},
 history:{replaceState:()=>{}},URL:{createObjectURL:blob=>{downloads.push({markdown:blob.parts.join('')});return 'blob:fixture';},revokeObjectURL:()=>{}},
 Blob:class{constructor(parts){this.parts=parts;}},
 fetch:(url,options)=>{requests.push({url,method:options.method,headers:options.headers,body:options.body||null});
  const row=queue.shift();if(!row)throw new Error('Unexpected synthetic request');
  if(row.deferred)return new Promise(resolve=>{resolveDeferred=()=>resolve(response(row));});return Promise.resolve(response(row));},
 document:{createElement:tag=>new Node(tag),getElementById:element,querySelectorAll:()=>[],body:new Node('body')}};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[2],'utf8'),context);
const source=fs.readFileSync(process.argv[1],'utf8'),marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Initialization boundary changed');
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={state,newWorkForm,renderInvestigationWork,loadInvestigationWorkQueue,
  loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};
})();`,context);
(async()=>{try{
 const a=context.contract,w=a.state.work;
 Object.assign(w,input.work||{});
 if(input.detail){w.detail=input.detail;w.selected=input.detail.work.work_id;w.revision=input.detail.work.revision;w.writable=input.detail.writable;
  w.editForm={...a.newWorkForm(input.detail.work),...(input.form||{})};}
 if(input.registration){w.context=input.registration;w.subject=input.registration.source;w.writable=input.registration.writable;
  w.createForm={...a.newWorkForm(),...(input.form||{})};}
 if(input.action==='list')await a.loadInvestigationWorkQueue();
 if(input.action==='context'){
  a.state.view='investigation';a.state.scope='historical';a.state.detail={case:{id:input.subject.subject_id}};
  await a.openWorkRegistration(input.subject);
 }
 if(input.action==='unselected')await a.openWorkRegistration(input.subject);
 if(input.action==='create-twice'){const first=a.saveInvestigationWork('create');await a.saveInvestigationWork('create');await first;}
 if(input.action==='edit')await a.saveInvestigationWork('edit');
 if(input.action==='conflict-twice'){await a.saveInvestigationWork('edit');await a.saveInvestigationWork('edit');}
 if(input.action==='stale-list'){const first=a.loadInvestigationWorkQueue();await a.loadInvestigationWorkQueue();resolveDeferred();await first;}
 if(input.action==='stale-detail'){
  const first=a.loadInvestigationWorkDetail(input.ids[0]);await a.loadInvestigationWorkDetail(input.ids[1]);w.editForm.reason='KEEP NEW CONTEXT';resolveDeferred();await first;
 }
 if(input.action==='report')await a.downloadInvestigationWorkReport();
 await Promise.resolve();await Promise.resolve();a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({work:w,root:element('investigation-work-root'),summary:element('investigation-work-summary'),requests,downloads,
  exports:Object.keys(context.AegisInvestigationWork).sort(),frozen:Object.isFrozen(context.AegisInvestigationWork)}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def run(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps(value), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def nodes(value):
    yield value
    for child in value.get("children", []):
        yield from nodes(child)


def text(value):
    return " ".join(item.get("textContent", "") for item in nodes(value))


@pytest.fixture
def sample():
    authority = {"principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_WORK_ONLY", "actions_created": 0,
                 "approval_requests": [], "case_verdict_changed": False, "knowledge_promoted": False}
    source = {"subject_type": "case", "subject_id": "fixture-case", "origin": "measured", "source_origin": "HISTORICAL_MEASURED",
              "title": "Synthetic retained case", "source_context_sha256": "a" * 64, "evidence_refs": ["fixture-case"],
              "native_facts": {"incident_verdict": "BENIGN"}, "signals": [], "observed_at": "2026-11-27T01:00:00Z"}
    priority = {"version": "WORK_PRIORITY_V1", "level": "CONTEXT_REVIEW", "reasons": [
        {"code": "CONTEXT_UNKNOWN", "text": "중요도와 노출 범위를 확인하세요.", "evidence_refs": []}],
        "missing_criteria": ["자산 중요도", "노출 범위"], "context_authority": "LOCAL_SELF_REPORTED"}
    row = {"work_id": "11111111-1111-4111-8111-111111111111", "revision": 1, "context": source, "status": "NEW",
           "actor": "Synthetic analyst", "reason": "Explicit registration", "assignee": None, "next_action": None,
           "closure_summary": None, "manual_criticality": "UNKNOWN", "exposure": "UNKNOWN", "context_reason": None,
           "priority": priority, "recorded_at_utc": "2026-11-27T02:00:00Z", "created_at_utc": "2026-11-27T02:00:00Z"}
    view = {**deepcopy(row), "updated_at_utc": row["recorded_at_utc"], "source_binding_status": "CURRENT",
            "current_context_sha256": "a" * 64, "recorded_priority": deepcopy(priority)}
    common = {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "store_status": "AVAILABLE", "writable": True, "authority": authority}
    return {"detail": {**deepcopy(common), "work": view, "history": [row]},
            "list": {**deepcopy(common), "works": [deepcopy(view)], "counts": {"total": 1, "new": 1, "in_progress": 0, "waiting": 0, "closed": 0}, "priority_policy_version": "WORK_PRIORITY_V1"},
            "context": {**deepcopy(common), "source": deepcopy(source), "existing_work_id": None}}


def test_empty_unknown_queue_does_not_auto_register_retained_sources_or_post():
    result = run({})
    assert result["requests"] == []
    assert "미확인" in text(result["summary"]) and "전체 0" not in text(result["summary"])
    assert "자동 등록하지 않습니다" in text(result["root"])
    assert result["frozen"] is True and result["exports"] == ["render", "renderSummary"]


def test_queue_reads_server_counts_and_explainable_priority_without_mutation(sample):
    result = run({"action": "list", "detail": sample["detail"], "responses": [{"status": 200, "body": sample["list"]}]})
    assert [r["method"] for r in result["requests"]] == ["GET"]
    assert "전체 1" in text(result["summary"]) and "미착수 1" in text(result["summary"])
    assert "조사 맥락 확인" in text(result["root"]) and "중요도와 노출 범위를 확인하세요" in text(result["root"])
    assert "운영 조치 승인이 아닙니다" in text(result["root"])
    assert result["work"]["detail"]["history"] == sample["detail"]["history"]


def test_selected_case_registration_loads_server_context_only_and_unselected_is_rejected(sample):
    subject = {key: sample["context"]["source"][key] for key in ["subject_type", "subject_id", "origin"]}
    result = run({"action": "context", "subject": subject, "responses": [
        {"status": 200, "body": sample["list"]}, {"status": 200, "body": sample["context"]}]})
    assert all(row["method"] == "GET" for row in result["requests"])
    assert result["work"]["context"]["source"]["source_context_sha256"] == "a" * 64
    assert "subject_type=case" in result["requests"][1]["url"]
    assert run({"action": "unselected", "subject": subject})["requests"] == []


def test_create_is_explicit_single_post_without_client_source_facts_or_default_historical_tasks(sample):
    result = run({"action": "create-twice", "registration": sample["context"], "form": {"actor": "Analyst", "reason": "Look at source"},
                  "responses": [{"status": 200, "body": sample["detail"]}, {"status": 200, "body": sample["list"]}]})
    posts = [row for row in result["requests"] if row["method"] == "POST"]
    assert len(posts) == 1 and posts[0]["headers"]["X-Aegis-Review"] == "local"
    body = json.loads(posts[0]["body"])
    assert body["subject_id"] == "fixture-case" and body["origin"] == "measured"
    assert not {"source", "context", "source_context_sha256", "priority", "native_facts", "status"}.intersection(body)


def test_revision_conflict_preserves_form_blocks_automatic_retry_and_requires_fresh_read(sample):
    form = {"actor": "New analyst", "reason": "KEEP THIS REASON", "status": "WAITING", "next_action": "Compare evidence"}
    result = run({"action": "conflict-twice", "detail": sample["detail"], "form": form,
                  "responses": [{"status": 409, "body": {"detail": "PRIVATE_DATA"}}]})
    assert len(result["requests"]) == 1 and json.loads(result["requests"][0]["body"])["expected_revision"] == 1
    assert result["work"]["needsRefresh"] is True and result["work"]["editForm"]["reason"] == form["reason"]
    assert "PRIVATE_DATA" not in text(result["root"])


def test_closure_and_nonunknown_manual_context_need_explicit_reasons_before_post(sample):
    for fields in [{"status": "CLOSED"}, {"manual_criticality": "CRITICAL"}, {"exposure": "EXTERNAL"}]:
        result = run({"action": "edit", "detail": sample["detail"], "form": {"actor": "Analyst", "reason": "Review", **fields}})
        assert result["requests"] == []
        assert "필요한 종료 요약·맥락 근거" in result["work"]["error"]


def test_reopening_clears_sent_closure_and_retains_rejected_input_without_retry(sample):
    result = run({"action": "edit", "detail": sample["detail"],
                  "form": {"actor": "Analyst", "reason": "Reopen", "status": "IN_PROGRESS", "closure_summary": "OLD CLOSURE"},
                  "responses": [{"status": 422, "body": {"detail": "PRIVATE_VALIDATION"}}]})
    assert len(result["requests"]) == 1
    assert json.loads(result["requests"][0]["body"])["closure_summary"] is None
    assert result["work"]["editForm"]["reason"] == "Reopen"
    assert result["work"]["needsRefresh"] is False
    assert "PRIVATE_VALIDATION" not in text(result["root"])


def test_late_old_detail_cannot_replace_new_subject_or_unsaved_form(sample):
    second = deepcopy(sample["detail"])
    second["work"]["work_id"] = second["history"][0]["work_id"] = "22222222-2222-4222-8222-222222222222"
    second["work"]["context"]["subject_id"] = second["history"][0]["context"]["subject_id"] = "second-case"
    result = run({"action": "stale-detail", "ids": [sample["detail"]["work"]["work_id"], second["work"]["work_id"]],
                  "responses": [{"status": 200, "body": sample["detail"], "deferred": True}, {"status": 200, "body": second}]})
    assert result["work"]["detail"]["work"]["context"]["subject_id"] == "second-case"
    assert result["work"]["editForm"]["reason"] == "KEEP NEW CONTEXT"


def test_source_changed_priority_warns_instead_of_showing_original_priority_as_current(sample):
    detail = deepcopy(sample["detail"])
    detail["work"]["source_binding_status"] = "STALE"
    detail["work"]["priority"]["level"] = "SOURCE_REVIEW"
    result = run({"detail": detail})
    assert "원천 재확인" in text(result["root"]) and "현재 맥락이 다릅니다" in text(result["root"])
    assert "보존된 우선순위: 조사 맥락 확인" in text(result["root"])
    assert result["requests"] == []


def test_markup_is_literal_no_inline_handlers_and_history_never_becomes_operational_approval(sample):
    detail = deepcopy(sample["detail"])
    literal = '<img src="https://example.invalid/private" onerror="runTool()">'
    detail["work"]["context"]["title"] = literal
    result = run({"detail": detail, "form": {"actor": literal, "reason": "Saved form"}})
    assert any(item.get("textContent") == literal for item in nodes(result["root"]))
    assert not any(item.get("tag") in {"img", "script", "iframe"} for item in nodes(result["root"]))
    assert not any(key == "style" or key.lower().startswith("on") for item in nodes(result["root"]) for key in item.get("attributes", {}))
    assert "인증된 신원이 아닙니다" in text(result["root"]) and "운영 승인은 별도로 유지" in text(result["root"])
    assert result["requests"] == []


def test_separate_work_report_is_explicit_get_and_does_not_replace_native_report(sample):
    report = {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "work_id": sample["detail"]["work"]["work_id"],
              "report_markdown": "# Work appendix\\nOriginal record remains separate", "report_sha256": "c" * 64,
              "base_report_sha256": None, "source_binding_status": "CURRENT", "authority": sample["detail"]["authority"]}
    result = run({"action": "report", "detail": sample["detail"], "responses": [{"status": 200, "body": report}]})
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/report")
    assert result["downloads"][0]["markdown"] == report["report_markdown"]
    assert result["work"]["detail"]["work"]["context"] == sample["detail"]["work"]["context"]
