"""Synthetic handoff controller contracts; no model, Lab traffic or live gate."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
WORK_ID = "cf22b265-d06c-4a0c-b1e1-6308073f2005"
AUTHORITY = {"principal_trust": "LOCAL_SELF_REPORTED", "scope": "INVESTIGATION_WORK_ONLY",
             "actions_created": 0, "approval_requests": [], "case_verdict_changed": False,
             "knowledge_promoted": False}
ROW = {"work_id": WORK_ID, "revision": 4, "status": "CLOSED", "source_binding_status": "CURRENT",
       "context": {"subject_type": "case", "subject_id": "web-sql-20261126-01", "origin": "measured",
                   "title": "Synthetic retained case", "source_context_sha256": "a" * 64,
                   "evidence_refs": ["EV-SYNTHETIC-1"]}}


def dto():
    return {"scope": "LOCAL_INVESTIGATION_WORK_ONLY", "authority": deepcopy(AUTHORITY),
            "work_id": WORK_ID, "work_revision": 4, "source_context_sha256": "a" * 64,
            "source_binding_status": "CURRENT", "handoff": {
                "status": "AVAILABLE", "subject": {key: ROW["context"][key] for key in
                                                   ("subject_type", "subject_id", "origin", "title")},
                "steps": [{"id": "compare-controls", "title": "후속 조사", "text": "정상과 승인 표식의 차이를 검토합니다.",
                           "evidence_refs": ["EV-SYNTHETIC-1"]}],
                "proposal": {"lesson": "원 판정을 유지합니다.", "text": "분류 설명 개선을 검토합니다.",
                             "evidence_refs": ["EV-SYNTHETIC-1"], "status": "PROPOSAL_ONLY", "applied": False},
                "retest": {"status": "PLANNING_ONLY", "results_available": False, "criteria": []},
                "candidate_review": {"status": "NOT_SUPPORTED", "writable": False,
                                     "candidate_count": None, "case_id": None}, "linked_cases": []}}


HARNESS = r'''
const fs=require('fs'),vm=require('vm'),input=JSON.parse(fs.readFileSync(0,'utf8')),requests=[];
let resolveDeferred;
const element={replaceChildren(){},focus(){}};
const context={Intl,Date,AbortController,URLSearchParams,setTimeout:()=>1,clearTimeout(){},
 document:{getElementById:()=>element,createElement:()=>element,querySelectorAll:()=>[]},
 AegisInvestigationWork:{render(){},renderSummary(){}},
 fetch:(url,options)=>{requests.push({url,method:options.method,body:options.body||null});
  const response={ok:true,status:200,headers:{get:()=>null},text:async()=>JSON.stringify(input.response)};
  return input.deferred?new Promise(resolve=>{resolveDeferred=()=>resolve(response);}):Promise.resolve(response);}};
vm.createContext(context);
const source=fs.readFileSync(process.argv[1],'utf8');
vm.runInContext(source.split('    document.addEventListener("click", event => {')[0]+`
 globalThis.contract={state,newWorkForm,loadWorkHandoff,useWorkHandoffStep,resetWorkHandoff};
})();`,context);
(async()=>{const a=context.contract,w=a.state.work;
 a.state.view='work';w.selected=input.row.work_id;w.detail={work:input.row};w.revision=input.row.revision;w.writable=true;
 w.editForm={...a.newWorkForm(input.row),actor:'KEEP ACTOR',reason:'KEEP REASON',next_action:input.existing||''};
 if(input.action==='load')await a.loadWorkHandoff();
 if(input.action==='late'){
  const pending=a.loadWorkHandoff();w.selected='988d42ce-a706-40ab-b80e-2d1f1d9d9105';
  ++w.detailEpoch;w.editForm.next_action='KEEP OTHER WORK';resolveDeferred();await pending;
 }
 if(input.action==='use'){
  w.handoff=input.response;a.useWorkHandoffStep('compare-controls');
  if(input.twice)a.useWorkHandoffStep('compare-controls');
 }
 process.stdout.write(JSON.stringify({work:w,requests}));
})().catch(error=>{process.stderr.write(String(error.stack));process.exitCode=1;});
'''


def run(action, response=None, **values):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js")],
                            input=json.dumps({"action": action, "row": deepcopy(ROW), "response": response or dto(), **values}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_explicit_read_binds_same_work_without_changing_unsaved_input():
    result = run("load", existing="KEEP NOTES")
    assert result["requests"] == [{"url": f"/api/console/investigation-work/{WORK_ID}/handoff", "method": "GET", "body": None}]
    assert result["work"]["handoff"] == dto()
    assert result["work"]["editForm"]["next_action"] == "KEEP NOTES"


def test_late_response_cannot_attach_to_other_work_or_replace_its_input():
    result = run("late", deferred=True)
    assert result["work"]["handoff"] is None
    assert result["work"]["editForm"]["next_action"] == "KEEP OTHER WORK"


@pytest.mark.parametrize("change", ["revision", "subject", "refs", "review", "result", "approval"])
def test_foreign_or_unsupported_authority_is_rejected(change):
    value = dto()
    if change == "revision":
        value["work_revision"] = 3
    elif change == "subject":
        value["handoff"]["subject"]["subject_id"] = "web-sql-20261125"
    elif change == "refs":
        value["handoff"]["steps"][0]["evidence_refs"] = ["UNRELATED-EVIDENCE"]
    elif change == "review":
        value["handoff"]["candidate_review"] = {"status": "AVAILABLE", "writable": True,
                                                  "candidate_count": 1, "case_id": "web-sql-20261125"}
    elif change == "result":
        value["handoff"]["retest"]["results_available"] = True
    else:
        value["authority"]["actions_created"] = 1
    result = run("load", value)
    assert result["work"]["handoff"] is None and result["work"]["handoffError"]
    assert len(result["requests"]) == 1


def test_explicit_step_appends_once_to_unsaved_notes_without_post_or_approval():
    result = run("use", existing="KEEP NOTES", twice=True)
    form = result["work"]["editForm"]
    assert form["next_action"].startswith("KEEP NOTES\n\n")
    assert form["next_action"].count("후속 조사 참조:") == 1
    assert f"{WORK_ID} / 개정 4 / compare-controls" in form["next_action"]
    assert form["actor"] == "KEEP ACTOR" and form["reason"] == "KEEP REASON" and form["status"] == "CLOSED"
    assert result["requests"] == []


def test_overlong_note_keeps_existing_text_instead_of_truncating_or_saving():
    value = "기" * 990
    result = run("use", existing=value)
    assert result["work"]["editForm"]["next_action"] == value
    assert result["work"]["handoffError"] and result["requests"] == []
