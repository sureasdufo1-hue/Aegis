"""SYNTHETIC DOM/transport fixtures; never browser, measured-case, or model acceptance."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for console DOM contract")

HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Console initialization boundary changed');
const elements=new Map(),requests=[];
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';}
 setAttribute(k,v){this.attributes[k]=v;if(k==='id')elements.set(v,this);}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 focus(){this.focused=true;}
}
const response=row=>({ok:row.status>=200&&row.status<300,status:row.status,
 headers:{get:()=>null},text:async()=>JSON.stringify(row.body)});
let resolveDeferred;
const queue=[...(input.responses||[])];
const context={Intl,Date,AbortController,performance:{now:()=>0},
 setTimeout:()=>1,clearTimeout:()=>{},
 fetch:(url,options)=>{
  requests.push({url,method:options.method,headers:options.headers,body:options.body||null});
  const row=queue.shift();if(!row)throw new Error('Unexpected fixture request');
  if(row.deferred)return new Promise(resolve=>{resolveDeferred=()=>resolve(response(row));});
  return Promise.resolve(response(row));
 },document:{createElement:tag=>new Node(tag),getElementById:id=>elements.get(id)||null}};
elements.set('announcer',new Node('fixture'));
elements.set('case-report-markdown',new Node('pre'));
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={validateImprovementEnvelope,caseImprovementSection,loadCaseImprovements,
 createCaseImprovement,resetCaseImprovements,state};
})();`,context);
(async()=>{
 try{
  const a=context.contract;
  a.state.scope='historical';a.state.selectedCase=input.detail.case.id;a.state.detail=input.detail;
  a.state.improvements={caseId:input.detail.case.id,loading:false,data:null,error:null,notice:null,kind:input.kind||''};
  if(input.envelope)a.state.improvements.data=a.validateImprovementEnvelope(input.envelope,input.detail);
  if(input.aiPending)a.state.aiMutations.add(input.detail.case.id);
  if(input.action==='load')await a.loadCaseImprovements();
  if(input.action==='create')await a.createCaseImprovement();
  if(input.action==='create-twice'){
   const first=a.createCaseImprovement();await a.createCaseImprovement();await first;
  }
  if(input.action==='late-load'||input.action==='late-create'){
   const first=input.action==='late-load'?a.loadCaseImprovements():a.createCaseImprovement();
   a.resetCaseImprovements();a.state.selectedCase='diagnostic-20261124';
   a.state.detail={case:{id:'diagnostic-20261124'}};
   resolveDeferred();await first;
  }
  const section=a.state.detail.intelligence?a.caseImprovementSection():null;
  process.stdout.write(JSON.stringify({section,requests,improvements:a.state.improvements,pending:[...a.state.improvementMutations],
   report:a.state.detail.report_markdown,reportPreview:elements.get('case-report-markdown').textContent}));
 }catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}
})();
'''


def run(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(value),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(root):
    if not isinstance(root, dict):
        return
    yield root
    for child in root.get("children", []):
        yield from nodes(child)


def text(root):
    return " ".join(item.get("textContent", "") for item in nodes(root))


@pytest.fixture
def fixture():
    case_id = "web-sql-20261125"
    review_id = "11111111-1111-4111-8111-111111111111"
    return {"detail": {"case": {"id": case_id, "evidence_id": "SYNTHETIC-EVIDENCE"},
        "alerts": [], "evidence": [], "intelligence": {"facts": [
            {"text": "SYNTHETIC supplied fact", "evidence_refs": ["SYNTHETIC-EVIDENCE"]}]}},
        "kind": "PLAYBOOK_UPDATE", "envelope": {"case_id": case_id,
            "source_status": "AVAILABLE", "writable": True,
            "basis": {"draft_sha256": "a" * 64, "review_id": review_id,
                "review_decision": "ACCEPT", "reviewer_trust": "LOCAL_SELF_REPORTED",
                "allowed_kinds": ["PLAYBOOK_UPDATE"]},
            "candidates": [], "limitations": ["합성 UI 시험이며 실측 검증이 아닙니다."]}}


def candidate(fixture):
    basis = fixture["envelope"]["basis"]
    return {"candidate_id": "c" * 64, "schema_version": 1,
        "scope": "REVIEWED_CASE_IMPROVEMENT_CANDIDATE", "origin": "HISTORICAL_MEASURED",
        "case_id": fixture["detail"]["case"]["id"], "kind": "PLAYBOOK_UPDATE",
        "status": "PROPOSAL_ONLY", "applied": False, "actions_created": 0,
        "knowledge_promoted": False, "case_verdict_changed": False,
        "source_sha256": "1" * 64, "draft_sha256": basis["draft_sha256"],
        "input_sha256": "b" * 64, "runtime_proof_sha256": "d" * 64,
        "review_id": basis["review_id"], "review_entry_sha256": "e" * 64,
        "reviewer": "합성 검토자", "reviewer_trust": "LOCAL_SELF_REPORTED",
        "evidence_refs": ["SYNTHETIC-EVIDENCE"], "lesson": "합성 관측의 교훈입니다.",
        "proposed_change": "조사 절차의 근거 확인 단계를 개선합니다.",
        "expected_result": "동일한 합성 자료에서 원천·분류 판정의 주체를 구분합니다.",
        "playbook": {"path": "playbooks/03_web_attack_investigation.md", "sha256": "f" * 64},
        "created_at_utc": "2026-11-26T06:00:00.000000Z", "binding_status": "CURRENT",
        "binding_reason": "합성 현재 연결"}


def test_render_is_explicit_proposal_only_and_never_writes_or_runs_model(fixture):
    fixture["envelope"]["candidates"] = [candidate(fixture)]
    result = run(fixture)
    assert not result.get("rejected"), result
    content = text(result["section"])
    for label in ("검토 기반 개선 후보", "PROPOSAL_ONLY", "applied=false", "후속 검증 기준",
                  "조치 생성 0", "지식 승격 없음", "사건 판정 변경 없음", "LOCAL_SELF_REPORTED"):
        assert label in content
    assert result["requests"] == []
    controls = list(nodes(result["section"]))
    assert {item["attributes"].get("for") for item in controls if item["tag"] == "label"} == {"case-improvement-kind"}
    assert not any(item["tag"] in {"textarea", "input", "script"} for item in controls)
    assert any(item["tag"] == "a" and item["attributes"].get("href") ==
        "/api/console/playbooks/03-web-attack?sha256=" + "f" * 64 for item in controls)


def test_get_empty_is_read_only_query_and_does_not_generate_candidate(fixture):
    fixture.update(action="load", responses=[{"status": 200, "body": fixture["envelope"]}])
    result = run(fixture)
    assert not result.get("rejected"), result
    assert [request["method"] for request in result["requests"]] == ["GET"]
    assert "보존된 개선 후보가 없습니다." in text(result["section"])


def test_explicit_create_posts_only_current_basis_and_kind_once(fixture):
    reply = deepcopy(fixture["envelope"])
    reply["candidates"] = [candidate(fixture)]
    reply["report_markdown"] = "# SYNTHETIC fresh report\nCandidate " + "c" * 64
    fixture.update(action="create-twice", responses=[{"status": 201, "body": reply}])
    result = run(fixture)
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 1
    request = result["requests"][0]
    assert request["method"] == "POST"
    assert request["headers"]["X-Aegis-Review"] == "local"
    assert request["headers"]["Content-Type"] == "application/json"
    assert json.loads(request["body"]) == {"draft_sha256": "a" * 64,
        "review_id": "11111111-1111-4111-8111-111111111111", "kind": "PLAYBOOK_UPDATE"}
    assert result["pending"] == []
    assert result["report"] == reply["report_markdown"]
    assert result["reportPreview"] == reply["report_markdown"]


@pytest.mark.parametrize("action", ["late-load", "late-create"])
def test_late_response_cannot_replace_another_case(fixture, action):
    fixture.update(action=action, responses=[{"status": 200, "body": fixture["envelope"], "deferred": True}])
    result = run(fixture)
    assert not result.get("rejected"), result
    assert result["improvements"] is None and result["section"] is None
    assert len(result["requests"]) == 1 and result["pending"] == []


@pytest.mark.parametrize("decision,source,basis_present", [("REJECT", "AVAILABLE", True),
    ("ACCEPT", "UNAVAILABLE", False), ("ACCEPT", "AVAILABLE", False)])
def test_rejected_missing_or_unavailable_basis_is_read_only(fixture, decision, source, basis_present):
    fixture["envelope"]["writable"] = False
    fixture["envelope"]["source_status"] = source
    if basis_present:
        fixture["envelope"]["basis"]["review_decision"] = decision
    else:
        fixture["envelope"]["basis"] = None
    fixture["action"] = "create"
    result = run(fixture)
    assert not result.get("rejected"), result
    assert result["requests"] == []
    assert not any(item["tag"] == "form" for item in nodes(result["section"]))


def test_stale_candidate_keeps_historical_refs_and_cannot_be_applied(fixture):
    item = candidate(fixture)
    item.update(binding_status="STALE", binding_reason="최근 검토가 기각되었습니다.", evidence_refs=["SYNTHETIC-OLD-REF"])
    fixture["envelope"].update(writable=False, candidates=[item])
    fixture["envelope"]["basis"]["review_decision"] = "REJECT"
    result = run(fixture)
    assert not result.get("rejected"), result
    content = text(result["section"])
    assert "이전 근거 · 읽기 전용" in content and "최근 검토가 기각되었습니다." in content
    assert "SYNTHETIC-OLD-REF" in content and "PROPOSAL_ONLY" in content
    assert not any(item["tag"] == "form" for item in nodes(result["section"]))


def test_rejected_write_requires_fresh_get_before_another_write(fixture):
    fixture.update(action="create-twice", responses=[{"status": 409, "body": {"detail": "fixture"}}])
    result = run(fixture)
    assert len(result["requests"]) == 1
    assert result["improvements"]["data"] is None
    assert "다시 조회해 주세요." in text(result["section"])


def test_candidate_write_without_fresh_report_is_not_reported_as_success(fixture):
    reply = deepcopy(fixture["envelope"])
    reply["candidates"] = [candidate(fixture)]
    fixture.update(action="create", responses=[{"status": 201, "body": reply}])
    result = run(fixture)
    assert len(result["requests"]) == 1
    assert result["improvements"]["data"] is None
    assert "개선 후보를 보존했습니다." not in text(result["section"])


def test_missing_kind_and_pending_ai_review_do_not_dispatch(fixture):
    fixture.update(action="create", kind="")
    result = run(fixture)
    assert result["requests"] == [] and "유형을 선택해 주세요." in text(result["section"])
    fixture.update(kind="PLAYBOOK_UPDATE", aiPending=True)
    result = run(fixture)
    assert result["requests"] == []
    assert next(item for item in nodes(result["section"]) if item["tag"] == "fieldset")["disabled"] is True


@pytest.mark.parametrize("field,value", [("applied", True), ("status", "PASS"), ("actions_created", 1),
    ("knowledge_promoted", True), ("case_verdict_changed", True), ("review_id", "22222222-2222-4222-8222-222222222222"),
    ("evidence_refs", ["SYNTHETIC-UNRELATED"]), ("source_sha256", "not-a-sha")])
def test_unbound_or_promoted_candidate_response_is_rejected(fixture, field, value):
    item = candidate(fixture)
    item[field] = value
    fixture["envelope"]["candidates"] = [item]
    result = run(fixture)
    assert result.get("rejected") is True


def test_unknown_playbook_and_web_tuning_are_rejected(fixture):
    fixture["envelope"]["candidates"] = [candidate(fixture)]
    fixture["envelope"]["candidates"][0]["playbook"]["path"] = "../../private.txt"
    assert run(fixture).get("rejected") is True
    fixture["envelope"]["candidates"] = []
    fixture["envelope"]["basis"]["allowed_kinds"].append("DETECTION_TUNING")
    assert run(fixture).get("rejected") is True


def test_source_text_is_rendered_as_text_not_markup(fixture):
    item = candidate(fixture)
    item["lesson"] = '<img src=x onerror="window.changed=true">'
    fixture["envelope"]["candidates"] = [item]
    result = run(fixture)
    assert not result.get("rejected"), result
    assert item["lesson"] in text(result["section"])
    assert not any(item["tag"] in {"img", "script"} for item in nodes(result["section"]))
