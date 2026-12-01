"""SYNTHETIC DOM/transport fixtures, never native AI or browser acceptance."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for existing DOM contract pattern")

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
  const row=queue.shift();
  if(!row)throw new Error('Unexpected fixture network request');
  if(row.deferred)return new Promise(resolve=>{resolveDeferred=()=>resolve(response(row));});
  return Promise.resolve(response(row));
 },
 document:{createElement:tag=>new Node(tag),getElementById:id=>elements.get(id)||null}
};
elements.set('announcer',new Node('fixture'));
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={validateAIEnvelope,caseAISection,loadCaseAI,generateCaseAI,saveCaseAIReview,resetCaseAI,state};
})();`,context);
(async()=>{
 try{
  const a=context.contract;
  a.state.scope='historical';a.state.selectedCase=input.detail.case.id;a.state.detail=input.detail;
  a.state.ai={caseId:input.detail.case.id,loading:false,data:null,error:null,notice:null,
   form:{reviewer:'',reason:'',corrected_summary:'',decision:''}};
  if(input.envelope)a.state.ai.data=a.validateAIEnvelope(input.envelope,input.detail);
  if(input.form)Object.assign(a.state.ai.form,input.form);
  if(input.action==='load')await a.loadCaseAI();
  if(input.action==='generate-twice'){
   const first=a.generateCaseAI();await a.generateCaseAI();await first;
  }
  if(input.action==='late-generation'){
   const first=a.generateCaseAI();
   a.resetCaseAI();a.state.selectedCase='diagnostic-20261124';
   a.state.detail={case:{id:'diagnostic-20261124'}};
   resolveDeferred();await first;
  }
  if(input.action==='review')await a.saveCaseAIReview();
  const section=a.state.detail.intelligence?a.caseAISection():null;
  process.stdout.write(JSON.stringify({section,requests,ai:a.state.ai,pending:[...a.state.aiMutations]}));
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
    return {"detail": {"case": {"id": case_id}, "intelligence": {"facts": [
        {"text": "SYNTHETIC supplied fact", "evidence_refs": ["SYNTHETIC-EVIDENCE"]}]}},
        "envelope": {"status": "draft", "ai_draft": {"case_id": case_id,
            "source_origin": "HISTORICAL_MEASURED", "model_executed": True,
            "draft_sha256": "a" * 64, "input_sha256": "b" * 64,
            "review_status": "NOT_REVIEWED", "actions_created": 0,
            "approval_requests": [], "global_gates": "BLOCKED", "review_writable": True,
            "review": None, "analysis": {"incident_id": case_id,
                "summary": "합성 UI 시험용 미검토 요약입니다.", "observed_facts": ["SYNTHETIC supplied fact"],
                "hypotheses": [], "unknowns": ["현재 상태는 미확인입니다."],
                "recommended_investigations": ["제공된 자료를 읽기 전용으로 대조합니다."],
                "evidence_refs": ["SYNTHETIC-EVIDENCE"], "knowledge_refs": [],
                "attack_mapping": [], "risk_assessment": None, "recommended_actions": [],
                "model_info": {"model_executed": True, "model_identity_verified": True,
                    "is_mock": False, "actions_created": 0, "tools_executed": 0,
                    "model_name": "SYNTHETIC-NOT-A-MODEL", "prompt_version": "SYNTHETIC-UI-ONLY"}}}}}


def reviewed(fixture, decision="ACCEPT"):
    result = deepcopy(fixture["envelope"])
    draft = result["ai_draft"]
    draft["review_status"] = "ACCEPTED" if decision == "ACCEPT" else "REJECTED"
    draft["review"] = {"review_id": "SYNTHETIC-REVIEW-ID", "case_id": draft["case_id"],
        "draft_sha256": draft["draft_sha256"], "input_sha256": draft["input_sha256"],
        "decision": decision, "reviewer": "합성 검토자", "reason": "합성 시험의 근거를 대조했습니다.",
        "corrected_summary": "검토자가 별도로 작성한 합성 수정 요약입니다.",
        "recorded_at_utc": "2026-11-26T06:00:00.000000Z", "principal_trust": "LOCAL_SELF_REPORTED"}
    return result


def test_separate_draft_review_panel_preserves_source_boundary_and_does_not_generate(fixture):
    result = run(fixture)
    assert not result.get("rejected"), result
    content = text(result["section"])
    for label in ("AI 조사 초안과 검토", "기존 판정과 별도 보존", "관측 사실", "미확인 항목", "분석가 검토 기록", "검토 사유"):
        assert label in content
    assert fixture["envelope"]["ai_draft"]["analysis"]["summary"] in content
    assert "자동으로 반복하지 않습니다." in content and "원문 payload는 입력하지 마세요." in content
    assert result["requests"] == []
    controls = list(nodes(result["section"]))
    labels = {item["attributes"].get("for") for item in controls if item["tag"] == "label"}
    assert {"ai-review-decision", "ai-review-reviewer", "ai-review-reason", "ai-review-corrected_summary"} <= labels
    assert next(item for item in controls if item["attributes"].get("id") == "ai-review-reviewer")["attributes"]["maxlength"] == "80"


def test_source_selected_diagnostic_summary_is_not_claimed_as_free_model_writing(fixture):
    fixture["envelope"]["ai_draft"]["analysis"]["model_info"]["summary_generation_mode"] = "EXACT_REVIEWED_ATTRIBUTION_SELECTION"
    result = run(fixture)
    assert not result.get("rejected"), result
    content = text(result["section"])
    assert "입력 근거에서 선택한 진단 요약" in content
    assert "모델이 새 판정을 생성한 문장이 아닙니다." in content
    assert "모델이 작성한 초안" not in content


def test_read_only_review_path_has_no_save_form_and_makes_no_write_request(fixture):
    fixture["envelope"]["ai_draft"]["review_writable"] = False
    fixture["action"] = "review"
    result = run(fixture)
    assert "읽기 전용입니다." in text(result["section"])
    assert not any(item["tag"] == "form" for item in nodes(result["section"]))
    assert result["requests"] == []


def test_server_input_knowledge_is_distinct_from_model_generated_citations(fixture):
    analysis = fixture["envelope"]["ai_draft"]["analysis"]
    analysis["knowledge_refs"] = []
    analysis["model_info"]["knowledge_input_refs"] = [{"chunk_id": "SYNTHETIC-chunk", "document_title": "합성 입력 문서",
        "sha256": "c" * 64, "file_path": "PRIVATE_PATH_NOT_FOR_UI", "source_version": "SYNTHETIC"}]
    result = run(fixture)
    assert not result.get("rejected"), result
    content = text(result["section"])
    assert "입력으로 전달한 검토 지식" in content and "정확히 이해했다는 증거는 아닙니다." in content
    assert "인용한 검토 지식" not in content and "PRIVATE_PATH_NOT_FOR_UI" not in content


def test_cached_get_missing_is_empty_and_does_not_fall_back_to_generation(fixture):
    fixture.update(action="load", responses=[{"status": 404, "body": {"detail": "fixture"}}])
    result = run(fixture)
    assert result["ai"]["data"] is None
    assert [item["method"] for item in result["requests"]] == ["GET"]
    assert "표시할 검증된 AI 초안이 없습니다." in text(result["section"])


def test_explicit_generation_prevents_duplicate_dispatch_and_preserves_unreviewed_status(fixture):
    fixture.update(action="generate-twice", responses=[{"status": 200, "body": fixture["envelope"]}])
    result = run(fixture)
    assert [item["method"] for item in result["requests"]] == ["POST"]
    assert result["requests"][0]["headers"]["X-Aegis-Review"] == "local"
    assert result["requests"][0]["headers"]["Content-Type"] == "application/json"
    assert result["ai"]["data"]["draft"]["review_status"] == "NOT_REVIEWED"
    assert result["pending"] == []


def test_late_generation_after_case_switch_cannot_replace_other_case(fixture):
    fixture.update(action="late-generation", responses=[{"status": 200, "body": fixture["envelope"], "deferred": True}])
    result = run(fixture)
    assert result["ai"] is None and result["section"] is None
    assert len(result["requests"]) == 1 and result["pending"] == []


def test_review_posts_exact_draft_binding_and_separate_correction_with_local_header(fixture):
    fixture.update(action="review", form={"reviewer": "합성 검토자", "reason": "합성 근거를 대조했습니다.",
        "corrected_summary": "별도 수정 요약", "decision": "ACCEPT"}, responses=[{"status": 200, "body": reviewed(fixture)}])
    result = run(fixture)
    assert not result.get("rejected"), result
    request = result["requests"][0]
    assert request["url"].endswith("/ai-analysis/review") and request["method"] == "POST"
    assert request["headers"]["X-Aegis-Review"] == "local"
    payload = json.loads(request["body"])
    assert payload["draft_sha256"] == "a" * 64 and payload["previous_review_id"] is None
    assert payload["corrected_summary"] == "별도 수정 요약" and payload["decision"] == "ACCEPT"
    content = text(result["section"])
    assert fixture["envelope"]["ai_draft"]["analysis"]["summary"] in content
    assert "검토자가 수정한 요약" in content and "채택 · 로컬 검토" in content
    assert "인증된 사용자 신원 증명이 아닙니다." in content


def test_review_conflict_discards_stale_ui_draft_and_does_not_retry(fixture):
    fixture.update(action="review", form={"reviewer": "합성 검토자", "reason": "합성 검토 사유", "decision": "REJECT"},
        responses=[{"status": 409, "body": {"detail": "PRIVATE_ERROR_MUST_NOT_RENDER"}}])
    result = run(fixture)
    assert len(result["requests"]) == 1 and result["ai"]["data"] is None
    content = text(result["section"])
    assert "다시 조회한 뒤 검토해 주세요." in content
    assert "PRIVATE_ERROR_MUST_NOT_RENDER" not in content


@pytest.mark.parametrize("change", ["foreign-case", "bad-digest", "current-origin", "mock", "actions", "mapping", "risk", "unbound-ref", "unbacked-review"])
def test_unbound_or_promoted_draft_is_rejected_before_display(fixture, change):
    draft = fixture["envelope"]["ai_draft"]
    analysis = draft["analysis"]
    if change == "foreign-case": draft["case_id"] = "foreign-case"
    elif change == "bad-digest": draft["draft_sha256"] = "PRIVATE_BAD_DIGEST"
    elif change == "current-origin": draft["source_origin"] = "CURRENT"
    elif change == "mock": analysis["model_info"]["is_mock"] = True
    elif change == "actions": draft["actions_created"] = 1
    elif change == "mapping": analysis["attack_mapping"] = [{"technique_id": "T1190"}]
    elif change == "risk": analysis["risk_assessment"] = {"level": "HIGH"}
    elif change == "unbound-ref": analysis["evidence_refs"] = ["PRIVATE_UNBOUND_REFERENCE"]
    elif change == "unbacked-review": draft["review_status"] = "ACCEPTED"
    result = run(fixture)
    assert result.get("rejected") is True
    assert "PRIVATE_" not in result["message"]


def test_model_and_reviewer_text_are_literal_dom_text_not_executable_markup(fixture):
    envelope = reviewed(fixture)
    sentinel = '<img src="https://example.invalid/raw" onerror="executeAction()">'
    envelope["ai_draft"]["analysis"]["summary"] = sentinel
    envelope["ai_draft"]["review"]["reason"] = sentinel
    fixture["envelope"] = envelope
    result = run(fixture)
    assert not result.get("rejected"), result
    assert sentinel in text(result["section"])
    assert not any(item["tag"] in ("img", "script", "iframe", "a") for item in nodes(result["section"]))
    assert not any("example.invalid" in str(item["attributes"]) for item in nodes(result["section"]))
