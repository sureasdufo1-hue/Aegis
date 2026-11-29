"""Constructed DOM and AI envelopes; no native model or browser execution."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Existing Node DOM harness requires Node.js")

HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Initialization boundary changed');
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';}
 setAttribute(k,v){this.attributes[k]=v;}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
}
const elements=new Map();
const context={Intl,Date,performance:{now:()=>0},document:{
 createElement:tag=>new Node(tag),
 getElementById:id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);}
}};
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.testBriefing={state,validateBriefingEnvelope,renderCaseBriefing,resetCaseBriefing,newBriefingView};
})();`,context);
try{
 const a=context.testBriefing;
 a.state.scope='historical';a.state.selectedCase=input.detail.case.id;
 a.state.detail=input.detail;a.state.snapshot=input.snapshot;
 a.state.briefing=a.newBriefingView(input.detail.case.id);
 a.state.briefing.data=a.validateBriefingEnvelope(input.envelope,input.detail);
 if(input.pending)a.state.briefingMutations.add(input.detail.case.id);
 if(input.reset){
  let aborted=false;a.state.briefingController={abort:()=>{aborted=true;}};
  const epoch=a.state.briefingEpoch;a.resetCaseBriefing();
  process.stdout.write(JSON.stringify({aborted,cleared:a.state.briefing===null,epochAdvanced:a.state.briefingEpoch===epoch+1}));
 }else{
  a.renderCaseBriefing();process.stdout.write(JSON.stringify({section:elements.get('case-ai-briefing')}));
 }
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message}));}
'''


@pytest.fixture
def sample():
    case = {"id": "web-sql-20261126-01", "origin": "HISTORICAL_MEASURED", "evidence_id": "EV-E2E-007"}
    related = {"id": "web-sql-20261124", "origin": "HISTORICAL_MEASURED", "evidence_id": "EV-E2E-005"}
    detail = {"case": case, "alerts": [{"id": "selected-alert", "case_id": case["id"]}],
              "evidence": [{"id": "selected-pcap"}], "intelligence": {"case_id": case["id"]}}
    references = [
        {"id": "E1", "kind": "SELECTED_CASE", "label": "선택한 승인 웹 표식 사건", "case_id": case["id"],
         "evidence_refs": ["EV-E2E-007", "selected-alert"], "sha256": "1" * 64},
        {"id": "R1", "kind": "RELATED_CASE", "label": "같은 웹 행동의 과거 사건", "case_id": related["id"],
         "evidence_refs": ["EV-E2E-005", "related-alert"], "sha256": "2" * 64},
        {"id": "K1", "kind": "REVIEWED_KNOWLEDGE", "label": "검토된 웹 패킷 문맥", "case_id": None,
         "source_case_id": "web-sql-20261125", "text": "ACK 첨부와 실제 요청의 근거를 나누어 조사합니다.",
         "evidence_refs": ["web-marker-packet-context"], "sha256": "3" * 64},
    ]
    draft = {"kind": "AI_INVESTIGATION_BRIEFING", "case_id": case["id"], "status": "DRAFT_NOT_REVIEWED",
             "source_origin": "HISTORICAL_MEASURED", "model_executed": True,
             "input_sha256": "a" * 64, "runtime_identity": {"proof_sha256": "b" * 64},
             "model_info": {"model_name": "qwen2.5:7b-instruct-q4_K_M"}, "draft_sha256": "c" * 64,
             "briefing": {"summary": "선택한 사건의 승인된 웹 표식 탐지와 과거 관련 기록을 구분해 조사합니다.",
                          "summary_refs": ["E1", "R1", "K1"],
                          "questions": [
                              {"question": "현재 사건과 과거 사건의 요청 조건은 어떻게 다른가요?", "reason": "같은 행동의 차이를 확인하기 위해서입니다.", "evidence_refs": ["E1", "R1"]},
                              {"question": "ACK 첨부와 요청 프레임의 근거는 분리되어 있나요?", "reason": "검토 지식의 조사 조건을 적용하기 위해서입니다.", "evidence_refs": ["E1", "K1"]},
                          ], "unknowns": ["이 브리핑은 침해 성공이나 현재 운영 상태를 확인하지 않습니다."]},
             "references": references, "context_summary": {"related_case_count": 1, "knowledge_count": 1, "knowledge_status": "AVAILABLE"},
             "review": None, "review_status": "NOT_REVIEWED", "review_writable": True,
             "actions_created": 0, "approval_requests": [], "global_gates": "BLOCKED"}
    return {"detail": detail, "snapshot": {"cases": [case, related], "alerts": [*detail["alerts"], {"id": "related-alert", "case_id": related["id"]}]},
            "envelope": {"status": "draft", "case_id": case["id"], "briefing_draft": draft,
                         "generation_available": True, "review_writable": True, "error": None}}


def run(sample, **options):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps({**sample, **options}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(root):
    yield root
    for child in root.get("children", []):
        if isinstance(child, dict):
            yield from nodes(child)


def text(root):
    return " ".join(item["textContent"] for item in nodes(root))


def test_new_case_briefing_has_cited_summary_questions_reference_context_and_review(sample):
    result = run(sample)
    assert not result.get("rejected"), result
    section = result["section"]
    content = text(section)
    for label in ("AI 조사 브리핑", "모델이 작성한 조사 요약", "다음 조사 질문", "검토된 참고 지식", "브리핑 검토 저장"):
        assert label in content
    assert sample["envelope"]["briefing_draft"]["briefing"]["summary"] in content
    assert len([item for item in nodes(section) if item.get("className") == "briefing-question"]) == 2
    assert any(item["attributes"].get("data-case-id") == "web-sql-20261124" for item in nodes(section))
    assert any(item["attributes"].get("data-briefing-field") == "reason" for item in nodes(section))
    assert "기존 사건 판정은 그대로 유지합니다" in content


@pytest.mark.parametrize("mutation", ["foreign-selected", "foreign-related", "unknown-citation", "current-source", "action-created", "wrong-model", "question-without-reason"])
def test_briefing_rejects_unbound_source_or_unsupported_output(sample, mutation):
    draft = sample["envelope"]["briefing_draft"]
    if mutation == "foreign-selected":
        draft["references"][0]["case_id"] = "web-sql-20261124"
    elif mutation == "foreign-related":
        draft["references"][1]["case_id"] = "unregistered-case"
    elif mutation == "unknown-citation":
        draft["briefing"]["summary_refs"] = ["E1", "K99"]
    elif mutation == "current-source":
        draft["source_origin"] = "CURRENT_REVIEWED_SOURCE_COMMITMENT"
    elif mutation == "action-created":
        draft["actions_created"] = 1
    elif mutation == "wrong-model":
        draft["model_info"]["model_name"] = "unapproved-model"
    elif mutation == "question-without-reason":
        draft["briefing"]["questions"][0]["reason"] = ""
    assert run(sample).get("rejected") is True


def test_unavailable_and_generating_states_do_not_display_a_fabricated_briefing(sample):
    for status in ("unavailable", "generating"):
        changed = deepcopy(sample)
        changed["envelope"].update(status=status, briefing_draft=None, generation_available=False, review_writable=False)
        result = run(changed)
        assert not result.get("rejected"), result
        content = text(result["section"])
        assert "모델이 작성한 조사 요약" not in content and "브리핑 검토 저장" not in content
        generate = next(item for item in nodes(result["section"]) if item["attributes"].get("data-action") == "briefing-generate")
        assert generate["disabled"] is True
        if status == "generating":
            assert "서버에서 처리 중" in content


def test_model_and_reference_markup_remain_text_and_private_extra_fields_do_not_render(sample):
    sentinel = '<img src="https://example.invalid/raw" onerror="executeTool()">'
    draft = sample["envelope"]["briefing_draft"]
    draft["briefing"]["summary"] = sentinel
    draft["references"][2]["text"] = sentinel
    draft["references"][2]["file_path"] = "PRIVATE_RUNTIME_PATH_SHOULD_NOT_RENDER"
    result = run(sample)
    assert not result.get("rejected"), result
    section = result["section"]
    assert sentinel in text(section)
    assert "PRIVATE_RUNTIME_PATH_SHOULD_NOT_RENDER" not in text(section)
    assert not any(item["tag"] in {"img", "script", "iframe", "a"} for item in nodes(section))


def test_read_only_review_is_separate_from_generation_and_reset_aborts_old_selection(sample):
    sample["envelope"]["review_writable"] = sample["envelope"]["briefing_draft"]["review_writable"] = False
    result = run(sample)
    assert not result.get("rejected"), result
    assert "읽기 전용" in text(result["section"])
    assert not any(item["tag"] == "form" for item in nodes(result["section"]))
    assert run(sample, reset=True) == {"aborted": True, "cleared": True, "epochAdvanced": True}
