"""Synthetic registered-work navigation only; no native source, model, or journal IO."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
TIMELINE = runpy.run_path(str(ROOT / "tests/test_investigation_timeline_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")

HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "vm.createContext(context);", "context.Element=Node;vm.createContext(context);"
).replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,"
    "validateWorkTimeline,timelineForm};"
).replace(
    "vm.runInContext(source.split(marker)[0]+`",
    "const listeners={};context.document.addEventListener=(name,listener)=>{listeners[name]=listener;};\n"
    "vm.runInContext(source.split(marker)[0]+source.slice(source.indexOf(marker),"
    "source.indexOf('    document.addEventListener(\"input\", event => {'))+`"
) + r'''
Object.defineProperty(Node.prototype,'dataset',{get(){const result={};for(const [key,value]of Object.entries(this.attributes))
 if(key.startsWith('data-'))result[key.slice(5).replace(/-([a-z])/g,(_,c)=>c.toUpperCase())]=value;return result;}});
Node.prototype.closest=function(selector){if(selector.includes('data-work-action')&&this.attributes['data-work-action'])return this;
 if(selector==='button'&&this.tagName==='BUTTON')return this;return null;};
const walk=function*(value){yield value;for(const child of value.children||[])yield*walk(child);};
function click(target){let stopped=false;const event={target,preventDefault(){},stopImmediatePropagation(){stopped=true;}};
 if(target.onclick)target.onclick(event);if(!stopped)listeners.click(event);return stopped;}
(async()=>{try{
 const a=context.contract,w=a.state.work,row=input.detail.work;a.state.view='work';
 w.detail=input.detail;w.selected=row.work_id;w.revision=row.revision;w.writable=input.detail.writable;
 w.editForm={...a.newWorkForm(row),...(input.form||{})};
 w.timeline={workId:row.work_id,workRevision:row.revision,sourceSha:row.context.source_context_sha256,
  data:a.validateWorkTimeline(input.timeline,row),form:a.timelineForm(input.timeline),loading:false,dirty:!!input.timelineDirty,needsRefresh:false,error:null};
 if(input.selected)w.timeline.form.selected[input.selected]={expected_revision:1,note:'KEEP SELECTED NOTE'};
 w.questionsDirty=!!input.questionsDirty;w.questionResponses={Q1:{answer:'KEEP QUESTION INPUT'}};
 if(input.busy)w.saving=true;
 const before={form:JSON.stringify(w.editForm),timeline:JSON.stringify(w.timeline.form),questions:JSON.stringify(w.questionResponses)};
 a.renderInvestigationWork();
 const root=element('investigation-work-root'),navigation=[...walk(root)].find(n=>n.className==='iw-section iw-related-work');
 const generalForm=element('investigation-work-edit-form'),timelineForm=element('investigation-work-timeline-form');
 const frames=[];
 function capture(){frames.push(JSON.parse(JSON.stringify(navigation)));}
 capture();
 for(const filter of input.filters||[]){const target=[...walk(navigation)].find(n=>n.attributes['data-work-related-filter']===filter);click(target);capture();}
 const formsPreserved=generalForm===element('investigation-work-edit-form')&&timelineForm===element('investigation-work-timeline-form');
 if(input.lateChange==='questions')w.questionsDirty=true;
 if(input.lateChange==='work')w.editForm.next_action='LATE UNSAVED WORK';
 if(input.lateChange==='revision')w.detail={...w.detail,work:{...w.detail.work,revision:row.revision+1}};
 let blocked=null;
 if(input.open){const candidate=[...walk(navigation)].find(n=>n.attributes['data-work-related-id']===input.open);
  if(!candidate)throw new Error('Visible synthetic candidate required');
  const target=[...walk(candidate)].find(n=>n.attributes['data-work-action']==='open');blocked=click(target);
  for(let tick=0;tick<64&&w.detailLoading;tick++)await Promise.resolve();}
 process.stdout.write(JSON.stringify({navigation,frames,requests,blocked,formsPreserved,before,
  after:{form:JSON.stringify(w.editForm),timeline:JSON.stringify(w.timeline?.form),questions:JSON.stringify(w.questionResponses)},
  selected:w.selected,detail:w.detail,questionsDirty:w.questionsDirty,timelineDirty:w.timeline?.dirty,exports:Object.keys(context.AegisInvestigationWork).sort()}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def run(value):
    result = subprocess.run(
        [NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
         str(ROOT / "dashboard/static/investigation-work.js")],
        input=json.dumps(value), capture_output=True, text=True, encoding="utf-8", timeout=10, check=False,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def sample():
    data = TIMELINE["sample"]()
    anchor = data["timeline"]["anchor"]
    anchor["metadata"] = {"source_scope": "TEST_SENSOR_METADATA", "agent_id": "001", "agent_name": "soc-sensor",
                          "src_ip": "10.77.20.20", "dst_ip": "10.77.30.20", "agent_ip": "10.77.10.20",
                          "sid": "9010001", "rev": "3", "rule_id": "100102"}
    other = data["timeline"]["candidates"][0]
    other["metadata"] = deepcopy(anchor["metadata"])
    return {"detail": data["detail"], "timeline": data["timeline"], "other": data["other"], "responses": []}


def candidate(data, ordinal, metadata, *, origin="measured", source_origin="HISTORICAL_MEASURED"):
    row = deepcopy(data["timeline"]["candidates"][0])
    row.update(work_id=f"{ordinal:08d}-2222-4222-8222-222222222222", title=f"Registered fixture {ordinal}",
               origin=origin, source_origin=source_origin, metadata=metadata)
    return row


def visible(value):
    return [item for item in nodes(value) if "data-work-related-id" in item.get("attributes", {})]


def ids(value):
    return [item["attributes"]["data-work-related-id"] for item in visible(value)]


def test_exact_role_metadata_reasons_and_filters_do_not_fetch_or_select():
    data = sample()
    exact = data["timeline"]["candidates"][0]
    address = candidate(data, 3, {"dst_ip": "10.77.30.20", "synthetic_marker_present": True},
                        origin="synthetic", source_origin="SYNTHETIC")
    cross_role = candidate(data, 4, {"src_ip": "10.77.30.20"})
    missing = candidate(data, 5, {})
    data["timeline"]["candidates"] += [address, cross_role, missing]
    result = run({**data, "filters": ["ALL", "SOURCE", "RELATED"]})
    assert set(ids(result["frames"][0])) == {exact["work_id"], address["work_id"]}
    assert len(ids(result["frames"][1])) == 4
    assert ids(result["frames"][2]) == [exact["work_id"]]
    assert set(ids(result["frames"][3])) == set(ids(result["frames"][0]))
    content = text(result["navigation"])
    assert "목적 IP 값 일치: 10.77.30.20" in content
    assert "같은 출처의 IDS SID 9010001 / rev 3 일치" in content
    assert "같은 출처의 Wazuh 규칙 100102 일치" in content
    assert "합성 자료" in content and "SYNTHETIC" in content
    assert "이번 조회에서 원천 재확인 안 함" in content
    assert "자산 신원이나 같은 공격의 증명이 아닙니다" in content
    assert result["requests"] == [] and result["before"] == result["after"]
    assert result["exports"] == ["render", "renderSummary"]


@pytest.mark.parametrize("missing_key", ["source_scope", "agent_id", "agent_name"])
def test_missing_source_metadata_is_not_a_wildcard_even_when_rule_values_match(missing_key):
    data = sample()
    anchor = data["timeline"]["anchor"]["metadata"]
    other = data["timeline"]["candidates"][0]["metadata"]
    for key in ["src_ip", "dst_ip", "agent_ip"]:
        anchor.pop(key)
        other.pop(key)
    anchor.pop(missing_key)
    other.pop(missing_key)
    result = run({**data, "filters": ["SOURCE"]})
    assert ids(result["frames"][0]) == [] and ids(result["navigation"]) == []
    assert "안전·관련 사건 없음 판정은 아닙니다" in text(result["navigation"])
    assert result["requests"] == []


def test_same_sid_with_different_revision_is_not_a_rule_match():
    data = sample()
    for row in [data["timeline"]["anchor"], *data["timeline"]["candidates"]]:
        row["metadata"] = {key: value for key, value in row["metadata"].items()
                           if key not in {"src_ip", "dst_ip", "agent_ip", "rule_id"}}
    data["timeline"]["candidates"][0]["metadata"]["rev"] = "2"
    result = run(data)
    assert ids(result["navigation"]) == []
    assert result["requests"] == []


def test_pseudonymous_account_comparison_is_limited_to_explicit_same_auth_source():
    data = sample()
    auth = {"source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "agent_id": "002", "agent_name": "soc-victim",
            "decoder": "sshd", "user_ref": "user-sha256:" + "c" * 64, "auth_outcome": "SUCCESS"}
    data["timeline"]["anchor"]["metadata"] = deepcopy(auth)
    same = data["timeline"]["candidates"][0]
    same["metadata"] = {**auth, "auth_outcome": "FAILURE"}
    other_source = candidate(data, 3, {**auth, "agent_id": "003", "auth_outcome": "FAILURE"})
    missing_classification = candidate(data, 4, {key: value for key, value in auth.items() if key != "auth_outcome"})
    data["timeline"]["candidates"] += [other_source, missing_classification]
    result = run(data)
    assert ids(result["navigation"]) == [same["work_id"]]
    content = text(result["navigation"])
    assert "같은 원천 내 가명 계정 참조 일치 · Wazuh 분류 SUCCESS ↔ FAILURE" in content
    assert "사람의 신원·다른 원천의 계정 연결이 아닙니다" in content
    assert result["requests"] == []


def test_read_filters_preserve_unselected_and_selected_dirty_inputs_and_dom_forms():
    data = sample()
    result = run({**data, "selected": data["other"], "timelineDirty": True, "questionsDirty": True,
                  "form": {"reason": "KEEP REASON", "next_action": "KEEP WORK INPUT"},
                  "filters": ["ALL", "SOURCE", "RELATED"]})
    assert result["formsPreserved"] is True
    assert result["before"] == result["after"]
    assert result["questionsDirty"] is True and result["timelineDirty"] is True
    assert "KEEP SELECTED NOTE" in result["after"]["timeline"]
    assert result["requests"] == []


@pytest.mark.parametrize("changes", [
    {"questionsDirty": True}, {"timelineDirty": True}, {"form": {"next_action": "KEEP WORK INPUT"}},
    {"form": {"reason": "KEEP RECORD REASON"}}, {"form": {"actor": "New unsaved display name"}},
    {"lateChange": "questions"}, {"lateChange": "work"}, {"lateChange": "revision"}, {"busy": True},
])
def test_navigation_checks_live_unsaved_inputs_and_current_binding_before_delegation(changes):
    data = sample()
    result = run({**data, **changes, "open": data["other"]})
    assert result["blocked"] is True and result["selected"] == data["detail"]["work"]["work_id"]
    assert result["requests"] == []
    if "lateChange" not in changes:
        assert result["before"] == result["after"]
    assert any(message in text(result["navigation"]) for message in ["유지했습니다", "조사 기준이 바뀌었습니다", "조회·저장이 끝난 뒤"])


def test_closed_work_can_read_and_explicitly_open_registered_work_via_existing_get_only():
    data = sample()
    data["detail"]["work"]["status"] = "CLOSED"
    data["detail"]["writable"] = False
    data["timeline"]["timeline"]["writable"] = False
    target = deepcopy(data["detail"])
    target["work"]["status"] = "NEW"
    target["writable"] = True
    for row in [target["work"], *target["history"]]:
        row["work_id"] = data["other"]
    result = run({**data, "open": data["other"], "responses": [{"status": 200, "body": target}]})
    assert result["blocked"] is False and result["selected"] == data["other"]
    assert len(result["requests"]) == 1
    assert result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"].endswith("/" + data["other"])
    assert result["detail"] == target


def test_missing_candidates_shows_honest_empty_state_without_network_or_source_promotion():
    data = sample()
    data["timeline"]["candidates"] = []
    result = run(data)
    assert "표시 0 / 다른 등록 업무 0" in text(result["navigation"])
    assert "안전·관련 사건 없음 판정은 아닙니다" in text(result["navigation"])
    assert result["requests"] == [] and result["before"] == result["after"]
