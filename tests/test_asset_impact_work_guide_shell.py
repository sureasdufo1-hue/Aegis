"""Constructed UI notes only; no asset identity, impact, model or runtime proof."""
import json
import subprocess
from copy import deepcopy

import pytest

from tests.test_asset_impact_shell import impact
from tests.test_integrated_assets_shell import NODE, SCRIPT, content, nodes
from tests.test_integrated_assets_shell import sample as sample

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for UI contract")
WORK = "cf22b265-d06c-4a0c-b1e1-6308073f2005"
OTHER = "988d42ce-a706-40ab-b80e-2d1f1d9d9105"

HARNESS = r'''
const fs=require('fs'),vm=require('vm'),input=JSON.parse(fs.readFileSync(0,'utf8')),elements=new Map(),requests=[];
class Node{constructor(tag){this.tag=tag;this.children=[];this.attributes={};this.textContent='';this.className='';this.classList={toggle(){},add(){}};}
 setAttribute(k,v){this.attributes[k]=String(v);if(k==='id')elements.set(v,this);}removeAttribute(k){delete this.attributes[k];}
 append(...items){this.children.push(...items);}replaceChildren(...items){this.children=items;}focus(){this.focused=true;}
 querySelector(){return new Node('span');}querySelectorAll(){return [];}set innerHTML(v){throw Error('Unsafe HTML');}}
const element=id=>{if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);};
const context={Intl,Date,AbortController,URLSearchParams,performance:{now:()=>0},setTimeout:()=>1,clearTimeout(){},
 history:{replaceState(){}},document:{createElement:tag=>new Node(tag),getElementById:element,querySelectorAll:()=>[]},
 AegisInvestigationWork:{render(target){target.replaceChildren();},renderSummary(){}},
 fetch:async(url,options)=>{requests.push({url,method:options.method,body:options.body||null});
  return {ok:false,status:503,headers:{get:()=>null},text:async()=>'{"error":"SYNTHETIC unavailable"}'};}};
vm.createContext(context);const source=fs.readFileSync(process.argv[1],'utf8'),marker='    document.addEventListener("click", event => {';
vm.runInContext(source.split(marker)[0]+`
 globalThis.contract={state,newWorkForm,renderAssetImpact,prepareAssetImpactWorkGuide,openAssetImpactWorkGuide,
  useAssetImpactWorkGuide,renderInvestigationWork,loadInvestigationWorkDetail,openWorkRegistration};
})();`,context);
(async()=>{try{
 const a=context.contract,w=a.state.work,d=input.detail;
 a.state.view=input.action==='prepare'?'assets':'work';Object.assign(a.state.assets,{origin:d.origin_filter,selected:d.asset.id,detail:d});
 if(input.row){w.detail={work:input.row};w.selected=input.row.work_id;w.revision=input.row.revision;w.writable=true;
  w.editForm={...a.newWorkForm(input.row),...(input.form||{})};}
 if(input.registration){w.context=input.registration;w.subject=input.registration.source;w.writable=true;
  w.createForm={...a.newWorkForm(),...(input.form||{})};}
 Object.assign(w,input.work||{});w.assetImpactGuide=input.guide||null;
 const panel=a.renderAssetImpact(d);
 if(input.action==='prepare')a.prepareAssetImpactWorkGuide('0',d.asset.id,d.origin_filter,d.context_sha256,d.external_intelligence.impact_review.impact_sha256);
 if(input.change==='asset')a.state.assets.selected='other-asset';
 if(input.change==='origin')a.state.assets.origin='synthetic';
 if(input.change==='source')a.state.assets.detail.context_sha256='f'.repeat(64);
 if(input.change==='impact')a.state.assets.detail.external_intelligence.impact_review.impact_sha256='f'.repeat(64);
 if(input.change==='gap')a.state.assets.detail.external_intelligence.impact_review.evidence_gaps[0]='Changed gap';
 if(input.action==='use'){
  const id=input.targetId||input.row?.work_id||'NEW',revision=input.targetRevision??(input.row?String(input.row.revision):'');
  a.useAssetImpactWorkGuide(input.guide.impactSha,input.guide.sourceSha,'0',id,revision);
  if(input.twice)a.useAssetImpactWorkGuide(input.guide.impactSha,input.guide.sourceSha,'0',id,revision);
 }
 if(input.action==='open')await a.openAssetImpactWorkGuide();
 if(input.action==='switch')await a.loadInvestigationWorkDetail(input.other);
 if(input.action==='other-registration')await a.openWorkRegistration({subject_type:'asset',subject_id:'other-asset',origin:'unverified'});
 await Promise.resolve();await Promise.resolve();a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({work:w,panel,root:element('investigation-work-root'),requests,assets:a.state.assets}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,error:error.message,requests}));}})();
'''


def values(sample, *, origin="unverified"):
    detail = deepcopy(sample["detail"])
    value, _ = impact({**deepcopy(sample), "detail": detail})
    detail["origin_filter"] = origin
    source_origin = {"measured": "HISTORICAL_MEASURED", "unverified": "NOT_VERIFIED", "synthetic": "SYNTHETIC"}.get(origin)
    if source_origin is not None:
        detail["origin"] = source_origin
        for group in ("source_status", "references", "soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "bindings"):
            for row in detail[group]:
                row["origin"] = source_origin
        for row in value["evidence"]:
            row["origin"] = source_origin
        kev = detail["external_intelligence"]["kev"]
        count = sum(kev["source_origin_counts"].values())
        kev["source_origin_counts"] = {"HISTORICAL_MEASURED": 0, "SYNTHETIC": 0, "NOT_VERIFIED": 0}
        kev["source_origin_counts"][source_origin] = count
        for row in kev["rows"]:
            for link in row["asset_sources"]:
                link["origin"] = source_origin
    guide = {"assetId": detail["asset"]["id"], "origin": origin, "sourceSha": detail["context_sha256"],
        "impactSha": value["impact_sha256"], "cve": value["cve_id"], "gapIndex": 0, "text": value["evidence_gaps"][0]}
    context = {"subject_type": "asset", "subject_id": guide["assetId"], "origin": origin,
        "source_context_sha256": guide["sourceSha"]}
    row = {"work_id": WORK, "revision": 3, "status": "WAITING", "source_binding_status": "CURRENT", "context": context,
        "next_action": "KEEP EXISTING ACTION", "manual_criticality": "UNKNOWN", "exposure": "UNKNOWN"}
    return {"detail": detail, "guide": guide, "row": row}


def run(data, **changes):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps({**data, **changes}),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert not value.get("rejected"), value
    return value


def test_gap_prepare_keeps_unsaved_work_and_only_opens_existing_read_only_workflow(sample):
    data = values(sample)
    result = run(data, action="prepare", guide=None, form={"actor": "KEEP ACTOR", "reason": "KEEP REASON", "next_action": "KEEP NOTES"})
    assert result["work"]["assetImpactGuide"] == data["guide"]
    assert result["work"]["editForm"]["next_action"] == "KEEP NOTES"
    assert result["work"]["editForm"]["actor"] == "KEEP ACTOR"
    assert result["work"]["editForm"]["reason"] == "KEEP REASON"
    assert all(item["method"] == "GET" for item in result["requests"])
    assert "이 항목으로 조사 준비" in content(result["panel"])
    assert any(item["attributes"].get("data-asset-impact-guide") == "0" for item in nodes(result["panel"]))


def test_explicit_use_appends_once_without_saving_or_changing_authority(sample):
    data = values(sample)
    result = run(data, action="use", twice=True, form={"actor": "KEEP ACTOR", "reason": "KEEP REASON"})
    form = result["work"]["editForm"]
    assert form["next_action"].startswith("KEEP EXISTING ACTION\n\n")
    assert form["next_action"].count("[자산 영향 조사 안내") == 1
    assert data["guide"]["cve"] in form["next_action"] and data["guide"]["sourceSha"] in form["next_action"]
    assert "실측 근거 등록·AI 검토·조치 승인이 아닙니다" in form["next_action"]
    assert form["actor"] == "KEEP ACTOR" and form["reason"] == "KEEP REASON" and form["status"] == "WAITING"
    assert result["work"]["detail"]["work"] == data["row"] and result["requests"] == []


@pytest.mark.parametrize("change", ["asset", "origin", "source", "impact", "gap"])
def test_changed_asset_scope_or_impact_cannot_supply_a_guide(sample, change):
    result = run(values(sample), action="use", change=change)
    assert result["work"]["editForm"]["next_action"] == "KEEP EXISTING ACTION"
    assert "입력에 추가하지 않았습니다" in result["work"]["assetImpactGuideNotice"]
    assert "입력 추가는 차단합니다" in content(result["root"])
    assert result["requests"] == []


@pytest.mark.parametrize("state", ["closed", "stale", "unavailable", "wrong-revision", "other-work", "saving"])
def test_closed_stale_busy_or_stale_dom_target_never_receives_a_note(sample, state):
    data = values(sample)
    changes = {}
    if state == "closed": data["row"]["status"] = "CLOSED"
    elif state in {"stale", "unavailable"}: data["row"]["source_binding_status"] = state.upper()
    elif state == "wrong-revision": changes["targetRevision"] = "2"
    elif state == "other-work": changes["targetId"] = OTHER
    else: changes["work"] = {"saving": True}
    result = run(data, action="use", **changes)
    assert result["work"]["editForm"]["next_action"] == "KEEP EXISTING ACTION" and result["requests"] == []


def test_length_overflow_preserves_all_existing_input(sample):
    result = run(values(sample), action="use", form={"next_action": "가" * 990, "reason": "KEEP REASON"})
    assert result["work"]["editForm"]["next_action"] == "가" * 990
    assert result["work"]["editForm"]["reason"] == "KEEP REASON"
    assert "1,000자" in result["work"]["assetImpactGuideNotice"] and result["requests"] == []


@pytest.mark.parametrize("action", ["open", "switch", "other-registration"])
def test_guide_navigation_never_discards_unsaved_work_or_question_input(sample, action):
    data = values(sample)
    result = run(data, action=action, other=OTHER, form={"next_action": "KEEP NOTES", "reason": "KEEP REASON"},
                 work={"questionsDirty": True, "questionResponses": {"preserve": "KEEP ANSWER"}})
    assert result["work"]["selected"] == WORK and result["work"]["detail"]["work"] == data["row"]
    assert result["work"]["editForm"]["next_action"] == "KEEP NOTES"
    assert result["work"]["questionResponses"] == {"preserve": "KEEP ANSWER"} and result["requests"] == []


def test_same_asset_new_registration_only_receives_an_explicit_local_note(sample):
    data = values(sample)
    context = data.pop("row")["context"]
    result = run(data, action="use", registration={"source": context, "existing_work_id": None},
                 form={"next_action": "KEEP NEW INPUT", "actor": "KEEP ACTOR"})
    assert result["work"]["createForm"]["next_action"].startswith("KEEP NEW INPUT\n\n")
    assert result["work"]["createForm"]["actor"] == "KEEP ACTOR" and result["requests"] == []


def test_existing_work_cannot_be_bypassed_by_writing_into_new_registration(sample):
    data = values(sample)
    context = data.pop("row")["context"]
    result = run(data, action="use", registration={"source": context, "existing_work_id": WORK}, form={"next_action": "KEEP NEW INPUT"})
    assert result["work"]["createForm"]["next_action"] == "KEEP NEW INPUT" and result["requests"] == []


def test_all_origin_does_not_choose_a_source_or_create_a_guide(sample):
    result = run(values(sample, origin="all"), action="prepare", guide=None)
    assert result["work"]["assetImpactGuide"] is None and result["requests"] == []
    buttons = [item for item in nodes(result["panel"]) if "data-asset-impact-guide" in item["attributes"]]
    assert buttons and all(item["disabled"] for item in buttons)


def test_another_pending_selection_is_not_automatically_replaced(sample):
    data = values(sample)
    old = {**data["guide"], "gapIndex": 1, "text": "SYNTHETIC previous selected gap"}
    result = run(data, action="prepare", guide=old)
    assert result["work"]["assetImpactGuide"] == old
    assert result["work"]["editForm"]["next_action"] == "KEEP EXISTING ACTION"
    assert "이전에 선택한 안내를 유지" in result["work"]["assetImpactGuideNotice"]
    assert all(item["method"] == "GET" for item in result["requests"])
