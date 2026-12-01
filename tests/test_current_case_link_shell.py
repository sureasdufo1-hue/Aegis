"""SYNTHETIC DOM/transport checks; never a current source or runtime acceptance."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest
import test_console_live_shell as fixtures

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/console.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for console view contract")
snapshot = fixtures.snapshot
CASE = "web-sql-20261126-01"

HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Console initialization boundary changed');
const elements=new Map(),requests=[];
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';
  this.classList={add:name=>{this.className+=' '+name;}};}
 setAttribute(k,v){this.attributes[k]=v;if(k==='id')elements.set(v,this);}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 focus(){}
}
let resolveDeferred;
const context={Intl,Date,AbortController,performance:{now:()=>input.monotonic||0},
 setTimeout:()=>1,clearTimeout:()=>{},
 fetch:(url,options)=>{
  requests.push({url,method:options.method});
  if(requests.length!==1)throw new Error('Unexpected extra fixture request');
  const reply={ok:true,status:200,headers:{get:()=>null},text:async()=>JSON.stringify(input.detail)};
  if(input.action==='late-open')return new Promise(resolve=>{resolveDeferred=()=>resolve(reply);});
  return Promise.resolve(reply);
 },document:{createElement:tag=>new Node(tag),getElementById:id=>{
  if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);}}};
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 const drawCaseDetail=renderCaseDetail;
 render=()=>{};changeView=view=>{state.view=view;};renderCaseLists=()=>{};renderCaseDetail=()=>{};
 globalThis.contract={validateOverview,state,currentInfo,alertsForView,renderAlertTable,
  openCurrentInvestigation,loadCase,changeScope,drawCaseDetail};
})();`,context);
(async()=>{
 try{
  const a=context.contract;
  a.state.snapshot=a.validateOverview(input.snapshot);a.state.scope=input.scope||'current';
  if(input.expiryDeadline!==undefined)a.state.expiryDeadline=input.expiryDeadline;
  if(input.action==='render')a.renderAlertTable('test-alerts',a.alertsForView());
  if(input.action==='open'||input.action==='expire-after-open')await a.openCurrentInvestigation(input.alertId);
  if(input.action==='direct-load')await a.loadCase(input.detail.case.id);
  if(input.action==='late-open'){
   const pending=a.openCurrentInvestigation(input.alertId);
   a.changeScope('current');resolveDeferred();await pending;
  }
  if(input.action==='expire-after-open'){input.monotonic=2000;a.state.expiryDeadline=1000;}
  if(a.state.detail)a.drawCaseDetail();
  process.stdout.write(JSON.stringify({requests,scope:a.state.scope,current:a.currentInfo(),
   detail:a.state.detail,caseError:a.state.caseError,handoff:a.state.currentCaseHandoff,
   table:elements.get('test-alerts')||null,workspace:elements.get('case-workspace')||null,
   announcer:elements.get('announcer')?.textContent||'',historical:a.state.snapshot.alerts}));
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


@pytest.fixture
def linked(snapshot):
    value = fixtures._with_row(snapshot)
    current = value["current"]["alerts"][0]
    current.update(case_id=CASE, investigation_available=True, source_ingest_mode="ONLINE", evidence_id="EV-E2E-999")
    current["investigation_binding"] = {
        "basis": "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE", "case_id": CASE,
        "index": current["siem"]["index"], "document_id": current["siem"]["document_id"],
        "metadata_sha256": "e" * 64, "raw_event_ref": current["raw_event_ref"],
        "evidence_manifest_sha256": current["evidence_manifest_sha256"], "source_timestamp": current["timestamp"],
    }
    record = {"id": CASE, "origin": "HISTORICAL_MEASURED", "title": "SYNTHETIC linked source case",
              "observed_at": current["timestamp"], "alert_count": 1, "verdict": "UNRESOLVED",
              "classification_verdict": None, "evidence_id": current["evidence_id"], "source_ingest_mode": "ONLINE"}
    retained = {"id": "fixture-linked-alert", "case_id": CASE, "origin": "HISTORICAL_MEASURED",
        "timestamp": current["timestamp"], "signature": current["signature"], "engine": "Suricata", "severity": "NOT VERIFIED",
        "sid": int(current["sid"]), "rev": int(current["rev"]), "src_ip": current["src_ip"], "dst_ip": current["dst_ip"],
        "src_port": int(current["src_port"]), "dst_port": int(current["dst_port"]), "protocol": current["protocol"],
        "raw_event_ref": current["raw_event_ref"], "metadata_sha256": "e" * 64,
        "evidence_manifest_sha256": current["evidence_manifest_sha256"], "siem": {
            "index": current["siem"]["index"], "document_id": current["siem"]["document_id"],
            "manager_id": current["siem"]["manager_alert_id"]}}
    value["cases"].append(record)
    value["alerts"].append(retained)
    value["historical"].update(alert_count=2, case_count=2, window_end=current["timestamp"])
    value["trend"].append({"timestamp": current["timestamp"], "count": 1})
    detail = {"case": deepcopy(record), "alerts": [deepcopy(retained)], "timeline": [], "evidence": [],
        "steps": [{"number": i, "name": "SYNTHETIC step", "status": "NOT VERIFIED", "details": "SYNTHETIC test only"}
                  for i in range(1, 15)], "limitations": ["SYNTHETIC, no runtime assertion"],
        "report_markdown": "SYNTHETIC preserved report, not a current monitoring verdict"}
    return {"snapshot": value, "detail": detail, "alertId": current["id"]}


def test_current_exact_link_is_explicit_button_and_never_creates_requests(linked):
    result = run({**linked, "action": "render"})
    assert result["current"]["connected"] is True and result["requests"] == []
    buttons = [item for item in nodes(result["table"]) if item["tag"] == "button"]
    assert len(buttons) == 1 and buttons[0]["attributes"]["data-current-alert-id"] == linked["alertId"]
    assert "data-case-id" not in buttons[0]["attributes"]
    assert "같은 경보의 보존 조사 기록 열기" in " ".join(item["textContent"] for item in nodes(result["table"]))


def test_optional_alert_evidence_id_cannot_contradict_the_bound_case(linked):
    linked["snapshot"]["alerts"][-1]["evidence_id"] = "EV-E2E-998"
    result = run({**linked, "action": "open"})
    assert result["current"]["status"] == "NOT_VERIFIED" and result["requests"] == []


@pytest.mark.parametrize("change", ["case", "metadata", "document", "source_time", "tuple", "manager", "manifest", "offline"])
def test_unbound_current_links_fail_closed_without_losing_historical_evidence(linked, change):
    current = linked["snapshot"]["current"]["alerts"][0]
    historical = linked["snapshot"]["alerts"][-1]
    if change == "case":
        current["investigation_binding"]["case_id"] = "unrelated"
    elif change == "metadata":
        historical["metadata_sha256"] = "f" * 64
    elif change == "document":
        current["investigation_binding"]["document_id"] = "another"
    elif change == "source_time":
        historical["timestamp"] = "2026-11-25T09:59:00.001Z"
    elif change == "tuple":
        historical["dst_ip"] = "192.0.2.99"
    elif change == "manager":
        historical["siem"]["manager_id"] = "another"
    elif change == "manifest":
        historical["evidence_manifest_sha256"] = "f" * 64
    else:
        current["source_ingest_mode"] = "OFFLINE_REPLAY"
    result = run({**linked, "action": "open"})
    assert result["current"]["status"] == "NOT_VERIFIED" and result["requests"] == []
    assert len(result["historical"]) == 2 and result["detail"] is None


def test_current_link_opens_same_preserved_detail_and_keeps_source_time_and_verdict(linked):
    result = run({**linked, "action": "open"})
    assert not result.get("rejected"), result
    assert result["scope"] == "historical" and result["detail"] == linked["detail"]
    assert result["requests"] == [{"url": "/api/console/cases/" + CASE, "method": "GET"}]
    content = " ".join(item["textContent"] for item in nodes(result["workspace"]))
    assert "현재 조회에서 선택한 같은 경보의 보존 조사 기록입니다." in content
    assert result["detail"]["case"]["origin"] == "HISTORICAL_MEASURED"
    assert result["detail"]["case"]["verdict"] == "UNRESOLVED"
    assert result["detail"]["case"]["observed_at"] == linked["snapshot"]["current"]["alerts"][0]["timestamp"]


def test_expired_current_link_and_direct_case_id_cannot_start_investigation(linked):
    expired = run({**linked, "action": "open", "monotonic": 1200, "expiryDeadline": 1000})
    assert expired["scope"] == "current" and expired["current"]["status"] == "STALE" and expired["requests"] == []
    direct = run({**linked, "action": "direct-load"})
    assert direct["requests"] == [] and direct["detail"] is None and direct["scope"] == "current"


def test_unlinked_current_row_stays_readonly(linked):
    current = linked["snapshot"]["current"]["alerts"][0]
    current.update(case_id=None, investigation_available=False)
    current.pop("investigation_binding")
    result = run({**linked, "action": "open"})
    assert result["current"]["connected"] is True and result["requests"] == [] and result["scope"] == "current"


@pytest.mark.parametrize("change", ["raw_event_ref", "metadata_sha256"])
def test_returned_detail_is_rechecked_against_current_binding_before_display(linked, change):
    linked["detail"]["alerts"][0][change] = ("sha256:" if change == "raw_event_ref" else "") + "f" * 64
    result = run({**linked, "action": "open"})
    assert len(result["requests"]) == 1 and result["detail"] is None and result["caseError"]


def test_late_detail_is_discarded_when_user_returns_to_current_scope(linked):
    result = run({**linked, "action": "late-open"})
    assert not result.get("rejected"), result
    assert result["scope"] == "current" and result["detail"] is None and result["handoff"] is None


def test_preserved_detail_remains_after_current_rows_expire_without_changing_source(linked):
    result = run({**linked, "action": "expire-after-open"})
    assert result["current"]["status"] == "STALE" and result["current"]["alerts"] == []
    assert result["scope"] == "historical" and result["detail"] == linked["detail"]
    assert len(result["requests"]) == 1
