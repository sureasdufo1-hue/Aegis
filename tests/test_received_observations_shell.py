"""Synthetic DOM/transport checks, not native Wazuh or source admission evidence."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
LIVE = runpy.run_path(str(ROOT / "tests/test_console_live_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "const elements=new Map(),requests=[],downloads=[];", "const elements=new Map(),requests=[],downloads=[],timers=[];"
).replace("setTimeout:()=>1,clearTimeout:()=>{},", "setTimeout:(callback,delay)=>{timers.push({callback,delay});return timers.length;},clearTimeout:()=>{},").replace(
    "createElement:tag=>new Node(tag)", "createElementNS:(_namespace,tag)=>new Node(tag),createElement:tag=>new Node(tag)"
).replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,validateOverview,validateReceived,receivedInfo,receivedAnalytics,renderReceived,scheduleReceivedExpiry,expireReceived,dashboardAnalytics,validateWorkContext};"
) + r'''
(async()=>{try{
 const a=context.contract;a.state.view='overview';a.state.scope=input.scope||a.state.scope;
 if(input.snapshot)a.state.snapshot=a.validateOverview(input.snapshot);
 else a.state.snapshot={receivedView:a.validateReceived(input.received),alerts:[],cases:[],historical:{},
   currentView:{connected:true,status:'QUERY_CONNECTED',query:{withheld_count:0},alerts:[{id:'ADMITTED-SENTINEL'}],metric:1}};
 a.state.snapshotEpoch=4;a.state.snapshotRequestAt=0;
 if(input.registration){a.state.work.context=input.registration;a.state.work.subject=input.registration.source;
  a.state.work.writable=true;a.state.work.createForm={...a.newWorkForm(),actor:'Fixture analyst',reason:'Explicit unverified investigation'};}
 if(input.action==='schedule'||input.action==='expire'||input.action==='late-expiry'){
  a.state.snapshot.meta={response_generated_at:'2026-11-28T12:00:01Z'};
  a.scheduleReceivedExpiry(a.state.snapshot,4);
  if(input.action==='late-expiry')++a.state.snapshotEpoch;
  if(input.action!=='schedule')timers.at(-1).callback();
 }
 if(input.action==='register'||input.action==='spoof-register')await a.openWorkRegistration(input.subject);
 if(input.action==='expire-create'){a.expireReceived(4);await a.saveInvestigationWork('create');}
 if(input.action==='create')await a.saveInvestigationWork('create');
 if(input.action==='context')a.validateWorkContext(input.registration.source);
 a.renderReceived();if(a.state.view==='work'||input.registration)a.renderInvestigationWork();
 const received=a.receivedInfo();
 process.stdout.write(JSON.stringify({received,root:element('received-observations'),work:a.state.work,
  workRoot:element('investigation-work-root'),analytics:received.status==='CONNECTED'?a.receivedAnalytics(received):null,
  accepted:a.dashboardAnalytics().alerts.length,timers:timers.map(row=>row.delay),requests,scope:a.state.scope,
  retained:a.state.snapshot.alerts}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def received():
    """Explicit test-only metadata; never admitted as measured evidence."""
    row = {"id": "obs-" + "a" * 64, "index": "wazuh-alerts-4.x-2026.11.28", "document_id": "TEST-DOCUMENT",
           "manager_alert_id": "TEST-MANAGER-ID", "timestamp": None, "manager_timestamp": "2026-11-28T11:59:00Z",
           "agent_id": "001", "agent_name": "TEST-SENSOR", "rule_id": "100101", "native_level": 6,
           "signature": "<img src=x onerror=TEST_ONLY>", "sid": "9010001", "rev": 1, "src_ip": "192.0.2.1",
           "dst_ip": "192.0.2.2", "src_port": "4321", "dst_port": 80, "protocol": "TCP",
           "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
           "synthetic_marker_present": True, "unknown_marker_present": True}
    return {"schema_version": 1, "scope": "CURRENT_UNREVIEWED_METADATA_ONLY", "status": "CONNECTED",
            "query": {"start": "2026-11-28T11:55:00Z", "end": "2026-11-28T12:00:00Z", "limit": 100,
                      "returned_count": 1, "total_count": 1, "partial": False}, "observed_at": "2026-11-28T12:00:00Z",
            "expires_at": "2026-11-28T12:01:00Z", "rows": [row], "limitations": ["SYNTHETIC_TEST_ONLY · 원천 미검토"]}


def registration(value):
    sample = BASE["sample"].__wrapped__()
    row = value["rows"][0]
    source = {"subject_type": "observation", "subject_id": row["id"], "origin": "unverified",
              "source_origin": "NOT_VERIFIED", "title": "수신 관측 조사 · TEST", "source_context_sha256": "c" * 64,
              "evidence_refs": [row["id"]], "signals": [], "observed_at": row["manager_timestamp"],
              "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                               "incident_verdict": "UNRESOLVED", "observed_at_utc": value["observed_at"],
                               "observation": {key: item for key, item in row.items() if key != "id"}}}
    sample["context"]["source"] = deepcopy(source)
    sample["detail"]["work"]["context"] = deepcopy(source)
    sample["detail"]["history"][0]["context"] = deepcopy(source)
    sample["list"]["works"][0]["context"] = deepcopy(source)
    return sample


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps({"received": received(), **kwargs}), capture_output=True,
                            text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_current_default_has_separate_literal_metadata_and_consistent_distributions():
    result = run()
    assert not result.get("rejected"), result
    assert result["scope"] == "current" and result["accepted"] == 1
    assert result["requests"] == []
    content = text(result["root"])
    for label in ("수신 기록·미검토", "원천 미검토", "합성 표식 있음", "미확인 표식 있음", "Manager 시각", "침해 집계와 별도", "<img src=x onerror=TEST_ONLY>"):
        assert label in content
    assert sum(item["count"] for item in result["analytics"]["trend"]) == 1
    assert sum(item["count"] for item in result["analytics"]["rules"]) == 1
    assert sum(item["count"] for item in result["analytics"]["sources"]) == 1
    buttons = [row for row in nodes(result["root"]) if row.get("attributes", {}).get("data-work-register-observation")]
    assert len(buttons) == 1 and buttons[0]["attributes"]["data-work-register-observation"] == received()["rows"][0]["id"]


def test_exact_query_end_is_included_in_list_and_last_time_bucket():
    value = received()
    value["rows"][0]["manager_timestamp"] = value["query"]["end"]
    result = run(received=value)
    assert not result.get("rejected"), result
    assert result["received"]["status"] == "CONNECTED" and len(result["received"]["rows"]) == 1
    assert result["analytics"]["trend"][-1]["count"] == 1
    for key in ("trend", "rules", "sources"):
        assert sum(item["count"] for item in result["analytics"][key]) == 1
    assert "TEST-DOCUMENT" in text(result["root"])


@pytest.mark.parametrize("mutation", ["partial", "count", "accepted", "duplicate", "outside", "payload"])
def test_unsupported_received_response_fails_closed_without_hiding_retained_sources(mutation):
    value = received()
    if mutation == "partial":
        value["query"]["partial"] = True
    elif mutation == "count":
        value["query"]["total_count"] = 2
    elif mutation == "accepted":
        value["rows"][0]["counts_as_accepted_alert"] = True
    elif mutation == "duplicate":
        value["rows"].append(deepcopy(value["rows"][0])); value["query"].update(total_count=2, returned_count=2)
    elif mutation == "outside":
        value["rows"][0]["manager_timestamp"] = "2026-11-28T12:00:00.001Z"
    else:
        value["rows"][0]["full_log"] = "DO NOT RENDER"
    snapshot = LIVE["snapshot"].__wrapped__()
    snapshot["received"] = value
    result = run(snapshot=snapshot)
    assert not result.get("rejected"), result
    assert result["received"]["status"] == "UNSUPPORTED_RESPONSE" and result["received"]["rows"] == []
    assert len(result["retained"]) == 1 and "TEST-DOCUMENT" not in text(result["root"])


def test_query_ttl_expires_rows_charts_and_pending_registration_without_post():
    sample = registration(received())
    result = run(action="expire", registration=sample["context"])
    assert not result.get("rejected"), result
    assert result["timers"][-1] == 59000 and result["received"]["status"] == "STALE"
    assert result["received"]["rows"] == [] and result["analytics"] is None and result["requests"] == []
    assert result["work"]["context"] is None and result["work"]["writable"] is False
    assert result["work"]["createForm"]["reason"] == "Explicit unverified investigation"
    assert "TEST-DOCUMENT" not in text(result["root"])
    assert run(action="expire-create", registration=sample["context"])["requests"] == []


def test_old_expiry_cannot_clear_a_newer_snapshot():
    result = run(action="late-expiry")
    assert not result.get("rejected"), result
    assert result["received"]["status"] == "CONNECTED" and len(result["received"]["rows"]) == 1


def test_explicit_unverified_registration_uses_existing_work_context_and_safe_native_facts():
    value = received(); sample = registration(value)
    subject = {key: sample["context"]["source"][key] for key in ("subject_type", "subject_id", "origin")}
    responses = [{"status": 200, "body": sample["list"]}, {"status": 200, "body": sample["context"]}]
    result = run(action="register", subject=subject, responses=responses)
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 2 and all(row["method"] == "GET" for row in result["requests"])
    assert "subject_type=observation" in result["requests"][1]["url"] and "origin=unverified" in result["requests"][1]["url"]
    assert "원천 인증·실측 승인·침해 확정이 아닙니다" in text(result["workRoot"])
    assert "<img src=x onerror=TEST_ONLY>" in text(result["workRoot"])
    for origin in ("measured", "synthetic"):
        assert run(action="spoof-register", subject={**subject, "origin": origin})["requests"] == []


def test_create_sends_identity_only_and_keeps_unverified_origin():
    sample = registration(received())
    result = run(action="create", registration=sample["context"], responses=[
        {"status": 200, "body": sample["detail"]}, {"status": 200, "body": sample["list"]}])
    assert not result.get("rejected"), result
    payload = json.loads(next(row["body"] for row in result["requests"] if row["method"] == "POST"))
    assert payload["subject_type"] == "observation" and payload["origin"] == "unverified"
    assert not {"source", "native_facts", "priority", "source_context_sha256"}.intersection(payload)
