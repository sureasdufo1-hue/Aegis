"""Synthetic DOM/transport ELK contracts; no live services, models, or work journal writes."""
import json
import runpy
import subprocess
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from dashboard.elk_observations import ElkObservationCache
from dashboard.observation_intelligence import build_observation_intelligence

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "const elements=new Map(),requests=[],downloads=[];", "const elements=new Map(),requests=[],downloads=[],timers=[];"
).replace("setTimeout:()=>1,clearTimeout:()=>{},", "setTimeout:(callback,delay)=>{timers.push({callback,delay});return timers.length;},clearTimeout:()=>{},").replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,validateElkLogs,renderElkLogs,loadElkLogs,expireElkLogs,cancelElkLogsRead,clearElkLogs,elkRegistrationAvailable,validateWorkContext,validateWorkObservationIntelligence,changeView};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work;a.state.view='collection';
 if(input.data){a.state.elkLogs.data=a.validateElkLogs(input.data,input.data.provenance);a.state.elkLogs.expiryDeadline=60000;a.state.elkLogs.expiryEpoch=4;}
 if(input.provenance)a.state.elkLogs.provenance=input.provenance;
 if(input.registration){w.context=input.registration;w.subject=input.registration.source;w.registrationSource='ELK';w.writable=true;
  w.createForm={...a.newWorkForm(),actor:'Synthetic analyst',reason:'Keep explicit ELK investigation'};}
 if(input.detail){w.detail=input.detail;w.selected=input.detail.work.work_id;w.revision=input.detail.work.revision;
  w.writable=input.detail.writable;w.editForm=a.newWorkForm(input.detail.work);}
 if(input.action==='load')await a.loadElkLogs();
 if(input.action==='register')await a.openWorkRegistration(input.subject);
 if(input.action==='create')await a.saveInvestigationWork('create');
 if(input.action==='expire-create'){a.expireElkLogs(4);await a.saveInvestigationWork('create');}
 if(input.action==='expire-saved')a.expireElkLogs(4);
 if(input.action==='late'){const pending=a.loadElkLogs();a.state.view='overview';a.cancelElkLogsRead();resolveDeferred();await pending;}
 if(input.action==='late-context'){const pending=a.openWorkRegistration(input.subject);a.expireElkLogs(4);resolveDeferred();await pending;}
 if(input.action==='context')a.validateWorkContext(input.registration.source);
 if(input.action==='intelligence')a.validateWorkObservationIntelligence(input.intelligence,input.detail.work);
 if(input.action==='clear'){a.cancelElkLogsRead();a.clearElkLogs();a.state.elkLogs.provenance='SYNTHETIC';}
 a.renderElkLogs();if(w.context||w.detail)a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({elk:a.state.elkLogs,work:w,root:element('elk-logs-root'),workRoot:element('investigation-work-root'),requests,
  available:input.subject?a.elkRegistrationAvailable(input.subject):null}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def fixture():
    event = {"id": "a" * 64, "index": ".ds-logs-wazuh.alert-default-2026.11.29-000001",
        "timestamp": "2026-11-29T11:59:58.123000000Z", "received_at": "2026-11-29T11:59:59.123456789Z",
        "event_id": "a" * 64, "module": "wazuh", "dataset": "wazuh.alert", "action": None,
        "severity": None, "native_level": 3, "rule_name": None, "rule_id": "5715",
        "source_ip": "10.77.10.10", "source_port": 40123, "destination_ip": None, "destination_port": None,
        "protocol": "tcp", "mitre_technique": None, "host": None, "agent_id": "001", "agent_name": "soc-sensor",
        "manager_name": "soc-wazuh-manager", "source_record_sha256": "b" * 64, "source_record_bytes": 512,
        "source_binding_id": "fixture-manager-binding", "profile_sha256": "c" * 64, "ingest_mode": "ONLINE",
        "provenance": "NOT_VERIFIED", "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
        "incident_verdict": "UNRESOLVED"}
    now = datetime(2026, 11, 29, 12, tzinfo=UTC)
    cache = ElkObservationCache()
    intake = cache.publish([event], observed_at=now, review_expires_at=now + timedelta(minutes=5))
    source = cache.context(intake["rows"][0]["id"], now=now)
    data = {"scope": "EXPLICIT_ELK_METADATA_READ_ONLY", "status": "CONNECTED", "error": None,
        "runtime_verified": False, "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
        "actions_created": 0, "observed_at_utc": intake["observed_at"], "provenance": "NOT_VERIFIED",
        "total": 1, "count": 1, "events": [event], "query": {"start": "2026-11-29T11:45:00Z",
            "end": "2026-11-29T12:00:00Z", "time_field": "event.ingested", "indices": [event["index"]],
            "limit": 50, "provenance": "NOT_VERIFIED"}, "investigation_observations": intake}
    work = BASE["sample"].__wrapped__()
    work["context"]["source"] = deepcopy(source)
    work["detail"]["work"]["context"] = deepcopy(source)
    work["detail"]["history"][0]["context"] = deepcopy(source)
    work["list"]["works"][0]["context"] = deepcopy(source)
    work["detail"]["work"]["current_context_sha256"] = source["source_context_sha256"]
    subject = {key: source[key] for key in ("subject_type", "subject_id", "origin")}
    return data, work, subject


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
        str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(kwargs),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_actual_template_has_explicit_panel_and_named_provenance_without_legacy_navigation():
    template = (ROOT / "dashboard/templates/console.html").read_text(encoding="utf-8")
    assert 'id="elk-logs-root"' in template and 'data-action="elk-logs-load"' in template
    assert 'aria-label="ELK 선언 출처"' in template
    source = (ROOT / "dashboard/static/console.js").read_text(encoding="utf-8")
    handler = source.split('if (event.target?.id === "elk-provenance") {')[1].split('const timelineField')[0]
    assert 'cancelElkLogsRead(); clearElkLogs();' in handler and 'loadElkLogs' not in handler
    result = run()
    assert result["requests"] == [] and "미확인" in text(result["root"])
    assert "0건으로 바꾸지 않습니다" in text(result["root"])


def test_manual_read_displays_original_level_nine_digit_received_time_and_no_mutation():
    data, _, subject = fixture()
    result = run(action="load", subject=subject, responses=[{"status": 200, "body": data}])
    assert not result.get("rejected"), result
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    url = result["requests"][0]["url"]
    assert "limit=50" in url and "provenance=NOT_VERIFIED" in url and "time_field=event.ingested" in url
    content = text(result["root"])
    for label in ("NOT_VERIFIED", "Wazuh level 3", "11:59:59.123456789Z", "Manager 기록 시각과 EVE 원천 기록 시각을 구분", "침해 집계가 아닙니다"):
        assert label in content
    assert result["available"] is True


@pytest.mark.parametrize("mutation", ["join", "profile", "accepted", "raw", "scope", "provenance", "time", "severity"])
def test_source_binding_or_raw_schema_tampering_rejects_component(mutation):
    data, _, _ = fixture(); row = data["investigation_observations"]["rows"][0]
    if mutation == "join": row["document_id"] = "d" * 64
    elif mutation == "profile": row["profile_sha256"] = "e" * 64
    elif mutation == "accepted": row["counts_as_accepted_alert"] = True
    elif mutation == "raw": data["events"][0]["full_log"] = "SYNTHETIC_PRIVATE_BODY"
    elif mutation == "scope": row["source_scope"] = "CURRENT_UNREVIEWED_METADATA_ONLY"
    elif mutation == "provenance": row["source_declared_provenance"] = "LIVE_MEASURED"
    elif mutation == "time": data["events"][0]["received_at"] = "2026-11-28T00:00:00Z"
    else: data["events"][0]["severity"] = 9
    assert run(data=data).get("rejected") is True


def test_unavailable_refresh_hides_old_rows_and_does_not_reflect_error_or_fake_zero():
    data, _, subject = fixture()
    result = run(action="load", data=data, subject=subject, responses=[{"status": 503, "body": {"detail": "SYNTHETIC_PRIVATE_ERROR"}}])
    assert not result.get("rejected"), result
    assert result["elk"]["data"] is None and result["available"] is False
    content = text(result["root"])
    assert "미확인" in content and "SYNTHETIC_PRIVATE_ERROR" not in content
    assert "Wazuh level 3" not in content and len(result["requests"]) == 1


def test_registration_uses_only_cached_identity_and_explicit_work_post():
    data, work, subject = fixture()
    opened = run(action="register", data=data, subject=subject, responses=[
        {"status": 200, "body": work["list"]}, {"status": 200, "body": work["context"]}])
    assert not opened.get("rejected"), opened
    assert opened["work"]["context"] == work["context"] and opened["work"]["registrationSource"] == "ELK"
    assert all(row["method"] == "GET" for row in opened["requests"])
    assert "ELK 수집 자료 보기" in text(opened["workRoot"])
    saved = run(action="create", data=data, registration=work["context"], subject=subject, responses=[
        {"status": 200, "body": work["detail"]}, {"status": 200, "body": work["list"]}])
    assert not saved.get("rejected"), saved
    body = json.loads(next(row["body"] for row in saved["requests"] if row["method"] == "POST"))
    assert body["subject_id"] == subject["subject_id"] and body["origin"] == "unverified"
    assert not {"source", "native_facts", "source_context_sha256", "priority"}.intersection(body)


def test_expiry_and_source_switch_preserve_forms_and_saved_work_without_post():
    data, work, subject = fixture()
    for action in ("expire-create", "clear"):
        result = run(action=action, data=data, registration=work["context"], subject=subject)
        assert not result.get("rejected"), result
        assert result["requests"] == [] and result["available"] is False and result["work"]["context"] is None
        assert result["work"]["createForm"]["reason"] == "Keep explicit ELK investigation"
    saved = run(action="expire-saved", data=data, detail=work["detail"])
    assert saved["work"]["detail"] == work["detail"] and saved["requests"] == []


def test_late_read_or_context_cannot_restore_expired_or_abandoned_selection():
    data, work, subject = fixture()
    result = run(action="late", responses=[{"status": 200, "body": data, "deferred": True}])
    assert result["elk"]["data"] is None and len(result["requests"]) == 1
    late = run(action="late-context", data=data, subject=subject, responses=[
        {"status": 200, "body": work["list"]}, {"status": 200, "body": work["context"], "deferred": True}])
    assert not late.get("rejected"), late
    assert late["work"]["context"] is None and late["work"]["writable"] is False
    assert all(row["method"] == "GET" for row in late["requests"])


def test_existing_intelligence_flow_accepts_explicit_elk_metadata_and_rejects_rebinding():
    _data, work, _ = fixture()
    intel = build_observation_intelligence({**work["detail"]["work"], "actions_created": 0, "approval_requests": [],
        "verdict_changed": False, "case_verdict_changed": False, "knowledge_promoted": False}, asset_details=[], related_cases=[],
        now=datetime(2026, 11, 29, 12, tzinfo=UTC))
    result = run(action="intelligence", detail=work["detail"], intelligence=intel)
    assert not result.get("rejected"), result
    assert "Manager 경보 기록 시각" in text(result["workRoot"])
    intel["observation"]["source_record_sha256"] = "f" * 64
    assert run(action="intelligence", detail=work["detail"], intelligence=intel).get("rejected") is True
