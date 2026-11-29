"""Synthetic UI continuity checks; no native service, reader or model execution."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_investigation_work_shell.py"))
COLLECTION = runpy.run_path(str(ROOT / "tests/test_collection_logs_shell.py"))
INTELLIGENCE = runpy.run_path(str(ROOT / "tests/test_observation_intelligence_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{try{")[0].replace(
    "const elements=new Map(),requests=[],downloads=[];", "const elements=new Map(),requests=[],downloads=[],timers=[];"
).replace("setTimeout:()=>1,clearTimeout:()=>{},", "setTimeout:(callback,delay)=>{timers.push({callback,delay});return timers.length;},clearTimeout:()=>{},").replace(
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport};",
    "loadInvestigationWorkDetail,openWorkRegistration,saveInvestigationWork,downloadInvestigationWorkReport,validateCollectionLogs,renderCollectionLogs,loadCollectionLogs,expireCollectionLogs,serviceRegistrationAvailable,expireReceived,validateWorkContext,validateReaderOperations,renderReaderOperations,scheduleReaderOperationsExpiry,validateWorkObservationIntelligence};"
) + r'''
(async()=>{try{
 const a=context.contract,w=a.state.work;a.state.view='collection';
 if(input.collection){a.state.collectionLogs.data=a.validateCollectionLogs(input.collection);a.state.collectionLogs.expiryDeadline=60000;a.state.collectionLogs.expiryEpoch=4;}
 if(input.registration){w.context=input.registration;w.subject=input.registration.source;w.registrationSource='SERVICE';w.writable=true;
  w.createForm={...a.newWorkForm(),actor:'Synthetic analyst',reason:'Keep explicit service investigation'};}
 if(input.action==='load')await a.loadCollectionLogs();
 if(input.action==='register')await a.openWorkRegistration(input.subject);
 if(input.action==='create')await a.saveInvestigationWork('create');
 if(input.action==='expire-create'){a.expireCollectionLogs(4);await a.saveInvestigationWork('create');}
 if(input.action==='expire-saved'){w.detail=input.detail;w.subject=null;w.selected=input.detail.work.work_id;
  w.revision=input.detail.work.revision;w.writable=input.detail.writable;w.editForm=a.newWorkForm(input.detail.work);a.expireCollectionLogs(4);}
 if(input.action==='sensor-expiry'){a.state.snapshot={};a.state.snapshotEpoch=4;a.expireReceived(4);}
 if(input.action==='late-context'){const pending=a.openWorkRegistration(input.subject);a.expireCollectionLogs(4);resolveDeferred();await pending;}
 if(input.action==='context')a.validateWorkContext(input.registration.source);
 if(input.action==='intelligence')a.validateWorkObservationIntelligence(input.intelligence,input.detail.work);
 if(input.reader){a.state.snapshot={readerOperationsView:a.validateReaderOperations(input.reader)};a.state.snapshotEpoch=4;a.state.snapshotRequestAt=0;
  if(input.action==='reader-expire'){a.scheduleReaderOperationsExpiry(a.state.snapshot,4);timers.at(-1).callback();}a.renderReaderOperations();}
 a.renderCollectionLogs();if(w.context||w.detail)a.renderInvestigationWork();
 process.stdout.write(JSON.stringify({collection:a.state.collectionLogs,work:w,root:element('collection-logs-root'),workRoot:element('investigation-work-root'),
  readerRoot:element('reader-operations-root'),readerSummary:element('reader-operations-summary'),requests,
  available:input.subject?a.serviceRegistrationAvailable(input.subject):null}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def collection():
    value = COLLECTION["dto"]()
    value.update(status="AVAILABLE", observed_at_utc="2026-11-29T01:00:00Z", expires_at_utc="2026-11-29T01:01:00Z")
    row = {"id": "obs-" + "e" * 64, "source_scope": "MANAGER_WEB_ACCESS_METADATA_ONLY",
           "identity_basis": "MANAGER_EVENT_AND_SOURCE_IDENTITY", "manager_name": "soc-wazuh-manager",
           "manager_alert_id": "1795913999.1234", "agent_id": "002", "agent_name": "soc-victim", "agent_ip": "10.77.30.20",
           "location": "journald", "decoder": "soc-lab-python-http", "rule_id": "100130", "native_level": 3,
           "http_method": "HEAD", "http_status": 200, "src_ip": "10.77.20.20", "timestamp": None,
           "manager_timestamp": "2026-11-29T00:59:59Z", "index": None, "document_id": None,
           "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED"}
    value["rows"] = [{"id": "e" * 64, "manager_alert_id": row["manager_alert_id"], "channel": "ALERT_METADATA",
                      "timestamp_text": row["manager_timestamp"], "timestamp_utc": row["manager_timestamp"], "time_scope": "RECENT",
                      "agent_id": "002", "agent_name": "soc-victim", "rule_id": "100130", "rule_level": 3, "component": None,
                      "level": None, "message": None, "message_withheld": True,
                      "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False}]
    value["service_observations"] = {"schema_version": 1, "scope": "MANAGER_WEB_ACCESS_METADATA_ONLY", "status": "CONNECTED",
        "observed_at": value["observed_at_utc"], "expires_at": value["expires_at_utc"], "rows": [row], "limitations": [],
        "model_calls": 0, "actions_created": 0}
    return value


def sample():
    value = BASE["sample"].__wrapped__()
    envelope = collection()["service_observations"]; row = envelope["rows"][0]
    source = {"subject_type": "observation", "subject_id": row["id"], "origin": "unverified", "source_origin": "NOT_VERIFIED",
              "title": "웹 요청 관측 · HEAD 200", "source_context_sha256": "c" * 64, "evidence_refs": [row["id"]], "signals": [],
              "observed_at": None, "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                  "incident_verdict": "UNRESOLVED", "observed_at_utc": envelope["observed_at"],
                  "observation": {key: item for key, item in row.items() if key != "id"}}}
    value["context"]["source"] = deepcopy(source)
    value["detail"]["work"]["context"] = deepcopy(source)
    value["detail"]["history"][0]["context"] = deepcopy(source)
    value["list"]["works"][0]["context"] = deepcopy(source)
    return value


def reader():
    return {"schema_version": 1, "scope": "READ_ONLY_READER_OPERATIONS_ONLY", "status": "CONNECTED", "observed_at_utc": "2026-11-29T01:00:00Z",
            "calendar": {"utc_day": "2026-11-29", "kst_day": "2026-11-29", "kst_utc_offset": "+09:00",
                "utc_day_index": "wazuh-alerts-4.x-2026.11.29", "utc_day_in_scope": True, "query_days_utc": ["2026-11-29"], "unreviewed_query_days_utc": []},
            "review": {"status": "ACTIVE", "expires_at_utc": "2026-11-29T02:00:00Z"},
            "query": {"start": "2026-11-29T00:55:00Z", "end": "2026-11-29T00:59:59Z", "requested_at": "2026-11-29T00:59:59Z",
                "observed_at": "2026-11-29T01:00:00Z", "indices": ["wazuh-alerts-4.x-2026.11.29"], "window_seconds": 299.0, "limit": 100, "complete": True},
            "freshness": {"last_successful_query_at": "2026-11-29T01:00:00Z", "last_received_manager_at": "2026-11-29T00:59:58Z",
                "effective_expires_at": "2026-11-29T01:00:59Z", "ttl_seconds": 60.0, "remaining_seconds": 59.0},
            "next_steps": [], "limitations": [], "actions_created": 0, "automatic_changes": False}


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                            str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(kwargs),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def subject():
    return {"subject_type": "observation", "subject_id": collection()["service_observations"]["rows"][0]["id"], "origin": "unverified"}


def test_service_button_requires_exact_separate_metadata_join_and_does_not_post_on_render():
    result = run(collection=collection(), subject=subject())
    assert not result.get("rejected"), result
    assert result["requests"] == [] and result["available"] is True
    assert "서비스 로그 조사 접수" in text(result["root"]) and "HEAD · HTTP 200" in text(result["root"])
    assert "침해의 확인이 아닙니다" in text(result["root"])


@pytest.mark.parametrize("mutation", ["join", "accepted", "scope", "payload", "stale", "old", "identity", "partial"])
def test_malformed_service_component_hides_intake_without_hiding_collection_logs(mutation):
    value = collection(); row = value["service_observations"]["rows"][0]
    if mutation == "join": value["rows"][0]["manager_alert_id"] = "different"
    elif mutation == "accepted": row["counts_as_accepted_alert"] = True
    elif mutation == "scope": row["source_scope"] = "CURRENT_UNREVIEWED_METADATA_ONLY"
    elif mutation == "payload": row["full_log"] = "PRIVATE"
    elif mutation == "stale": value["service_observations"]["status"] = "STALE"
    elif mutation == "old": row["manager_timestamp"] = "2026-11-28T01:00:00Z"
    elif mutation == "identity": row["agent_id"] = "001"
    else: value["status"] = "PARTIAL"
    result = run(collection=value, subject=subject())
    assert not result.get("rejected"), result
    assert result["collection"]["data"] is not None and result["available"] is False
    assert "서비스 로그 조사 접수" not in text(result["root"]) and result["requests"] == []


def test_explicit_service_registration_and_post_reuse_work_identity_only():
    data = sample()
    opened = run(action="register", collection=collection(), subject=subject(), responses=[
        {"status": 200, "body": data["list"]}, {"status": 200, "body": data["context"]}])
    assert not opened.get("rejected"), opened
    assert all(row["method"] == "GET" for row in opened["requests"])
    assert opened["work"]["registrationSource"] == "SERVICE" and "서비스 수집 로그 보기" in text(opened["workRoot"])
    saved = run(action="create", collection=collection(), registration=data["context"], subject=subject(), responses=[
        {"status": 200, "body": data["detail"]}, {"status": 200, "body": data["list"]}])
    assert not saved.get("rejected"), saved
    body = json.loads(next(row["body"] for row in saved["requests"] if row["method"] == "POST"))
    assert body["subject_id"] == subject()["subject_id"] and body["origin"] == "unverified"
    assert not {"source", "native_facts", "priority", "source_context_sha256"}.intersection(body)


def test_service_expiry_preserves_form_and_saved_work_without_post_or_cross_reader_invalidation():
    data = sample()
    expired = run(action="expire-create", collection=collection(), registration=data["context"], subject=subject())
    assert expired["requests"] == [] and expired["work"]["context"] is None
    assert expired["work"]["createForm"]["reason"] == "Keep explicit service investigation"
    assert expired["available"] is False and "자료 유효시간 60초" in text(expired["root"])
    saved = run(action="expire-saved", collection=collection(), detail=data["detail"])
    assert not saved.get("rejected"), saved
    assert saved["work"]["detail"] == data["detail"] and saved["requests"] == []
    independent = run(action="sensor-expiry", collection=collection(), registration=data["context"], subject=subject())
    assert independent["work"]["context"] is not None and independent["available"] is True


def test_late_context_response_after_service_expiry_is_not_attached():
    data = sample()
    result = run(action="late-context", collection=collection(), subject=subject(), responses=[
        {"status": 200, "body": data["list"]}, {"status": 200, "body": data["context"], "deferred": True}])
    assert not result.get("rejected"), result
    assert result["work"]["context"] is None and result["work"]["writable"] is False
    assert all(row["method"] == "GET" for row in result["requests"])


def test_reader_operations_shows_exact_scope_and_expiry_without_grants_or_new_queries():
    result = run(reader=reader())
    assert not result.get("rejected"), result
    content = text(result["readerRoot"])
    for label in ("wazuh-alerts-4.x-2026.11.29", "검토 종료", "이번 조회에서 선택한 최근 Manager 시각", "전체 SIEM의 마지막", "자동 변경하지 않으며"):
        assert label in content
    assert result["requests"] == []
    expired = run(action="reader-expire", reader=reader())
    assert expired["requests"] == [] and "읽기 기한·자료 만료" in text(expired["readerSummary"])


def test_reader_unconfigured_calendar_scope_is_unknown_and_service_intake_is_independent():
    value = reader(); value.update(status="NOT_VERIFIED", query=None)
    value["calendar"]["utc_day_in_scope"] = None
    value["review"] = {"status": "NOT_CONFIGURED", "expires_at_utc": None}
    value["freshness"] = {key: None for key in value["freshness"]}
    result = run(reader=value, collection=collection(), subject=subject())
    assert not result.get("rejected"), result
    assert result["available"] is True and "범위 미확인" in text(result["readerRoot"])


def test_service_intelligence_keeps_null_index_and_agent_address_separate_from_destination():
    data = sample(); _, intelligence = INTELLIGENCE["sample"]()
    source = data["detail"]["work"]["context"]
    observation = {**source["native_facts"]["observation"], "subject_id": source["subject_id"],
        "received_at_utc": source["native_facts"]["observed_at_utc"], "signature": None, "signature_withheld": False,
        "sid": None, "rev": None, "dst_ip": None, "src_port": None, "dst_port": None, "protocol": None,
        "synthetic_marker_present": None, "unknown_marker_present": None, "reference_ids": ["O1"]}
    intelligence.update(observation_id=source["subject_id"], observation_context_sha256=source["source_context_sha256"],
                        observation=observation)
    intelligence["assets"][0]["matched_addresses"] = [{"address": observation["agent_ip"], "observation_field": "agent_ip"}]
    result = run(action="intelligence", detail=data["detail"], intelligence=intelligence)
    assert not result.get("rejected"), result
    assert result["requests"] == []
    intelligence["observation"]["index"] = "wazuh-alerts-4.x-2026.11.29"
    assert run(action="intelligence", detail=data["detail"], intelligence=intelligence).get("rejected") is True
