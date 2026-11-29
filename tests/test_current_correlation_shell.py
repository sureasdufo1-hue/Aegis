"""Synthetic current-reader UI contracts; no native collection or verdict proof."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECEIVED = runpy.run_path(str(ROOT / "tests/test_received_observations_shell.py"))
BASE = RECEIVED["BASE"]
LIVE = RECEIVED["LIVE"]
NODE, nodes, text = RECEIVED["NODE"], RECEIVED["nodes"], RECEIVED["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = RECEIVED["HARNESS"].split("(async()=>{try{")[0].replace(
    "dashboardAnalytics,validateWorkContext};",
    "dashboardAnalytics,validateWorkContext,validateCurrentCorrelation,currentCorrelationInfo,renderCurrentCorrelation,selectCurrentCorrelation};",
).replace(
    "vm.runInContext(source.split(marker)[0]+`",
    "const listeners={};context.document.addEventListener=(name,listener)=>{listeners[name]=listener;};\n"
    "vm.runInContext(source.split(marker)[0]+source.slice(source.indexOf(marker),"
    "source.indexOf('    document.addEventListener(\"input\", event => {'))+`",
) + r'''
(async()=>{try{
 const a=context.contract;a.state.view='overview';a.state.scope=input.scope||'current';
 // The canonical LIVE fixture defaults to a complete EMPTY admitted window.
 // Compare the existing admission policy without this optional projection;
 // never assume that received candidates are independently admitted alerts.
 const before={...input.snapshot};delete before.current_correlation;
 a.state.snapshot=a.validateOverview(before);
 const acceptedBefore=a.dashboardAnalytics().alerts.map(row=>row.id);
 a.state.snapshot=a.validateOverview(input.snapshot);a.state.snapshotEpoch=4;
 a.state.snapshotRequestAt=0;a.state.receivedDeadline=60000;
 if(input.retained)a.state.work.detail=input.retained;
 const click=(candidate,observation=null)=>{
  const target={dataset:{currentCorrelationCandidate:candidate,...(observation?{currentCorrelationObservation:observation}:{})},
   closest(selector){return selector.includes('data-current-correlation-candidate')?this:null;}};
  listeners.click({target});
 };
 a.renderReceived();a.renderCurrentCorrelation();
 const candidate=a.state.snapshot.currentCorrelationView.candidates[0];
 if(candidate&&['select','member','register','expire','error','late-click'].includes(input.action))click(candidate.candidate_id);
 if(candidate&&['member','register','expire','error'].includes(input.action))click(candidate.candidate_id,candidate.member_observation_ids[0]);
 if(input.action==='expire')a.expireReceived(4);
 if(input.action==='late-click'){a.expireReceived(4);click(candidate.candidate_id,candidate.member_observation_ids[0]);}
 if(input.action==='error'){a.state.error='TEST_ONLY_QUERY_FAILURE';a.renderCurrentCorrelation();}
 if(input.action==='register'&&candidate)await a.openWorkRegistration({subject_type:'observation',subject_id:candidate.member_observation_ids[0],origin:'unverified'});
 a.renderCurrentCorrelation();
 process.stdout.write(JSON.stringify({data:a.currentCorrelationInfo(),selection:a.state.currentCorrelation,
  received:a.receivedInfo(),root:element('current-correlation-root'),receivedRoot:element('received-observations'),
  retained:a.state.work.detail,work:a.state.work,requests,scope:a.state.scope,
  acceptedBefore,acceptedIds:a.dashboardAnalytics().alerts.map(row=>row.id),accepted:a.dashboardAnalytics().alerts.length}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message,requests}));}})();
'''


def snapshot():
    """Constructed metadata and candidate, not measured operational evidence."""
    result = LIVE["snapshot"].__wrapped__()
    received = RECEIVED["received"]()
    first = received["rows"][0]
    first.update(timestamp="2026-11-28T11:58:00Z", sid="9000001")
    second = deepcopy(first)
    second.update(id="obs-" + "b" * 64, document_id="TEST-DOCUMENT-TWO", manager_alert_id="TEST-MANAGER-TWO",
                  timestamp="2026-11-28T11:59:00Z", manager_timestamp="2026-11-28T11:59:01Z", sid="9010001")
    received["rows"].append(second)
    received["query"].update(returned_count=2, total_count=2)
    result["received"] = received
    result["meta"]["response_generated_at"] = received["observed_at"]
    result["current_correlation"] = {
        "schema_version": 1, "scope": "CURRENT_READER_CORRELATION_CANDIDATES_ONLY", "status": "CONNECTED",
        "observed_at": received["observed_at"], "expires_at": received["expires_at"], "reader_scope_sha256": "d" * 64,
        "window_seconds": 900, "source_time_basis": "SOURCE_EVENT_TIMESTAMP_ONLY", "candidates": [{
            "candidate_id": "corr-" + "1" * 64, "data_provenance": "SYNTHETIC", "src_ip": first["src_ip"], "dst_ip": first["dst_ip"],
            "source_time_start": first["timestamp"], "source_time_end": second["timestamp"],
            "stages": ["1. Reconnaissance", "2. Initial Access / Exploitation"], "highest_severity": "HIGH",
            "member_observation_ids": [first["id"], second["id"]], "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False, "incident_verdict": "UNRESOLVED", "activity_status": "SUSPICIOUS_ATTEMPT"}],
        "excluded": [], "model_calls": 0, "actions_created": 0, "approval_requests": [], "runtime_verified": False,
        "limitations": ["SYNTHETIC_TEST_ONLY · 상관 후보는 침해·판정·조치 승인이 아닙니다."],
    }
    return result


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
                             str(ROOT / "dashboard/static/investigation-work.js")],
                            input=json.dumps({"snapshot": snapshot(), **kwargs}), capture_output=True,
                            text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def test_candidates_are_unreviewed_read_only_and_do_not_change_accepted_counts():
    result = run()
    content = text(result["root"])
    for label in ("함께 살펴볼 관측", "900초", "SYNTHETIC", "NOT_VERIFIED", "UNRESOLVED", "자동 접수", "원천 시각", "엔진 파생 우선순위"):
        assert label in content
    assert result["requests"] == [] and result["acceptedIds"] == result["acceptedBefore"]
    assert result["accepted"] == len(result["acceptedBefore"])
    assert not any("data-work-register-observation" in row.get("attributes", {}) for row in nodes(result["root"]))


def test_delegated_candidate_and_member_clicks_open_existing_metadata_without_writes():
    selected = run(action="select")
    assert "구성원 관측 · 원천 시각순" in text(selected["root"])
    assert selected["selection"]["candidate"] == snapshot()["current_correlation"]["candidates"][0]["candidate_id"]
    assert selected["selection"]["observation"] is None and selected["requests"] == []
    member = run(action="member")
    assert "선택한 미검토 관측" in text(member["root"]) and "Manager 기록 시각" in text(member["root"])
    buttons = [row for row in nodes(member["root"]) if row.get("attributes", {}).get("data-work-register-observation")]
    assert len(buttons) == 1 and buttons[0]["attributes"]["data-work-register-observation"] == snapshot()["received"]["rows"][0]["id"]
    assert member["requests"] == [] and not any(row.get("tag") == "img" for row in nodes(member["root"]))


def test_member_registration_reuses_only_existing_explicit_context_gets():
    data = snapshot(); sample = RECEIVED["registration"](data["received"])
    responses = [{"status": 200, "body": sample["list"]}, {"status": 200, "body": sample["context"]}]
    result = run(snapshot=data, action="register", responses=responses)
    assert len(result["requests"]) == 2 and all(row["method"] == "GET" and row["body"] is None for row in result["requests"])
    assert "subject_type=observation" in result["requests"][1]["url"] and "origin=unverified" in result["requests"][1]["url"]
    assert result["work"]["subject"]["subject_id"] == data["received"]["rows"][0]["id"]


@pytest.mark.parametrize("action", ["expire", "late-click", "error"])
def test_expiry_or_query_error_clears_candidates_and_selected_members_but_keeps_work(action):
    retained = BASE["sample"].__wrapped__()["detail"]
    result = run(action=action, retained=retained)
    assert result["data"]["candidates"] == [] and result["selection"] == {"candidate": None, "observation": None}
    assert result["retained"] == retained and result["requests"] == []
    assert "구성원 관측 · 원천 시각순" not in text(result["root"])
    assert not any("data-work-register-observation" in row.get("attributes", {}) for row in nodes(result["root"]))


@pytest.mark.parametrize("mutation", ["member", "pair", "time", "provenance", "accepted", "verdict", "action", "unknown_reason", "future_ttl", "raw"])
def test_malformed_optional_candidates_fail_closed_without_hiding_received_records(mutation):
    data = snapshot(); view = data["current_correlation"]; candidate = view["candidates"][0]
    if mutation == "member": candidate["member_observation_ids"][0] = "obs-" + "f" * 64
    elif mutation == "pair": candidate["src_ip"] = "192.0.2.99"
    elif mutation == "time": candidate["source_time_start"] = "2026-11-28T11:40:00Z"
    elif mutation == "provenance": candidate["data_provenance"] = "UNKNOWN"
    elif mutation == "accepted": candidate["counts_as_accepted_alert"] = True
    elif mutation == "verdict": candidate["incident_verdict"] = "TRUE_POSITIVE"
    elif mutation == "action": view["actions_created"] = 1
    elif mutation == "unknown_reason": view["excluded"] = [{"observation_id": data["received"]["rows"][0]["id"], "reason_code": "UNTRUSTED_FREE_TEXT"}]
    elif mutation == "future_ttl": view["expires_at"] = "2026-11-28T12:02:00Z"
    else: candidate["full_log"] = "PRIVATE_RAW_MUST_NOT_RENDER"
    result = run(snapshot=data)
    assert result["data"]["status"] == "UNAVAILABLE" and result["data"]["candidates"] == []
    assert len(result["received"]["rows"]) == 2 and "TEST-DOCUMENT" in text(result["receivedRoot"])
    assert "PRIVATE_RAW_MUST_NOT_RENDER" not in text(result["root"]) and result["acceptedIds"] == result["acceptedBefore"] and result["requests"] == []


def test_empty_candidate_reason_and_exclusions_do_not_claim_no_attack_or_health():
    data = snapshot(); view = data["current_correlation"]
    view["candidates"] = []; view["excluded"] = [{"observation_id": data["received"]["rows"][0]["id"], "reason_code": "SOURCE_TIMESTAMP_MISSING"}]
    result = run(snapshot=data)
    content = text(result["root"])
    for label in ("상관 후보가 없습니다", "안전·공격 부재의 판정은 아닙니다", "원천 발생 시각 미제공", "기존 수신 목록은 유지"):
        assert label in content
    assert result["requests"] == [] and len(result["received"]["rows"]) == 2


def test_absent_optional_projection_and_historical_scope_preserve_existing_screen():
    data = snapshot(); del data["current_correlation"]
    result = run(snapshot=data)
    assert result["data"]["status"] == "NOT_VERIFIED" and len(result["received"]["rows"]) == 2
    historical = run(scope="historical")
    assert historical["root"]["hidden"] is True and historical["root"]["children"] == [] and historical["requests"] == []


def test_unknown_provenance_and_missing_priority_remain_unknown_instead_of_measured():
    data = snapshot()
    for row in data["received"]["rows"]:
        row["synthetic_marker_present"] = False
    data["current_correlation"]["candidates"][0].update(data_provenance="UNKNOWN", highest_severity=None)
    result = run(snapshot=data)
    assert result["data"]["status"] == "CONNECTED" and result["requests"] == []
    assert "출처 미확인 · UNKNOWN" in text(result["root"]) and "파생 우선순위 미제공" in text(result["root"])


def test_actual_backend_dto_from_synthetic_fixture_joins_the_same_received_rows():
    import test_current_correlation as canonical

    data = snapshot()
    rows, receipt = canonical.prepared([canonical.event(1, 9000001, -40), canonical.event(2, 9010001)])
    data["received"] = receipt
    data["meta"]["response_generated_at"] = receipt["observed_at"]
    data["current_correlation"] = canonical.build_current_correlation(rows, received=receipt,
        reader_scope_sha256=canonical.SCOPE_HASH, now=canonical.NOW)
    result = run(snapshot=data, action="member")
    assert result["data"]["status"] == "CONNECTED" and len(result["data"]["candidates"]) == 1
    assert "출처 미확인 · UNKNOWN" in text(result["root"]) and "선택한 미검토 관측" in text(result["root"])
    assert result["requests"] == []


@pytest.mark.parametrize("malformed", [False, True])
def test_existing_independently_admitted_positive_control_is_preserved_with_or_without_valid_candidates(malformed):
    # Reuse the existing source-commitment unit fixture, not a new admission or
    # an upgrade of the unreviewed received rows used by the correlation view.
    data = LIVE["_with_row"](snapshot())
    expected_ids = [row["id"] for row in data["current"]["alerts"]]
    assert expected_ids
    if malformed:
        data["current_correlation"]["actions_created"] = 1
    result = run(snapshot=data)
    assert result["acceptedBefore"] == expected_ids == result["acceptedIds"]
    assert result["accepted"] == len(expected_ids) and result["requests"] == []
    assert result["data"]["status"] == ("UNAVAILABLE" if malformed else "CONNECTED")
