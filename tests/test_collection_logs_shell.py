"""Synthetic collection-log UI checks using the existing literal DOM harness."""
import json
import runpy
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_case_feedback_shell.py"))
NODE, nodes, text = BASE["NODE"], BASE["nodes"], BASE["text"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].split("(async()=>{")[0].replace(
    "const elements=new Map(),requests=[];", "const elements=new Map(),requests=[],timers=[];"
).replace("setTimeout:()=>1,clearTimeout:()=>{},", "setTimeout:(callback,delay)=>{timers.push({callback,delay});return timers.length;},clearTimeout:()=>{},").replace(
    "elements.set('announcer',new Node('fixture'));", "elements.set('announcer',new Node('fixture'));elements.set('collection-logs-root',new Node('section'));"
).replace(
    "validateImprovementEnvelope,caseImprovementSection,loadCaseImprovements,\n createCaseImprovement,resetCaseImprovements,state",
    "state,loadCollectionLogs,renderCollectionLogs,cancelCollectionLogsRead,expireCollectionLogs"
) + r'''
(async()=>{const a=context.contract;a.state.view='collection';
 a.state.snapshot={retained:'KEEP SNAPSHOT'};a.state.ai={retained:'KEEP AI'};
 if(input.action==='load'||input.action==='filter'||input.action==='expire'||input.action==='failure')await a.loadCollectionLogs();
 if(input.action==='filter')a.state.collectionLogs.filter=input.filter;
 if(input.action==='expire')timers.find(item=>item.delay>=59000).callback();
 if(input.action==='failure')await a.loadCollectionLogs();
 if(input.action==='late'){const pending=a.loadCollectionLogs();a.state.view='investigation';a.cancelCollectionLogsRead();resolveDeferred();await pending;}
 a.renderCollectionLogs();process.stdout.write(JSON.stringify({view:a.state.collectionLogs,root:elements.get('collection-logs-root'),requests,snapshot:a.state.snapshot,ai:a.state.ai}));
})().catch(error=>{process.stderr.write(String(error.stack));process.exitCode=1;});
'''


def dto():
    return {"schema_version": 1, "scope": "LOCAL_WAZUH_COLLECTION_LOGS_ONLY", "status": "PARTIAL",
            "observed_at_utc": "2026-11-28T10:00:00Z", "expires_at_utc": "2026-11-28T10:01:00Z",
            "components": [{"name": "soc-wazuh-" + name, "image": "wazuh/fixture:4.14.7", "running": True,
                            "status": "running", "started_at_utc": "2026-11-28T09:00:00Z"}
                           for name in ("manager", "indexer", "dashboard")],
            "agents": [{"id": "000", "name": "local-manager", "status": "active"},
                       {"id": "001", "name": "soc-sensor", "status": "disconnected"}],
            "rows": [{"id": "a" * 64, "channel": "ALERT_METADATA", "timestamp_text": "2026-11-26T10:53:43Z",
                      "timestamp_utc": "2026-11-26T10:53:43Z", "time_scope": "HISTORICAL", "agent_id": "001",
                      "agent_name": "soc-sensor", "rule_id": "100101", "rule_level": 6, "component": None,
                      "level": None, "message": None, "message_withheld": True,
                      "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False},
                     {"id": "b" * 64, "channel": "MANAGER_OPERATIONAL", "timestamp_text": "2026/11/28 10:00:00",
                      "timestamp_utc": None, "time_scope": "TIME_UNVERIFIED", "agent_id": None,
                      "agent_name": None, "rule_id": None, "rule_level": None, "component": "wazuh-analysisd",
                      "level": "INFO", "message": "Synthetic safe operational line", "message_withheld": False,
                      "source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False}],
            "sources": [{"channel": channel, "status": "AVAILABLE", "bytes": 256, "returned": 2} for channel in
                        ("CONTAINER_STATE", "ALERT_METADATA", "MANAGER_OPERATIONAL", "AGENT_STATE")],
            "limitations": ["관측한 로컬 자료 범위이며 실측 경보 판정이 아닙니다."], "model_calls": 0, "actions_created": 0}


def run(action="render", value=None, **extra):
    payload = {"action": action, **extra}
    if "responses" not in payload and action != "render":
        payload["responses"] = [{"status": 200, "body": value or dto(), "deferred": action == "late"}]
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js")], input=json.dumps(payload),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_collection_navigation_and_initial_render_do_not_query_automatically():
    result = run()
    assert result["requests"] == [] and result["view"]["data"] is None
    markup = (ROOT / "dashboard/templates/console.html").read_text(encoding="utf-8")
    assert 'data-view="collection"' in markup and "실제 수집 로그 보기" in markup
    assert 'data-action="collection-logs-load"' in markup


def test_explicit_get_separates_collection_metadata_history_and_accepted_alerts():
    result = run("load")
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"
    assert result["requests"][0]["url"] == "/api/console/collection-logs"
    content = text(result["root"])
    for label in ("Manager 로컬 읽기 · 원천 실측 미확인", "Running", "disconnected", "ID 000", "시각 기준 미확인", "현재 사건 아님", "메타데이터만 표시"):
        assert label in content
    assert result["snapshot"] == {"retained": "KEEP SNAPSHOT"} and result["ai"] == {"retained": "KEEP AI"}


def test_channel_filter_is_client_only_and_does_not_fetch_or_reclassify_rows():
    result = run("filter", filter="MANAGER_OPERATIONAL")
    assert len(result["requests"]) == 1
    control = next(item for item in nodes(result["root"]) if item.get("attributes", {}).get("id") == "collection-log-channel")
    assert control["attributes"]["aria-label"] == "표시 채널"
    assert "Synthetic safe operational line" in text(result["root"])
    assert "규칙 100101" not in text(result["root"])
    assert all(not row["counts_as_accepted_alert"] for row in result["view"]["data"]["rows"])


def test_receipt_expiry_clears_rows_and_component_status_without_refresh():
    result = run("expire")
    assert len(result["requests"]) == 1 and result["view"]["data"] is None and result["view"]["expired"] is True
    assert "자료 유효시간 60초" in text(result["root"])
    assert "Running" not in text(result["root"]) and "Synthetic safe operational line" not in text(result["root"])


def test_late_response_cannot_attach_after_leaving_collection_view():
    result = run("late")
    assert result["view"]["data"] is None and result["view"]["loading"] is False


def test_failed_refresh_discards_old_rows_and_never_uses_private_error_body():
    result = run("failure", responses=[{"status": 200, "body": dto()}, {"status": 503, "body": {"detail": "PRIVATE"}}])
    assert len(result["requests"]) == 2 and result["view"]["data"] is None
    assert "PRIVATE" not in text(result["root"]) and "Synthetic safe operational line" not in text(result["root"])


@pytest.mark.parametrize("changed", ["authority", "accepted", "expiry", "component"])
def test_unexpected_authority_or_contract_fails_closed(changed):
    value = dto()
    if changed == "authority": value["actions_created"] = 1
    elif changed == "accepted": value["rows"][0]["counts_as_accepted_alert"] = True
    elif changed == "expiry": value["expires_at_utc"] = "2026-11-28T11:00:00Z"
    else: value["components"][0]["running"] = "Healthy"
    result = run("load", value)
    assert result["view"]["data"] is None and result["view"]["error"]


def test_operational_markup_is_literal_and_unknown_states_do_not_become_running():
    value = dto(); literal = '<img src="https://example.invalid/private" onerror="run()">'
    value["rows"][1]["message"] = literal
    value["components"][0].update(running=None, status=None, image=None, started_at_utc=None)
    value["sources"][1].update(status="ABSENT", bytes=None, returned=0)
    result = run("load", value)
    content = text(result["root"])
    assert literal in content and "실행 상태 미확인" in content and "해당 원천 자료 없음" in content
    assert not any(item["tag"] in {"img", "script", "iframe"} for item in nodes(result["root"]))
