"""Synthetic view contracts; these tests do not establish live log ingestion."""
import json
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/operations-overview.js"
NODE = shutil.which("node")
HARNESS = r"""
const fs=require('fs'),vm=require('vm');
const model=JSON.parse(fs.readFileSync(0,'utf8'));
const effects=[];
class Node {
 constructor(tag){this.tag=tag;this.className='';this.textContent='';this.attributes={};this.children=[];}
 setAttribute(name,value){this.attributes[name]=String(value);}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 set innerHTML(_value){throw new Error('HTML interpolation is forbidden');}
 get innerHTML(){throw new Error('HTML interpolation is forbidden');}
}
const forbidden=name=>(..._args)=>{effects.push(name);throw new Error('External effect '+name);};
const context={document:{createElement:tag=>new Node(tag),createElementNS:(namespace,tag)=>{
 if(namespace!=='http://www.w3.org/2000/svg')throw new Error('Unexpected namespace');return new Node(tag);}},
 fetch:forbidden('fetch'),setTimeout:forbidden('setTimeout'),setInterval:forbidden('setInterval'),
 XMLHttpRequest:forbidden('XMLHttpRequest'),WebSocket:forbidden('WebSocket'),EventSource:forbidden('EventSource')};
vm.createContext(context);
vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),context);
const before=JSON.stringify(model),target=new Node('fixture');
const work=context.AegisOperations.project(model);
const rendered=context.AegisOperations.render(target,model);
const noTarget=context.AegisOperations.render(null,model);
process.stdout.write(JSON.stringify({work,rendered,noTarget,target,effects,
 frozen:Object.isFrozen(context.AegisOperations),exports:Object.keys(context.AegisOperations).sort(),
 modelUnchanged:before===JSON.stringify(model)}));
"""
pytestmark = pytest.mark.skipif(NODE is None, reason="Node required")


def nodes(value):
    if not isinstance(value, dict):
        return
    yield value
    for child in value.get("children", []):
        yield from nodes(child)


def content(result):
    return " ".join(node.get("textContent", "") for node in nodes(result["target"]))


def run(model):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(model),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def fixture():
    rows = [{"channel": "ALERT_METADATA", "time_scope": "RECENT", "timestamp_utc": "2026-12-01T00:25:40Z",
             "manager_alert_id": str(i), "agent_name": "fixture-victim", "rule_id": rule}
            for i, rule in enumerate(["5710", "5712", "5715", "100130", "100102"])]
    return {"now": 1796084760000, "collection": {"data": {
        "status": "AVAILABLE", "observed_at_utc": "2026-12-01T00:26:00Z", "expires_at_utc": "2026-12-01T00:27:00Z",
        "sources": [{"channel": name, "status": "AVAILABLE"} for name in
                    ["CONTAINER_STATE", "ALERT_METADATA", "MANAGER_OPERATIONAL", "AGENT_STATE"]], "rows": rows,
        "authenticationView": {"status": "CONNECTED", "rows": [
            {"manager_alert_id": "0", "rule_id": "5710", "auth_outcome": "FAILURE", "src_ip": "10.77.20.20"},
            {"manager_alert_id": "1", "rule_id": "5712", "auth_outcome": "FAILURE"},
            {"manager_alert_id": "2", "rule_id": "5715", "auth_outcome": "SUCCESS"}]},
        "serviceView": {"status": "CONNECTED", "rows": [
            {"manager_alert_id": "3", "http_status": 200, "http_method": "HEAD"}]}}, "expired": False},
        "work": {"list": {"works": [
            {"work_id": "fixture-live", "status": "WAITING", "updated_at_utc": "2026-12-01T00:26:00Z",
             "context": {"origin": "unverified", "title": "보존 조사 후보", "subject_id": "fixture"}},
            {"work_id": "fixture-synthetic", "status": "NEW", "context": {"origin": "synthetic"}}]}}}


def test_native_classes_keep_invalid_user_correlation_success_and_web_detection_separate():
    result = run(fixture()); view = result["work"]
    assert [r["label"] for r in view["auth"]] == ["비존재 사용자", "반복 상관 분류", "성공 분류"]
    assert [r["kind"] for r in view["rows"]] == ["SSH", "SSH", "SSH", "WEB", "OTHER"]
    assert len(view["web"]) == 1 and len(view["rows"]) == 5
    assert "인증 시도·세션 수와 별도" in content(result)
    assert "HTTP 200은 SQL 실행이나 침해 성공의 증거가 아닙니다" in content(result)
    assert result["effects"] == [] and result["modelUnchanged"]


@pytest.mark.parametrize("kind", ["expired", "error", "loading", "deadline", "not-loaded"])
def test_expired_failed_or_missing_data_never_reuses_retained_counts(kind):
    model = fixture()
    if kind in ["expired", "error", "loading"]:
        model["collection"][kind] = True
    elif kind == "deadline":
        model["now"] += 60000
    else:
        model["collection"]["data"] = None
    result = run(model); view = result["work"]
    assert not view["fresh"] and not view["authKnown"] and not view["logKnown"]
    assert view["rows"] == view["auth"] == view["web"] == []
    assert any(n["textContent"] == "—" for n in nodes(result["target"]))
    assert view["counts"]["WAITING"] == 1  # independent local work still usable


def test_partial_channel_failure_keeps_missing_metrics_unknown():
    model = fixture(); data = model["collection"]["data"]
    data["status"] = "PARTIAL"; data["authenticationView"] = {"status": "UNAVAILABLE", "rows": []}
    data["sources"][1]["status"] = "UNAVAILABLE"
    view = run(model)["work"]
    assert view["fresh"] and not view["authKnown"] and not view["logKnown"] and view["webKnown"]


def test_synthetic_works_excluded_and_chart_filter_never_recounts_base_metrics():
    model = fixture(); whole = run(model)["work"]; model["filter"] = "SSH"; result = run(model)
    assert result["work"]["counts"] == {"NEW": 0, "IN_PROGRESS": 0, "WAITING": 1, "CLOSED": 0}
    assert result["work"]["rows"] == whole["rows"]
    actions = [n["attributes"] for n in nodes(result["target"]) if n.get("attributes", {}).get("data-work-action")]
    assert actions == [{"type": "button", "data-work-action": "open", "data-work-id": "fixture-live"}]
    assert "fixture-synthetic" not in content(result)


def test_render_uses_text_nodes_and_accessible_chart_with_exact_controller_actions():
    model = fixture(); model["work"]["list"]["works"][0]["context"]["title"] = "<img src=x onerror=alert(1)>"
    result = run(model)
    assert "<img src=x onerror=alert(1)>" in content(result)
    charts = [n for n in nodes(result["target"]) if n.get("tag") == "svg"]
    assert all(c["attributes"].get("role") == "img" and c["attributes"].get("aria-label") for c in charts)
    assert any(n.get("tag") == "desc" for n in nodes(result["target"]))
    assert not any(k.lower().startswith("on") or k == "style" for n in nodes(result["target"]) for k in n.get("attributes", {}))
    assert result["modelUnchanged"] and not result["effects"]


def test_new_assets_are_published_but_vendor_metadata_and_private_files_stay_unpublished():
    from fastapi.testclient import TestClient

    from dashboard.app import app

    client = TestClient(app)
    for asset in ["operations-overview.js", "operations-overview.css", "vendor/tabler-icons/activity.svg",
                  "vendor/tabler-icons/terminal-2.svg", "vendor/tabler-icons/world-www.svg",
                  "vendor/tabler-icons/clipboard-list.svg", "vendor/tabler-icons/database.svg"]:
        response = client.get("/static/" + asset)
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
    for asset in ["vendor/tabler-icons/UPSTREAM.json", "vendor/tabler-icons/README.md", "credentials.private.json"]:
        assert client.get("/static/" + asset).status_code == 404


def test_retained_history_stays_separate_deduplicates_and_excludes_unclassified_elk_records():
    model = fixture()
    auth = {"source_scope": "MANAGER_SSH_AUTH_METADATA_ONLY", "source_review": "NOT_VERIFIED",
            "counts_as_accepted_alert": False, "manager_name": "fixture", "manager_alert_id": "100.1",
            "manager_timestamp": "2026-11-30T00:00:00Z", "rule_id": "5710", "auth_outcome": "FAILURE",
            "outcome_authority": "WAZUH_SSHD_RULE_CLASSIFICATION_NOT_COMPROMISE_VERDICT"}
    web = {**auth, "source_scope": "MANAGER_WEB_ACCESS_METADATA_ONLY", "manager_alert_id": "100.2", "http_status": 200}
    works = model["work"]["list"]["works"]
    for index, observation in enumerate([auth, dict(auth), web, {**auth, "source_scope": "ELK_WAZUH_ALERT_METADATA_ONLY"}]):
        works.append({"work_id": f"fixture-{index}", "status": "WAITING", "updated_at_utc": "2026-12-01T00:26:00Z",
                      "context": {"origin": "unverified", "subject_id": f"obs-{index}", "native_facts": {"observation": observation}}})
    result = run(model); view = result["work"]
    assert len(view["history"]["auth"]) == len(view["history"]["web"]) == 1
    assert view["history"]["auth"][0]["label"] == "비존재 사용자"
    assert len(view["rows"]) == 5 and len(view["auth"]) == 3  # current counters unchanged
    assert "보존된 인증·웹 관측 이력" in content(result)
    assert "현재 발생량·전체 접속 이력이 아니며" in content(result)


REFRESH_HARNESS = r"""
const fs=require('fs'),vm=require('vm'),input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const block=source.slice(source.indexOf('    let operationsFilter ='),source.indexOf('    function renderOperationsDashboard()'));
let loads=0,next=0;const timers=new Map();
const context={state:{view:input.view||'overview',collectionLogs:{data:input.fresh?{}:null,loading:false,expired:false,expiryDeadline:61000}},
 document:{visibilityState:input.hidden?'hidden':'visible'},performance:{now:()=>0},
 renderOperationsDashboard:()=>{},loadCollectionLogs:()=>{loads++;context.state.collectionLogs.loading=true;},
 clearTimeout:id=>timers.delete(id),setTimeout:(callback,delay)=>{const id=++next;timers.set(id,{callback,delay});return id;}};
vm.createContext(context);vm.runInContext(block,context);
if(input.disabled)vm.runInContext('operationsAuto=false',context);
context.enterOperationsDashboard();context.enterOperationsDashboard();
const delays=[...timers.values()].map(t=>t.delay);
if(input.tick&&timers.size){const timer=[...timers.values()][0];timers.clear();timer.callback();}
if(input.cancel)context.cancelOperationsRefresh();
process.stdout.write(JSON.stringify({loads,delays,remaining:timers.size}));
"""


@pytest.mark.parametrize(("options", "loads", "delays"), [
    ({}, 1, []), ({"hidden": True}, 0, []), ({"view": "work"}, 0, []),
    ({"disabled": True}, 0, []), ({"fresh": True}, 0, [30000]),
    ({"fresh": True, "tick": True}, 1, [30000]),
])
def test_auto_refresh_enters_once_avoids_overlap_and_suspends_hidden_or_other_pages(options, loads, delays):
    script = SCRIPT.with_name("console.js")
    result = subprocess.run([NODE, "-e", REFRESH_HARNESS, str(script)], input=json.dumps(options),
                            capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert value["loads"] == loads and value["delays"] == delays
