"""Synthetic DOM fixtures for the read-only workbench; never runtime evidence."""
import json
import shutil
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

NODE = shutil.which("node")
SCRIPT = Path(__file__).resolve().parents[1] / "dashboard/static/workspace.js"
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for workbench DOM contract")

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
const work=context.AegisWorkspace.buildWorkItems(model);
const rendered=context.AegisWorkspace.renderWorkbench(target,model);
const noTarget=context.AegisWorkspace.renderWorkbench(null,model);
process.stdout.write(JSON.stringify({work,rendered,noTarget,target,effects,
 frozen:Object.isFrozen(context.AegisWorkspace),exports:Object.keys(context.AegisWorkspace).sort(),
 modelUnchanged:before===JSON.stringify(model)}));
"""


def run(model):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(model),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def nodes(value):
    if not isinstance(value, dict):
        return
    yield value
    for child in value.get("children", []):
        yield from nodes(child)


def content(result):
    return " ".join(node.get("textContent", "") for node in nodes(result["target"]))


def source(producer, origin, status="AVAILABLE", native_id=None):
    return {"producer": producer, "source_asset_id": native_id or f"{producer}-native-id",
            "origin": origin, "status": status, "reason": "SYNTHETIC_FIXTURE"}


def asset(identity, origin="HISTORICAL_MEASURED", sources=None, label=None):
    return {"id": identity, "label": label or identity, "kind": "FIXTURE",
        "origin": origin, "source_status": sources if sources is not None else [source("soc", origin, native_id=f"{identity}-native")],
        "counts": {"soc_cases": 1, "vulnerability_findings": 0, "response_cases": 0,
                   "product_assessments": 0, "references": 1}}


def overview(*assets):
    return {"schema_version": 1, "scope": "REGISTERED_LOCAL_READ_ONLY_ASSETS",
            "origin_filter": "all", "assets": list(assets)}


def test_tasks_come_from_explicit_origins_actual_verdict_and_read_briefing_status():
    model = {"overview": overview(asset("soc-host"),
        asset("debian-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")]),
        asset("fixture-host", "SYNTHETIC", [source("patch", "SYNTHETIC")]),
        asset("lost-source", sources=[source("patch", "HISTORICAL_MEASURED", "UNAVAILABLE")])),
        "snapshot": {"cases": [
            {"id": "unresolved-case", "title": "실제 제공된 미판정 사례", "verdict": "UNRESOLVED", "origin": "HISTORICAL_MEASURED"},
            {"id": "benign-case", "title": "기존 정상 판정", "verdict": "BENIGN", "origin": "HISTORICAL_MEASURED"}]},
        "briefings": [{"asset_id": "soc-host", "status": "NOT_REVIEWED", "context_sha256": "a" * 64}],
        "aiChecked": 1, "aiTotal": 4, "currentLabel": "현재 수집 상태 미확인"}
    result = run(model)
    work = result["work"]
    kinds = {item["kind"] for item in work["items"]}
    assert kinds == {"SOURCE_UNAVAILABLE", "UNRESOLVED_CASE", "REVIEW_DRAFT", "UNVERIFIED_SOURCE", "SYNTHETIC_SOURCE"}
    tasks = {item["kind"]: item for item in work["items"]}
    assert tasks["UNVERIFIED_SOURCE"]["origin"] == "unverified"
    assert tasks["SYNTHETIC_SOURCE"]["origin"] == "synthetic"
    assert tasks["UNRESOLVED_CASE"]["case_id"] == "unresolved-case"
    assert "asset_id" not in tasks["UNRESOLVED_CASE"]
    assert work["coverage"]["sources"] == {"measured": 1, "unverified": 1, "synthetic": 1, "mixed": 0, "unavailable": 1}
    assert work["ai"]["pending_confirmed"] == 1 and work["ai"]["unknown"] == 3
    assert work["ai"]["scope_complete"] is False
    assert "채택·기각은 로컬 조사 의견" in content(result)


def test_missing_and_unqueried_ai_is_unknown_not_confirmed_zero_pending():
    result = run({"overview": overview(asset("registered")), "aiChecked": 0, "aiTotal": 1})
    assert result["work"]["items"] == []
    assert result["work"]["ai"]["unknown"] == 1
    assert result["work"]["ai"]["pending_confirmed"] is None
    assert result["work"]["assets"][0]["ai_status"] == "UNKNOWN"
    assert "AI 검토 상태 미확인" in content(result)
    assert "검토 대기가 없다고 확정하지 않습니다" in content(result)
    assert "검토 대기 초안은 없습니다" not in content(result)


def test_initial_or_failed_overview_never_confirms_empty_ai_from_zero_counters():
    for model in ({"loading": True, "aiChecked": 0, "aiTotal": 0},
                  {"error": True, "aiChecked": 0, "aiTotal": 0}):
        result = run(model)
        assert result["work"]["coverage"]["overview_known"] is False
        assert result["work"]["ai"]["scope_complete"] is False
        assert "검토 대기 초안은 없습니다" not in content(result)


def test_confirmed_empty_ai_scope_is_distinct_from_unavailable_read():
    model = {"overview": overview(asset("host")), "briefings": [{"asset_id": "host", "status": "NO_DRAFT"}],
             "aiChecked": 1, "aiTotal": 1}
    known = run(model)
    assert known["work"]["ai"]["scope_complete"] is True
    assert "확인한 자산의 검토 대기 초안은 없습니다" in content(known)
    model["briefings"][0]["status"] = "UNAVAILABLE"
    unknown = run(model)
    assert unknown["work"]["ai"]["scope_complete"] is False
    assert unknown["work"]["items"][0]["kind"] == "AI_STATUS_UNAVAILABLE"
    assert "초안 유무는 미확인" in content(unknown)


def test_unavailable_null_source_identity_keeps_registered_asset_without_inventing_binding():
    unknown_source = source("assessment", "NOT_VERIFIED", "UNAVAILABLE")
    unknown_source["source_asset_id"] = None
    result = run({"overview": overview(asset("registered", "NOT_VERIFIED", [unknown_source]))})
    work = result["work"]
    assert work["coverage"]["overview_known"] is True
    assert work["coverage"]["registered_assets"] == 1
    assert work["assets"][0]["sources"][0]["source_asset_id"] is None
    assert work["coverage"]["sources"]["unavailable"] == 1
    assert work["items"][0]["kind"] == "SOURCE_UNAVAILABLE"
    assert work["items"][0]["asset_id"] == "registered" and work["items"][0]["origin"] == "all"
    assert "null" not in content(result) and "assessment-native-id" not in content(result)
    controls = [item for item in nodes(result["target"]) if item.get("tag") == "button"]
    navigation = [item for item in controls if item["attributes"].get("data-action") != "board-focus-tasks"]
    assert all(item["attributes"]["data-workbench-asset-id"] == "registered" for item in navigation)
    assert all(item["attributes"]["data-workbench-origin"] == "all" for item in navigation)


def test_empty_loading_and_errors_do_not_invent_assets_alerts_or_progress():
    result = run({"loading": True, "error": "PRIVATE_RAW_ERROR_MUST_NOT_RENDER", "aiLoading": True})
    work = result["work"]
    assert work["items"] == work["assets"] == []
    assert work["coverage"]["registered_assets"] is None
    assert work["coverage"]["overview_known"] is False
    displayed = content(result)
    assert "선택 자료 현황" in displayed
    assert "등록 자료를 확인하고 있습니다" in displayed
    assert "PRIVATE_RAW_ERROR_MUST_NOT_RENDER" not in displayed
    assert "PASS" not in displayed and "100%" not in displayed and "구축 완료" not in displayed
    empty = run({"overview": overview(), "snapshot": {"cases": []}, "aiChecked": 0, "aiTotal": 0})
    assert empty["work"]["coverage"]["registered_assets"] == 0
    assert "등록된 자산이 없습니다" in content(empty)


def test_no_same_address_join_or_unknown_identity_review_task():
    model = {"overview": overview(asset("one"), asset("two")),
        "snapshot": {"cases": [{"id": "case-alone", "title": "독립 사례", "verdict": "UNRESOLVED",
            "origin": "HISTORICAL_MEASURED", "dst_ip": "10.77.30.20", "asset_id": "one"}]},
        "briefings": [{"asset_id": "unregistered", "status": "NOT_REVIEWED"},
                      {"asset_id": "one", "status": "ACCEPTED"}, {"asset_id": "two", "status": "REJECTED"}],
        "aiChecked": 2, "aiTotal": 2}
    for item in model["overview"]["assets"]:
        item["address"] = "10.77.30.20"
    result = run(model)
    assert [item["id"] for item in result["work"]["assets"]] == ["one", "two"]
    assert len(result["work"]["items"]) == 1
    task = result["work"]["items"][0]
    assert task["case_id"] == "case-alone" and "asset_id" not in task
    assert not any(item["kind"] == "REVIEW_DRAFT" for item in result["work"]["items"])


def test_synthetic_unresolved_fixture_never_becomes_measured_case_task():
    result = run({"snapshot": {"cases": [{"id": "synthetic-case", "title": "합성 입력",
        "verdict": "UNRESOLVED", "origin": "SYNTHETIC"}]}})
    assert result["work"]["items"] == []


def test_task_and_asset_actions_keep_canonical_id_and_explicit_origin():
    model = {"overview": overview(asset("unverified-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")]),
        asset("synthetic-host", "SYNTHETIC", [source("patch", "SYNTHETIC")])),
        "snapshot": {"cases": [{"id": "case-only", "title": "관측 사례", "origin": "HISTORICAL_MEASURED", "verdict": "UNRESOLVED"}]}}
    result = run(model)
    buttons = [node for node in nodes(result["target"]) if node.get("tag") == "button"]
    for button in buttons:
        attrs = button["attributes"]
        if "data-workbench-asset-id" in attrs:
            expected = "unverified" if attrs["data-workbench-asset-id"] == "unverified-host" else "synthetic"
            assert attrs["data-workbench-origin"] == expected
            assert "data-case-id" not in attrs
        elif attrs.get("data-action") == "board-focus-tasks":
            assert "data-case-id" not in attrs and "data-workbench-origin" not in attrs
        else:
            assert attrs["data-case-id"] == "case-only"
    assert len(buttons) == 5
    assert sum(node.get("attributes", {}).get("data-workbench-primary") == "true" for node in buttons) == 1


def test_primary_memo_action_reuses_the_first_actual_scoped_task_without_effects():
    result = run({"overview": overview(asset("unverified-host", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")]))})
    first = result["work"]["items"][0]
    primary = next(node for node in nodes(result["target"])
                   if node.get("attributes", {}).get("data-workbench-primary") == "true")
    assert primary["attributes"]["data-workbench-asset-id"] == first["asset_id"] == "unverified-host"
    assert primary["attributes"]["data-workbench-origin"] == first["origin"] == "unverified"
    assert primary["textContent"] == first["action_label"] and result["effects"] == []


def test_markup_is_literal_private_extras_ignored_and_render_has_no_effects():
    markup = '<img src="https://example.invalid/private" onerror="runTool()">'
    model = {"overview": overview(asset("safe-asset", "NOT_VERIFIED", [source("assessment", "NOT_VERIFIED")], label=markup)),
        "currentLabel": markup, "snapshot": {"cases": [{"id": "safe-case", "title": markup,
            "origin": "HISTORICAL_MEASURED", "verdict": "UNRESOLVED"}]}}
    model["overview"]["assets"][0].update(source_path="PRIVATE_PATH_SENTINEL", raw_payload="PRIVATE_PAYLOAD_SENTINEL")
    result = run(model)
    assert result["effects"] == [] and result["modelUnchanged"] is True
    assert result["frozen"] is True and result["exports"] == ["buildWorkItems", "renderWorkbench"]
    assert result["rendered"] == result["work"] == result["noTarget"]
    assert any(node.get("textContent") == markup for node in nodes(result["target"]))
    assert not any(node.get("tag") in {"script", "img", "iframe", "form", "a"} for node in nodes(result["target"]))
    assert "PRIVATE_PATH_SENTINEL" not in content(result) and "PRIVATE_PAYLOAD_SENTINEL" not in content(result)
    assert not any("onerror" in str(node.get("attributes", {})) for node in nodes(result["target"]))


@pytest.mark.parametrize("mutation", ["duplicate-asset", "invalid-id", "invalid-origin", "wrong-scope"])
def test_malformed_registry_is_unknown_instead_of_an_invented_zero_coverage(mutation):
    data = overview(asset("valid"))
    if mutation == "duplicate-asset":
        data["assets"].append(deepcopy(data["assets"][0]))
    elif mutation == "invalid-id":
        data["assets"][0]["id"] = "../private"
    elif mutation == "invalid-origin":
        data["assets"][0]["source_status"][0]["origin"] = "toString"
    else:
        data["origin_filter"] = "measured"
    result = run({"overview": data})
    assert result["work"]["coverage"]["overview_known"] is False
    assert result["work"]["coverage"]["registered_assets"] is None
    assert result["work"]["items"] == []


def test_partial_ai_read_reports_scope_and_no_unqueried_pending_rows():
    model = {"overview": overview(*[asset(f"asset-{index}") for index in range(8)]),
        "briefings": [{"asset_id": f"asset-{index}", "status": "ACCEPTED"} for index in range(6)],
        "aiChecked": 6, "aiTotal": 8}
    result = run(model)
    assert result["work"]["ai"]["unknown"] == 2 and result["work"]["ai"]["scope_complete"] is False
    assert result["work"]["items"] == []
    assert "6/8자산 확인" in content(result)
    assert "검토 대기가 없다고 확정하지 않습니다" in content(result)


def test_conflicting_briefing_states_do_not_create_a_confirmed_pending_task():
    model = {"overview": overview(asset("host")), "briefings": [
        {"asset_id": "host", "status": "NOT_REVIEWED"}, {"asset_id": "host", "status": "ACCEPTED"}],
        "aiChecked": 1, "aiTotal": 1}
    result = run(model)
    assert result["work"]["items"] == [] and result["work"]["assets"][0]["ai_status"] == "UNKNOWN"
    assert result["work"]["ai"]["scope_complete"] is False


def test_bounded_work_items_disclose_omitted_rows_without_priority_scores():
    model = {"overview": overview(*[asset(f"host-{index}", "NOT_VERIFIED",
        [source("assessment", "NOT_VERIFIED")]) for index in range(70)])}
    result = run(model)
    work = result["work"]
    assert work["total"] == 70 and len(work["items"]) == 64 and work["omitted"] == 6
    assert "확인된 70개 중 64개를 표시합니다" in content(result)
    assert all("score" not in item and "severity" not in item for item in work["items"])
