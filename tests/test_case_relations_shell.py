"""Constructed source/DOM relations checks, not browser or runtime evidence."""
import json
import subprocess
from copy import deepcopy

import pytest
from test_current_case_linkage import NEW_CASE
from test_current_case_linkage import registry as current_registry
from test_retained_case_steps_shell import NODE, SCRIPT, nodes
from test_retained_cases import bundle as bundle  # noqa: PLC0414

import dashboard.app as api
from dashboard.case_intelligence import build_case_intelligence
from dashboard.case_relations import build_case_relations

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for existing DOM checks")

HARNESS = r'''
const fs=require('fs'),vm=require('vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const source=fs.readFileSync(process.argv[1],'utf8');
const marker='    document.addEventListener("click", event => {';
if(!source.includes(marker))throw new Error('Console initialization boundary changed');
class Node{
 constructor(tag){this.tag=tag;this.attributes={};this.children=[];this.textContent='';this.className='';this.selected=new Map();}
 setAttribute(k,v){this.attributes[k]=v;}
 append(...children){this.children.push(...children);}
 replaceChildren(...children){this.children=children;}
 querySelector(selector){if(!this.selected.has(selector))this.selected.set(selector,new Node('button'));return this.selected.get(selector);}
}
const elements=new Map();
const context={Intl,Date,performance:{now:()=>0},document:{
 createElement:tag=>new Node(tag),getElementById:id=>{
  if(!elements.has(id))elements.set(id,new Node('fixture'));return elements.get(id);
 }
}};
vm.createContext(context);
vm.runInContext(source.split(marker)[0]+`
 globalThis.relationsTest={validateRelations,validateDetail,renderRelations,resetRelations,state};
})();`,context);
try{
 const a=context.relationsTest;
 a.state.scope='historical';a.state.view='intelligence';a.state.snapshot=input.snapshot;
 a.state.relationFilters=input.filters||{asset:null,behavior:null,case_id:null};
 a.state.relations=a.validateRelations(input.data);
 let validatedCase=null,aborted=false;
 if(input.detail)validatedCase=a.validateDetail(input.detail,input.detail.case.id).case.id;
 if(input.mode==='loading')a.state.relationLoading=true;
 if(input.mode==='error')a.state.relationError='SYNTHETIC_READ_FAILURE';
 if(input.mode==='reset'){
  a.state.relationController={abort:()=>{aborted=true;}};
  a.state.relationLoading=true;a.state.relationError='SYNTHETIC_READ_FAILURE';
  a.resetRelations(true);
 }
 a.renderRelations();
 process.stdout.write(JSON.stringify({validatedCase,aborted,filters:a.state.relationFilters,
  relations:a.state.relations,loading:a.state.relationLoading,error:a.state.relationError,
  results:elements.get('intelligence-results'),panel:elements.get('view-intelligence'),
  assetFilter:elements.get('intelligence-asset-filter'),behaviorFilter:elements.get('intelligence-behavior-filter')}));
}catch(error){process.stdout.write(JSON.stringify({rejected:true,message:error.message}));}
'''


def run(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(value),
                            capture_output=True, text=True, encoding="utf-8", timeout=10,
                            check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def content(result):
    return " ".join(item["textContent"] for item in nodes(result["results"]))


@pytest.fixture
def view(bundle):
    api.configure_console_cases(current_registry(bundle))
    try:
        snapshot = api._console_with_retained_cases(api.get_console_snapshot())
        detail = api._CONSOLE_RETAINED_CASES.get_case(NEW_CASE)
        detail["intelligence"] = build_case_intelligence(detail)
        assert detail["intelligence"] is not None
        yield {"snapshot": snapshot, "data": build_case_relations(snapshot), "detail": detail}
    finally:
        api.configure_console_cases(None)


def test_new_case_and_common_card_render_as_source_bound_asset_behavior_buttons(view):
    result = run(view)
    assert not result.get("rejected"), result
    assert result["validatedCase"] == NEW_CASE
    rendered = list(nodes(result["results"]))
    assets = [item for item in rendered if "data-intelligence-asset" in item["attributes"]]
    behaviors = [item for item in rendered if "data-intelligence-behavior" in item["attributes"]]
    cases = [item for item in rendered if "data-case-id" in item["attributes"]]
    assert {item["attributes"]["data-intelligence-asset"] for item in assets} == {
        item["ip"] for item in view["data"]["assets"]}
    assert {item["attributes"]["data-intelligence-behavior"] for item in behaviors} == {
        item["id"] for item in view["data"]["behaviors"]}
    assert NEW_CASE in {item["attributes"]["data-case-id"] for item in cases}
    assert all(item["tag"] == "button" for item in [*assets, *behaviors, *cases])
    assert "등록된 보존 사건" in content(result)


@pytest.mark.parametrize("change", ["foreign-case", "current-origin", "wrong-filter"])
def test_unbound_case_scope_or_filter_response_is_rejected(view, change):
    if change == "foreign-case":
        view["data"]["cases"][0]["id"] = "foreign-private-case"
    elif change == "current-origin":
        view["data"]["origin"] = "CURRENT_REVIEWED_SOURCE_COMMITMENT"
    else:
        view["data"]["filters"]["asset"] = "10.77.30.20"
    result = run(view)
    assert result.get("rejected") is True
    assert "foreign-private-case" not in result["message"]


def test_shared_behavior_reason_cannot_be_invented_for_an_unrelated_rule(view):
    filters = {"asset": None, "behavior": None, "case_id": NEW_CASE}
    view["filters"] = filters
    view["data"] = build_case_relations(view["snapshot"], **filters)
    diagnostic = next(item for item in view["data"]["cases"] if item["id"] == "diagnostic-20261124")
    assert "SAME_BEHAVIOR" not in diagnostic["relation_reasons"]
    diagnostic["relation_reasons"].append("SAME_BEHAVIOR")
    result = run(view)
    assert result.get("rejected") is True


def test_empty_loading_and_failure_states_do_not_show_stale_case_cards(view):
    snapshot = deepcopy(view["snapshot"])
    snapshot["cases"] = [item for item in snapshot["cases"] if item["id"] == NEW_CASE]
    snapshot["alerts"] = [item for item in snapshot["alerts"] if item["case_id"] == NEW_CASE]
    filters = {"asset": None, "behavior": None, "case_id": NEW_CASE}
    value = {"snapshot": snapshot, "filters": filters,
             "data": build_case_relations(snapshot, **filters)}
    empty = run(value)
    assert not empty.get("rejected"), empty
    assert "이 조건에 연결된 사건이 없습니다." in content(empty)
    assert not any(item["className"] == "intelligence-case" for item in nodes(empty["results"]))
    for mode, label in [("loading", "관련 사건을 읽고 있습니다."),
                        ("error", "사건 연결을 확인하지 못했습니다.")]:
        result = run({**view, "mode": mode})
        assert not result.get("rejected"), result
        assert label in content(result)
        assert not any(item["className"] == "intelligence-case" for item in nodes(result["results"]))
        assert result["panel"]["attributes"]["aria-busy"] == str(mode == "loading").lower()


def test_source_titles_and_signature_markup_are_rendered_only_as_literal_text(view):
    sentinel = '<img src="https://example.invalid/private" onerror="alert(1)">'
    snapshot = view["snapshot"]
    snapshot["cases"][0]["title"] = sentinel
    for alert in snapshot["alerts"]:
        alert["signature"] = sentinel
    view["data"] = build_case_relations(snapshot)
    result = run(view)
    assert not result.get("rejected"), result
    rendered = list(nodes(result["results"]))
    assert any(item["textContent"] == sentinel for item in rendered)
    assert not any(item["tag"] in {"img", "script", "a"} for item in rendered)
    assert not any("example.invalid" in json.dumps(item["attributes"]) for item in rendered)


def test_reset_cancels_old_request_and_clears_data_and_filters(view):
    result = run({**view, "mode": "reset"})
    assert not result.get("rejected"), result
    assert result["aborted"] is True
    assert result["relations"] is None and result["loading"] is False and result["error"] is None
    assert result["filters"] == {"asset": None, "behavior": None, "case_id": None}
    assert "보존 사건의 관계를 살펴보세요." in content(result)
