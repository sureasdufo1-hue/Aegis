"""Synthetic UTC selection and Kibana URL contracts; no live request or model."""
import json
import runpy
import subprocess
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlencode, urlsplit

import pytest

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_elk_logs_shell.py"))
NODE, fixture, nodes = BASE["NODE"], BASE["fixture"], BASE["nodes"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].replace(
    "validateWorkObservationIntelligence,changeView};",
    "validateWorkObservationIntelligence,changeView,setElkLogSelection,applyElkCollectionLink};",
).replace(
    "if(input.provenance)a.state.elkLogs.provenance=input.provenance;",
    "if(input.window)Object.assign(a.state.elkLogs,input.window);\n if(input.provenance)a.state.elkLogs.provenance=input.provenance;",
).replace(
    "if(input.action==='load')await a.loadElkLogs();",
    """if(input.action==='load')await a.loadElkLogs();
 if(input.action==='period-change')a.setElkLogSelection(input.field,input.value);
 if(input.action==='late-period'){const pending=a.loadElkLogs();a.setElkLogSelection('start','2026-11-29T11:50:00Z');resolveDeferred();await pending;}
 if(input.action==='late-identifier'){const pending=a.loadElkLogs();a.setElkLogSelection(input.field,input.value);resolveDeferred();await pending;}
 if(input.action==='deep-link')a.applyElkCollectionLink(input.hash);""",
)


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
        str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(kwargs),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not data.get("rejected"), data
    return data


def test_template_has_explicit_utc_pair_and_input_changes_do_not_dispatch():
    template = (ROOT / "dashboard/templates/console.html").read_text(encoding="utf-8")
    assert 'for="elk-start-utc"' in template and 'for="elk-end-utc"' in template
    assert 'id="elk-window-help"' in template and "최대15분" in template
    assert 'for="elk-agent-id"' in template and 'for="elk-rule-id"' in template
    assert 'id="elk-filter-help"' in template and "현재 자산 신원 증명이 아닙니다" in template
    source = (ROOT / "dashboard/static/console.js").read_text(encoding="utf-8")
    handler = source.split('document.addEventListener("input", event => {')[1].split("const workQuestionField")[0]
    assert 'setElkLogSelection(event.target.id === "elk-start-utc"' in handler
    assert "loadElkLogs" not in handler
    assert run()["requests"] == []


def test_empty_pair_keeps_recent_window_and_explicit_pair_is_normalized_and_transmitted():
    data, _, _ = fixture()
    default = run(action="load", responses=[{"status": 200, "body": data}])
    default_query = parse_qs(urlsplit(default["requests"][0]["url"]).query)
    assert "start" not in default_query and "end" not in default_query
    selected = run(action="load", window={"start": "2026-11-29T11:45:00+00:00", "end": "2026-11-29T12:00:00Z"},
        responses=[{"status": 200, "body": data}])
    query = parse_qs(urlsplit(selected["requests"][0]["url"]).query)
    assert query["start"] == ["2026-11-29T11:45:00Z"] and query["end"] == ["2026-11-29T12:00:00Z"]
    assert query["time_field"] == ["event.ingested"] and query["provenance"] == ["NOT_VERIFIED"]
    assert len(selected["requests"]) == 1 and selected["elk"]["data"] is not None


@pytest.mark.parametrize(("start", "end"), [
    ("2026-11-29T11:45:00Z", ""), ("", "2026-11-29T12:00:00Z"),
    ("2026-11-29T11:45:00", "2026-11-29T12:00:00Z"),
    ("2026-11-29T20:45:00+09:00", "2026-11-29T21:00:00+09:00"),
    ("2026-11-29T12:01:00Z", "2026-11-29T12:00:00Z"),
    ("2026-11-29T12:00:00Z", "2026-11-29T12:00:00Z"),
    ("2026-11-29T11:44:59Z", "2026-11-29T12:00:00Z"),
    ("2026-11-29T11:45:00.000000Z", "2026-11-29T12:00:00.000001Z"),
    ("2026-02-30T11:45:00Z", "2026-02-30T12:00:00Z"),
])
def test_incomplete_non_utc_invalid_or_overlong_window_blocks_before_any_get(start, end):
    data, _, subject = fixture()
    result = run(action="load", data=data, subject=subject, window={"start": start, "end": end})
    assert result["requests"] == [] and result["elk"]["data"] is None and result["available"] is False
    assert "시작·종료" in result["elk"]["error"]


def test_response_for_a_different_absolute_window_is_not_displayed_or_accepted():
    data, _, subject = fixture()
    result = run(action="load", subject=subject,
        window={"start": "2026-11-29T11:50:00Z", "end": "2026-11-29T12:00:00Z"},
        responses=[{"status": 200, "body": data}])
    assert len(result["requests"]) == 1 and result["elk"]["data"] is None and result["available"] is False


@pytest.mark.parametrize("provenance", ["NOT_VERIFIED", "LIVE_MEASURED", "HISTORICAL_MEASURED", "SYNTHETIC"])
def test_kibana_link_uses_fixed_origin_space_and_same_response_time_and_provenance(provenance):
    data, _, _ = fixture()
    data["provenance"] = data["query"]["provenance"] = data["events"][0]["provenance"] = provenance
    data["investigation_observations"]["rows"][0]["source_declared_provenance"] = provenance
    result = run(data=data)
    links = [item for item in nodes(result["root"]) if item["tag"] == "a"]
    assert len(links) == 2 and result["requests"] == []
    link = next(item for item in links if "/app/dashboards" in item["attributes"]["href"])
    uri = urlsplit(link["attributes"]["href"])
    assert uri.scheme == "https" and uri.netloc == "localhost:5602"
    assert uri.path == "/s/soc-lab-live/app/dashboards"
    target, query = uri.fragment.split("?", 1)
    assert target == "/view/soc-wazuh-received-" + provenance.lower().replace("_", "-")
    state = parse_qs(query)["_g"][0]
    assert state == "(filters:!(),refreshInterval:(pause:!t,value:0),time:(from:'2026-11-29T11:45:00Z',to:'2026-11-29T12:00:00Z'))"
    assert "now" not in unquote(uri.fragment) and link["attributes"]["rel"] == "noopener noreferrer"
    discover = next(item for item in links if "/app/discover" in item["attributes"]["href"])
    discover_uri = urlsplit(discover["attributes"]["href"])
    target, discover_query = discover_uri.fragment.split("?", 1)
    assert target == "/view/soc-wazuh-received-" + provenance.lower().replace("_", "-") + "-recent"
    assert parse_qs(discover_query)["_g"] == [state]
    app = parse_qs(discover_query)["_a"]
    assert len(app) == 1
    assert app[0] == ("(filters:!(),query:(language:kuery,query:'aegis.provenance : \"" + provenance +
                      "\"'),dataSource:(dataViewId:'soc-wazuh-received-" + provenance.lower().replace('_', '-') +
                      "-view',type:dataView),sort:!(!(event.ingested,desc)))")
    dashboard_app = parse_qs(query)["_a"]
    assert dashboard_app == ["(filters:!(),query:(language:kuery,query:'aegis.provenance : \"" + provenance + "\"'))"]


def test_period_change_invalidates_cached_registration_and_preserves_unsaved_form_and_saved_work():
    data, work, subject = fixture()
    result = run(action="period-change", field="end", value="2026-11-29T12:01:00Z",
        data=data, registration=work["context"], subject=subject)
    assert result["requests"] == [] and result["elk"]["data"] is None and result["available"] is False
    assert result["work"]["context"] is None
    assert result["work"]["createForm"]["reason"] == "Keep explicit ELK investigation"
    saved = run(action="period-change", field="start", value="2026-11-29T11:50:00Z", data=data, detail=work["detail"])
    assert saved["requests"] == [] and saved["work"]["detail"] == work["detail"]
    assert not any(item["tag"] == "a" for item in nodes(saved["root"]))


def test_late_response_cannot_repopulate_after_period_edit():
    data, _, subject = fixture()
    result = run(action="late-period", subject=subject, responses=[{"status": 200, "body": data, "deferred": True}])
    assert len(result["requests"]) == 1 and result["elk"]["data"] is None and result["available"] is False
    assert result["elk"]["start"] == "2026-11-29T11:50:00Z" and result["elk"]["loading"] is False


def filtered_fixture():
    data, work, subject = fixture()
    data["query"].update(agent_id="001", rule_id="5715")
    return data, work, subject


def test_exact_identifiers_preserve_leading_zero_and_both_navigation_filters():
    data, _, _ = filtered_fixture()
    result = run(action="load", window={"agentId": "001", "ruleId": "5715"},
        responses=[{"status": 200, "body": data}])
    assert len(result["requests"]) == 1 and result["elk"]["data"] == data
    query = parse_qs(urlsplit(result["requests"][0]["url"]).query)
    assert query["agent_id"] == ["001"] and query["rule_id"] == ["5715"]
    links = [item for item in nodes(result["root"]) if item["tag"] == "a"]
    assert len(links) == 2
    states = [parse_qs(urlsplit(item["attributes"]["href"]).fragment.split("?", 1)[1])["_g"][0] for item in links]
    assert states[0] == states[1]
    assert "key:'wazuh.agent.id'" in states[0] and "match_phrase:('wazuh.agent.id':'001')" in states[0]
    assert "key:'rule.id'" in states[0] and "match_phrase:('rule.id':'5715')" in states[0]
    assert "from:'2026-11-29T11:45:00Z'" in states[0] and "to:'2026-11-29T12:00:00Z'" in states[0]


@pytest.mark.parametrize(("field", "value"), [
    ("agentId", "123456789"), ("agentId", " 001"), ("agentId", "-1"),
    ("agentId", "００１"), ("agentId", "001 or *"), ("ruleId", "12345678901"),
    ("ruleId", "5715'"), ("ruleId", "https://example.invalid"),
])
def test_invalid_identifiers_fail_before_transport_and_clear_prior_selection(field, value):
    data, _, subject = fixture()
    result = run(action="load", data=data, subject=subject, window={field: value})
    assert result["requests"] == [] and result["elk"]["data"] is None and result["available"] is False
    assert "Agent ID" in result["elk"]["error"]


@pytest.mark.parametrize("mutation", ["missing-agent", "missing-rule", "wrong-agent", "wrong-rule", "null-agent", "agent-row", "rule-row"])
def test_requested_identifier_requires_exact_query_and_native_row_binding(mutation):
    data, _, subject = filtered_fixture()
    if mutation == "missing-agent": del data["query"]["agent_id"]
    elif mutation == "missing-rule": del data["query"]["rule_id"]
    elif mutation == "wrong-agent": data["query"]["agent_id"] = "002"
    elif mutation == "wrong-rule": data["query"]["rule_id"] = "5501"
    elif mutation == "null-agent": data["query"]["agent_id"] = None
    elif mutation == "agent-row":
        data["events"][0]["agent_id"] = data["investigation_observations"]["rows"][0]["agent_id"] = "002"
    else:
        data["events"][0]["rule_id"] = data["investigation_observations"]["rows"][0]["rule_id"] = "5501"
    result = run(action="load", subject=subject, window={"agentId": "001", "ruleId": "5715"},
        responses=[{"status": 200, "body": data}])
    assert len(result["requests"]) == 1 and result["elk"]["data"] is None and result["available"] is False
    assert not any(item["tag"] == "a" for item in nodes(result["root"]))


@pytest.mark.parametrize(("field", "value"), [("agentId", "002"), ("ruleId", "5501")])
def test_identifier_edit_discards_late_response_and_preserves_saved_work(field, value):
    data, work, subject = fixture()
    result = run(action="late-identifier", field=field, value=value, detail=work["detail"], subject=subject,
        responses=[{"status": 200, "body": data, "deferred": True}])
    assert len(result["requests"]) == 1 and result["elk"]["data"] is None and result["available"] is False
    assert result["elk"][field] == value and result["work"]["detail"] == work["detail"]


def collection_link(**overrides):
    params = {"start": "2026-11-29T11:45:00+00:00", "end": "2026-11-29T12:00:00Z",
        "provenance": "NOT_VERIFIED", "agent_id": "001", "rule_id": "5715", **overrides}
    return "#collection?" + urlencode(params)


def test_collection_deep_link_only_prefills_normalized_typed_selection_without_read_or_post():
    data, work, subject = fixture()
    result = run(action="deep-link", hash=collection_link(), data=data,
        registration=work["context"], subject=subject)
    assert result["requests"] == [] and result["elk"]["data"] is None and result["available"] is False
    assert result["elk"]["start"] == "2026-11-29T11:45:00Z" and result["elk"]["end"] == "2026-11-29T12:00:00Z"
    assert result["elk"]["agentId"] == "001" and result["elk"]["ruleId"] == "5715"
    assert result["elk"]["provenance"] == "NOT_VERIFIED"
    assert "명시 실행" in result["elk"]["error"]
    assert result["work"]["createForm"]["reason"] == "Keep explicit ELK investigation"


@pytest.mark.parametrize("hash_value", [
    collection_link(index="logs-*"), collection_link(agent_id="001'"), collection_link(rule_id=""),
    collection_link(provenance="UNKNOWN"), collection_link(end="2026-11-29T12:00:01Z"),
    collection_link() + "&agent_id=002", "#collection?provenance=NOT_VERIFIED",
    "#collection?start=now-15m&end=now&provenance=NOT_VERIFIED",
    "#collection?url=https%3A%2F%2Fexample.invalid", "#collection?" + "x" * 1024,
])
def test_invalid_collection_links_are_atomic_and_never_query(hash_value):
    data, work, subject = fixture()
    original = {"start": "2026-11-29T11:50:00Z", "end": "2026-11-29T12:00:00Z", "agentId": "002", "ruleId": "5501"}
    result = run(action="deep-link", hash=hash_value, data=data, detail=work["detail"], subject=subject, window=original)
    assert result["requests"] == [] and result["elk"]["data"] is None and result["available"] is False
    assert all(result["elk"][key] == value for key, value in original.items())
    assert result["work"]["detail"] == work["detail"] and "기존 입력을 유지" in result["elk"]["error"]
