"""Synthetic runtime-only UI contracts; no Docker, event reads, model or store IO."""
import json
import runpy
import subprocess
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard import elk_runtime

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_elk_logs_shell.py"))
RUNTIME = runpy.run_path(str(ROOT / "tests/test_elk_runtime.py"))
NODE, text, nodes = BASE["NODE"], BASE["text"], BASE["nodes"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].replace(
    "validateWorkObservationIntelligence,changeView};",
    "validateWorkObservationIntelligence,changeView,loadElkRuntime,renderElkRuntime,cancelElkRuntimeRead,expireElkRuntime};",
).replace(
    "const a=context.contract,w=a.state.work;a.state.view='collection';",
    "const a=context.contract,w=a.state.work;a.state.view='collection';\n a.state.snapshot={keep:'snapshot'};a.state.ai={keep:'AI'};if(input.elkState)Object.assign(a.state.elkLogs,input.elkState);",
).replace(
    "if(input.action==='load')await a.loadElkLogs();",
    """if(input.action==='runtime-load')await a.loadElkRuntime();
 if(input.action==='runtime-twice'){const first=a.loadElkRuntime();await a.loadElkRuntime();await first;}
 if(input.action==='runtime-failure'){await a.loadElkRuntime();await a.loadElkRuntime();}
 if(input.action==='runtime-expire'){await a.loadElkRuntime();timers.find(t=>t.delay===60000).callback();}
 if(input.action==='runtime-away-expire'){await a.loadElkRuntime();a.state.view='investigation';a.cancelElkRuntimeRead();timers.find(t=>t.delay===60000).callback();}
 if(input.action==='runtime-late'){const pending=a.loadElkRuntime();a.state.view='investigation';a.cancelElkRuntimeRead();resolveDeferred();await pending;}
 if(input.action==='runtime-timeout'){const pending=a.loadElkRuntime();a.state.elkRuntime.controller.abort('timeout');resolveDeferred();await pending;}
 if(input.action==='runtime-obsolete-expiry'){await a.loadElkRuntime();const old=timers.find(t=>t.delay===60000);await a.loadElkRuntime();old.callback();}""",
).replace(
    "a.renderElkLogs();if(w.context||w.detail)a.renderInvestigationWork();",
    "a.renderElkRuntime();a.renderElkLogs();if(w.context||w.detail)a.renderInvestigationWork();",
).replace(
    "elk:a.state.elkLogs,work:w,root:element('elk-logs-root'),",
    "elk:a.state.elkLogs,runtime:a.state.elkRuntime,runtimeRoot:element('elk-runtime-root'),runtimeButton:element('elk-runtime-load'),snapshot:a.state.snapshot,ai:a.state.ai,work:w,root:element('elk-logs-root'),",
)


def dto(status="AVAILABLE"):
    value = elk_runtime._empty(status)
    if status in {"NOT_CONFIGURED", "UNAVAILABLE"}:
        return value
    value.update(observed_at_utc="2030-01-01T00:00:00Z", expires_at_utc="2030-01-01T00:01:00Z",
        components=[{"name": name, "container_id": f"{index + 1:064x}", "image": image, "running": True,
            "status": "running", "started_at_utc": "2030-01-01T00:00:00.000000000Z"}
            for index, (name, image) in enumerate(elk_runtime.IMAGES.items())])
    if status == "PARTIAL":
        value["components"][2].update(running=False, status="exited")
    else:
        value["logstash"] = elk_runtime._stats(RUNTIME["stats"]())
    return value


def response(value):
    return {"status": 503 if value["status"] in {"NOT_CONFIGURED", "UNAVAILABLE"} else 200, "body": value}


def run(action="render", value=None, **extra):
    if action != "render" and "responses" not in extra:
        extra["responses"] = [{**response(value or dto()), "deferred": action in {"runtime-late", "runtime-timeout"}}]
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
        str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps({"action": action, **extra}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    assert not parsed.get("rejected"), parsed
    return parsed


def test_explicit_runtime_control_and_render_do_not_read_events_or_start_services():
    value = run()
    assert value["requests"] == [] and value["runtime"]["data"] is None
    assert "기본 구성은 비활성" in text(value["runtimeRoot"])
    template = (ROOT / "dashboard/templates/console.html").read_text(encoding="utf-8")
    assert 'id="elk-runtime-root"' in template and 'data-action="elk-runtime-load"' in template
    assert "수집기 상태 조회" in template


def test_fixed_runtime_scope_counters_and_error_output_thirteen_are_not_security_alerts():
    elk, work, _ = BASE["fixture"]()
    result = run("runtime-load", data=elk, detail=work["detail"], elkState={"workStatus": {"keep": "work summary"}})
    assert [(r["url"], r["method"], r["body"]) for r in result["requests"]] == [("/api/elk/collector-runtime", "GET", None)]
    content = text(result["runtimeRoot"])
    for label in ("관측 가능(AVAILABLE)", "Running", "수집 정상 PASS로 해석하지", "memory · 수량·크기 미계측",
                  "persisted · 대기 0건", "경보 metadata 출력", "오류 metadata 출력 · 원천 경보 아님", "전체 오류 수는 수집하지 않았습니다"):
        assert label in content
    rows = [n for n in nodes(result["runtimeRoot"]) if n["tag"] == "tr"]
    alert = next(row for row in rows if "경보 metadata 출력" in text(row))
    error = next(row for row in rows if "오류 metadata 출력" in text(row))
    assert alert["children"][1]["textContent"] == "미계측"
    assert error["children"][1]["textContent"] == "13"
    assert result["elk"]["data"] == elk and result["elk"]["workStatus"] == {"keep": "work summary"}
    assert result["work"]["detail"] == work["detail"]
    assert result["snapshot"] == {"keep": "snapshot"} and result["ai"] == {"keep": "AI"}
    assert result["runtimeButton"]["disabled"] is False


@pytest.mark.parametrize("status", ["NOT_CONFIGURED", "UNAVAILABLE", "PARTIAL"])
def test_http503_state_dtos_and_partial_observations_do_not_invent_zero_or_healthy(status):
    value = run("runtime-load", dto(status))
    assert value["runtime"]["data"]["status"] == status and value["runtime"]["error"] is None
    content = text(value["runtimeRoot"])
    assert {"NOT_CONFIGURED": "미구성", "UNAVAILABLE": "관측 불가", "PARTIAL": "부분 관측"}[status] in content
    assert "ES 문서 응답 성공 누계" not in content
    if status == "PARTIAL":
        assert "Logstash pipeline·출력 누계 미확보" in content
    else:
        assert "Running" not in content.replace("Running·AVAILABLE", "")


@pytest.mark.parametrize("change", ["raw", "model", "scope", "component", "image", "pipeline", "output", "memory_zero", "negative", "bool", "unmeasured", "expiry", "error_count", "extra_counter", "bad_http"])
def test_untrusted_or_misleading_runtime_shape_is_isolated_and_never_reflected(change):
    value = dto()
    if change == "raw": value["full_log"] = "SYNTHETIC_PRIVATE_BODY"
    elif change == "model": value["model_calls"] = 1
    elif change == "scope": value["scope"] = "ELK_WAZUH_ALERT_METADATA_ONLY"
    elif change == "component": value["components"][0]["container_id"] = value["components"][1]["container_id"]
    elif change == "image": value["components"][0]["image"] = "untrusted:latest"
    elif change == "pipeline": value["logstash"]["pipelines"][0]["id"] = "unselected"
    elif change == "output": value["logstash"]["outputs"][1]["id"] = "unselected"
    elif change == "memory_zero": value["logstash"]["pipelines"][0]["queue"]["events_count"] = 0
    elif change == "negative": value["logstash"]["outputs"][0]["documents"]["successes"] = -1
    elif change == "bool": value["logstash"]["outputs"][0]["documents"]["successes"] = True
    elif change == "unmeasured": value["logstash"]["pipelines"][1]["queue"]["measurement_status"] = "NOT_MEASURED"
    elif change == "expiry": value["expires_at_utc"] = "2030-01-01T00:02:00Z"
    elif change == "error_count": value["logstash"]["error_counts_status"] = "NO_ERRORS"
    elif change == "extra_counter": value["logstash"]["outputs"][1]["documents"]["password"] = "SYNTHETIC_PRIVATE_BODY"
    replies = [response(value)]
    if change == "bad_http": replies[0]["status"] = 503
    source, _, _ = BASE["fixture"]()
    result = run("runtime-load", responses=replies, data=source)
    assert result["runtime"]["data"] is None and result["runtime"]["error"]
    assert "SYNTHETIC_PRIVATE_BODY" not in text(result["runtimeRoot"])
    assert result["elk"]["data"] == source


def test_persisted_queue_missing_measurements_stay_null_and_known_zero_is_displayed():
    value = dto()
    queue = value["logstash"]["pipelines"][1]["queue"]
    queue.update(measurement_status="NOT_MEASURED", events_count=None, queue_size_in_bytes=None, max_queue_size_in_bytes=None)
    missing = run("runtime-load", value)
    assert "persisted · 수량·크기 미계측" in text(missing["runtimeRoot"])
    value = dto()
    value["logstash"]["outputs"][0]["documents"]["successes"] = 0
    zero = run("runtime-load", value)
    row = next(n for n in nodes(zero["runtimeRoot"]) if n["tag"] == "tr" and "경보 metadata 출력" in text(n))
    assert row["children"][1]["textContent"] == "0"


def test_failure_and_expiry_remove_old_counters_without_touching_event_intake():
    source, _, _ = BASE["fixture"]()
    for action in ("runtime-expire", "runtime-away-expire"):
        expired = run(action, data=source)
        assert expired["runtime"]["data"] is None and expired["runtime"]["expired"] is True
        assert "오류 metadata 출력" not in text(expired["runtimeRoot"])
        assert expired["elk"]["data"] == source
    failed = run("runtime-failure", responses=[response(dto()), {"status": 503, "body": {"detail": "SYNTHETIC_PRIVATE_BODY"}}], data=source)
    assert failed["runtime"]["data"] is None
    assert "이전 숫자를 제거" in text(failed["runtimeRoot"]) and "SYNTHETIC_PRIVATE_BODY" not in text(failed["runtimeRoot"])
    assert failed["elk"]["data"] == source


@pytest.mark.parametrize("action", ["runtime-late", "runtime-timeout"])
def test_abandoned_or_timed_out_runtime_response_cannot_revive_counters(action):
    source, _, _ = BASE["fixture"]()
    result = run(action, data=source)
    assert result["runtime"]["data"] is None and not result["runtime"]["loading"]
    assert result["elk"]["data"] == source and len(result["requests"]) == 1


def test_double_click_and_obsolete_expiry_do_not_duplicate_queries_or_clear_new_result():
    once = run("runtime-twice")
    assert len(once["requests"]) == 1 and once["runtime"]["data"]["status"] == "AVAILABLE"
    current = run("runtime-obsolete-expiry", responses=[response(dto()), response(deepcopy(dto()))])
    assert len(current["requests"]) == 2 and current["runtime"]["data"]["status"] == "AVAILABLE"
