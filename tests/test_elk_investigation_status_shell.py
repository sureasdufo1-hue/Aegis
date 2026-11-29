"""Selected synthetic ELK rows joined to existing work GET, without live writes."""
import json
import runpy
import subprocess
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from dashboard.elk_observations import ElkObservationCache

ROOT = Path(__file__).resolve().parents[1]
BASE = runpy.run_path(str(ROOT / "tests/test_elk_logs_shell.py"))
NODE, text, nodes = BASE["NODE"], BASE["text"], BASE["nodes"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")
HARNESS = BASE["HARNESS"].replace(
    "setAttribute(k,v){this.attributes[k]=String(v);if(k==='id')elements.set(v,this);}",
    # HTML boolean attributes disable on presence, even disabled="false".
    "setAttribute(k,v){this.attributes[k]=String(v);if(k==='disabled')this.disabled=true;if(k==='id')elements.set(v,this);}",
).replace(
    "validateWorkObservationIntelligence,changeView};",
    "validateWorkObservationIntelligence,changeView,loadElkWorkStatus};",
).replace(
    "if(input.provenance)a.state.elkLogs.provenance=input.provenance;",
    "if(input.cachedWorkList)w.list=input.cachedWorkList;\n if(input.provenance)a.state.elkLogs.provenance=input.provenance;",
).replace(
    "if(input.action==='load')await a.loadElkLogs();",
    """if(input.action==='load')await a.loadElkLogs();
 if(input.action==='work-status')await a.loadElkWorkStatus();
 if(input.action==='work-status-twice'){const first=a.loadElkWorkStatus();await a.loadElkWorkStatus();await first;}
 if(input.action==='late-status'){const pending=a.loadElkWorkStatus();a.clearElkLogs(true);resolveDeferred();await pending;}
 if(input.action==='late-work-list'){const pending=a.loadElkWorkStatus();++w.listEpoch;resolveDeferred();await pending;}
 if(input.action==='leave-status'){const pending=a.loadElkWorkStatus();a.state.view='overview';resolveDeferred();await pending;}
 if(input.action==='status-then-expire'){await a.loadElkWorkStatus();a.expireElkLogs(4);}
 if(input.action==='status-then-work-change'){await a.loadElkWorkStatus();++w.listEpoch;}
 if(input.action==='expired-status'){a.expireElkLogs(4);await a.loadElkWorkStatus();}
 if(input.action==='failed-refresh'){await a.loadElkWorkStatus();await a.loadElkLogs();}""",
)


def run(**kwargs):
    result = subprocess.run([NODE, "-e", HARNESS, str(ROOT / "dashboard/static/console.js"),
        str(ROOT / "dashboard/static/investigation-work.js")], input=json.dumps(kwargs),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    assert not value.get("rejected"), value
    return value


def fixture(statuses=("NEW",)):
    data, work, _ = BASE["fixture"]()
    template = deepcopy(work["list"]["works"][0])
    events = []
    for index in range(max(1, len(statuses))):
        event = deepcopy(data["events"][0])
        event["id"] = event["event_id"] = f"{index + 1:064x}"
        event["source_record_sha256"] = f"{index + 101:064x}"
        events.append(event)
    now = datetime(2026, 11, 29, 12, tzinfo=UTC)
    cache = ElkObservationCache()
    intake = cache.publish(events, observed_at=now, review_expires_at=now + timedelta(minutes=5))
    data.update(events=events, total=len(events), count=len(events), investigation_observations=intake)
    latest = []
    for index, status in enumerate(statuses):
        row = deepcopy(template)
        source = cache.context(intake["rows"][index]["id"], now=now)
        row.update(work_id=f"10000000-0000-4000-8000-{index + 1:012d}", status=status,
                   context=source, current_context_sha256=source["source_context_sha256"])
        if status == "CLOSED":
            row["closure_summary"] = "Synthetic local closure; source verdict remains unresolved."
        latest.append(row)
    listing = deepcopy(work["list"])
    listing.update(works=latest, counts={"total": len(latest), **{
        key: sum(row["status"] == status for row in latest)
        for key, status in (("new", "NEW"), ("in_progress", "IN_PROGRESS"), ("waiting", "WAITING"), ("closed", "CLOSED"))}})
    return data, listing


def summary(result):
    return result["elk"]["workStatus"]["summary"]


def test_selected_rows_have_explicit_work_query_without_using_cached_queue_or_post():
    data, listing = fixture()
    cached = deepcopy(listing)
    cached["works"][0]["status"] = "CLOSED"
    untouched = run(data=data, cachedWorkList=cached)
    assert untouched["requests"] == [] and "조사 상태 미확인" in text(untouched["root"])
    button = next(n for n in nodes(untouched["root"]) if n.get("attributes", {}).get("data-action") == "elk-work-status-load")
    assert button["disabled"] is False and "disabled" not in button["attributes"]
    result = run(action="work-status", data=data, cachedWorkList=cached,
                 responses=[{"status": 200, "body": listing}])
    assert [(r["url"], r["method"], r["body"]) for r in result["requests"]] == [
        ("/api/console/investigation-work", "GET", None)]
    assert result["work"]["list"] == cached
    assert summary(result)["counts"]["NEW"] == 1 and summary(result)["counts"]["CLOSED"] == 0
    assert "고유 탐지·침해·실측 승인 경보 수가 아닙니다" in text(result["root"])
    links = [n for n in nodes(result["root"]) if n.get("attributes", {}).get("data-work-action") == "open"]
    assert len(links) == 1 and links[0]["attributes"]["data-work-id"] == listing["works"][0]["work_id"]


def test_exact_latest_states_and_missing_registration_are_distinct_from_verdicts():
    data, listing = fixture(("NEW", "IN_PROGRESS", "WAITING", "CLOSED", "NEW"))
    listing["works"].pop()
    listing["counts"].update(total=4, new=1)
    result = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(result)["counts"] == {"not_registered": 1, "NEW": 1, "IN_PROGRESS": 1, "WAITING": 1, "CLOSED": 1, "unconfirmed": 0}
    assert all(row["incident_verdict"] == "UNRESOLVED" and row["counts_as_accepted_alert"] is False
               for row in result["elk"]["data"]["investigation_observations"]["rows"])


@pytest.mark.parametrize("field", ["document_id", "index", "source_record_sha256", "profile_sha256", "source_binding_id", "source_declared_provenance"])
def test_same_subject_with_different_native_source_is_unconfirmed_not_registered(field):
    data, listing = fixture()
    native = listing["works"][0]["context"]["native_facts"]["observation"]
    if field == "index":
        native[field] = ".ds-logs-wazuh.alert-default-2026.11.30-000001"
    elif field == "source_binding_id":
        native[field] = "another-synthetic-binding"
    elif field == "source_declared_provenance":
        native[field] = "SYNTHETIC"
    else:
        native[field] = "e" * 64
        if field == "document_id":
            native["event_id"] = native[field]
    result = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(result)["counts"]["unconfirmed"] == 1
    assert summary(result)["counts"]["NEW"] == summary(result)["counts"]["not_registered"] == 0
    assert summary(result)["matches"] == []


@pytest.mark.parametrize("binding", ["STALE", "UNAVAILABLE", "WRONG_CONTEXT"])
def test_source_binding_and_context_hash_must_be_current(binding):
    data, listing = fixture()
    row = listing["works"][0]
    if binding == "WRONG_CONTEXT":
        row["current_context_sha256"] = "e" * 64
    else:
        row["source_binding_status"] = binding
        row["priority"]["level"] = "SOURCE_REVIEW"
    result = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(result)["counts"]["unconfirmed"] == 1 and not summary(result)["matches"]


def test_same_addresses_do_not_join_another_observation_or_select_a_duplicate_work():
    data, listing = fixture()
    listing["works"][0]["context"]["subject_id"] = "obs-" + "e" * 64
    listing["works"][0]["context"]["evidence_refs"] = ["obs-" + "e" * 64]
    different = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(different)["counts"]["not_registered"] == 1 and not summary(different)["matches"]
    data, listing = fixture()
    duplicate = deepcopy(listing["works"][0])
    duplicate.update(work_id="20000000-0000-4000-8000-000000000001", revision=2)
    listing["works"].append(duplicate)
    listing["counts"].update(total=2, new=2)
    result = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(result)["counts"]["unconfirmed"] == 1 and not summary(result)["matches"]


@pytest.mark.parametrize("bad", ["http", "format", "unavailable"])
def test_failed_work_read_retains_source_rows_but_never_substitutes_zero(bad):
    data, listing = fixture()
    response = {"status": 503 if bad == "http" else 200, "body": listing}
    if bad == "format":
        listing["counts"]["total"] = 0
    elif bad == "unavailable":
        listing["store_status"] = "UNAVAILABLE"
    result = run(action="work-status", data=data, responses=[response])
    assert result["elk"]["data"] == data and summary(result) is None
    assert "0으로 대체하지 않습니다" in text(result["root"])
    assert "미접수 0건" not in text(result["root"])
    assert all(row["method"] == "GET" for row in result["requests"])


@pytest.mark.parametrize("action", ["late-status", "late-work-list", "leave-status"])
def test_abandoned_expired_or_changed_selection_does_not_accept_late_work_response(action):
    data, listing = fixture()
    result = run(action=action, data=data, responses=[{"status": 200, "body": listing, "deferred": True}])
    assert result["elk"]["workStatus"] is None or summary(result) is None
    assert "신규(NEW) 1건" not in text(result["root"])
    assert len(result["requests"]) == 1


def test_expiry_and_refresh_failure_clear_summary_and_no_source_query_is_implicit():
    data, listing = fixture()
    expired = run(action="status-then-expire", data=data, responses=[{"status": 200, "body": listing}])
    assert expired["elk"]["workStatus"] is None and expired["elk"]["data"] is None
    blocked = run(action="expired-status", data=data)
    assert blocked["requests"] == []
    failed = run(action="failed-refresh", data=data, responses=[{"status": 200, "body": listing}, {"status": 503, "body": {}}])
    assert failed["elk"]["workStatus"] is None and failed["elk"]["data"] is None


def test_partial_source_selection_and_unbound_rows_do_not_claim_whole_query_counts():
    data, listing = fixture()
    data["total"] = 101
    selected = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(selected)["selected_count"] == 1 and summary(selected)["selection_total"] == 101
    assert "미표시 자료로 확대하지 않습니다" in text(selected["root"])
    data, listing = fixture()
    data["investigation_observations"].update(rows=[], omitted_unbound_rows=1)
    unbound = run(action="work-status", data=data, responses=[{"status": 200, "body": listing}])
    assert summary(unbound)["unbound_count"] == 1
    assert sum(summary(unbound)["counts"].values()) == 0


def test_double_click_issues_one_read_and_known_work_refresh_invalidates_display():
    data, listing = fixture()
    once = run(action="work-status-twice", data=data, responses=[{"status": 200, "body": listing}])
    assert len(once["requests"]) == 1 and summary(once)["counts"]["NEW"] == 1
    changed = run(action="status-then-work-change", data=data, responses=[{"status": 200, "body": listing}])
    assert "조사 상태 미확인" in text(changed["root"]) and "신규(NEW) 1건" not in text(changed["root"])
