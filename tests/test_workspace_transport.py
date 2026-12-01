"""Synthetic read-only workbench transport, never producer/model acceptance."""
import json
import subprocess
from copy import deepcopy

import pytest
from test_integrated_assets_shell import HARNESS as BASE_HARNESS
from test_integrated_assets_shell import NODE, SCRIPT
from test_integrated_assets_shell import sample as shared_sample

sample = shared_sample
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for workbench transport")

HARNESS = BASE_HARNESS.replace(
    "  cancelIntegratedAssetRequests};", "  cancelIntegratedAssetRequests,loadPersonalWorkspace};",
).replace(
    "  a.renderIntegratedAssets();",
    """
  if(input.workspaceAction==='load')await a.loadPersonalWorkspace();
  if(input.workspaceAction==='stale'){
   const first=a.loadPersonalWorkspace();await a.loadPersonalWorkspace();resolveDeferred();await first;
  }
  a.renderIntegratedAssets();
""",
).replace(
    "report:assets.report,reportError:assets.reportError,requests,pending:[...assets.mutations]",
    "report:assets.report,reportError:assets.reportError,requests,pending:[...assets.mutations],workspace:a.state.workspace",
)


def run_workspace(value):
    result = subprocess.run([NODE, "-e", HARNESS, str(SCRIPT)], input=json.dumps(value),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def replies(sample):
    overview = deepcopy(sample["overview"])
    overview["origin_filter"] = "all"
    detail = {**deepcopy(sample["detail"]), "ai_briefing": deepcopy(sample["envelope"])}
    return overview, detail


def test_workbench_reads_existing_scoped_detail_and_verified_cached_briefing_only(sample):
    overview, detail = replies(sample)
    result = run_workspace({**sample, "workspaceAction": "load", "responses": [
        {"status": 200, "body": overview}, {"status": 200, "body": detail}]})
    assert not result.get("rejected"), result
    state = result["workspace"]
    assert state["aiChecked"] == state["aiTotal"] == 1
    assert state["briefings"][0]["status"] == "NOT_REVIEWED"
    assert state["briefings"][0]["context_sha256"] == detail["context_sha256"]
    assert [request["method"] for request in result["requests"]] == ["GET", "GET"]
    assert result["requests"][0]["url"].endswith("integrated-assets?origin=all")
    assert result["requests"][1]["url"].endswith("fixture-asset?origin=measured")


def test_failed_briefing_read_is_unknown_instead_of_no_draft_or_zero_pending(sample):
    overview, detail = replies(sample)
    detail.pop("ai_briefing")
    result = run_workspace({**sample, "workspaceAction": "load", "responses": [
        {"status": 200, "body": overview}, {"status": 200, "body": detail},
        {"status": 503, "body": {"detail": "PRIVATE_RUNTIME_ERROR"}}]})
    assert not result.get("rejected"), result
    state = result["workspace"]
    assert state["aiChecked"] == 0 and state["aiTotal"] == 1
    assert state["briefings"] == [{"asset_id": "fixture-asset", "status": "UNAVAILABLE"}]
    assert all(request["method"] == "GET" for request in result["requests"])
    assert "PRIVATE_RUNTIME_ERROR" not in json.dumps(state)


def test_unavailable_overview_keeps_unknown_scope_and_bounded_error(sample):
    result = run_workspace({**sample, "workspaceAction": "load", "responses": [
        {"status": 503, "body": {"detail": "PRIVATE_SOURCE_PATH"}}]})
    assert not result.get("rejected"), result
    state = result["workspace"]
    assert state["overview"] is None and state["aiTotal"] is None and state["aiChecked"] is None
    assert state["error"] and "PRIVATE_SOURCE_PATH" not in state["error"]
    assert len(result["requests"]) == 1 and result["requests"][0]["method"] == "GET"


def test_explicit_unavailable_briefing_is_not_confirmed_empty_even_with_http_200(sample):
    overview, detail = replies(sample)
    detail["ai_briefing"].update(status="unavailable", briefing_draft=None,
                                 generation_available=False, error=None)
    result = run_workspace({**sample, "workspaceAction": "load", "responses": [
        {"status": 200, "body": overview}, {"status": 200, "body": detail}]})
    assert not result.get("rejected"), result
    assert result["workspace"]["aiTotal"] == 1 and result["workspace"]["aiChecked"] == 0
    assert result["workspace"]["briefings"][0]["status"] == "UNAVAILABLE"
    assert [request["method"] for request in result["requests"]] == ["GET", "GET"]


def test_late_old_workbench_response_cannot_replace_refreshed_scope(sample):
    overview, detail = replies(sample)
    old = deepcopy(overview)
    old["assets"][0]["label"] = "SYNTHETIC OLD RESPONSE"
    result = run_workspace({**sample, "workspaceAction": "stale", "responses": [
        {"status": 200, "body": old, "deferred": True},
        {"status": 200, "body": overview}, {"status": 200, "body": detail}]})
    assert not result.get("rejected"), result
    assert result["workspace"]["overview"]["assets"][0]["label"] == overview["assets"][0]["label"]
    assert result["workspace"]["aiChecked"] == 1
    assert all(request["method"] == "GET" for request in result["requests"])
