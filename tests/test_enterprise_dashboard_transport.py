"""Synthetic controller-to-chart scope contracts; no browser or source acceptance."""

import json
import subprocess

import pytest
from test_console_live_shell import HARNESS as LIVE_HARNESS
from test_console_live_shell import NODE, SCRIPT, _with_row
from test_console_live_shell import snapshot as shared_snapshot

snapshot = shared_snapshot
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for dashboard transport")

HARNESS = LIVE_HARNESS.replace(
    "alertsForView, scheduleSnapshotExpiry, renderAlertTable};",
    "alertsForView, scheduleSnapshotExpiry, renderAlertTable, dashboardAnalytics};",
).replace(
    "  api.state.scope = input.scope || 'current';",
    """
  const initialScope = api.state.scope;
  if (input.scope !== undefined) api.state.scope = input.scope;
  api.state.loading = input.loading === true;
  api.state.error = input.error || null;
  if (input.withoutSnapshot) api.state.snapshot = null;
""",
).replace(
    "    current: api.currentInfo(),",
    "    initialScope, analytics: api.dashboardAnalytics(), current: api.currentInfo(),",
)


def run_dashboard(value, **options):
    result = subprocess.run(
        [NODE, "-e", HARNESS, str(SCRIPT)],
        input=json.dumps({"snapshot": value, **options}),
        capture_output=True, text=True, encoding="utf-8", timeout=10, check=False,
    )
    assert result.returncode == 0, result.stderr
    parsed = json.loads(result.stdout)
    assert not parsed.get("rejected"), parsed
    return parsed


def assert_unknown_current(result):
    analytics = result["analytics"]
    assert analytics["scope"] == "current"
    assert analytics["known"] is False and analytics["casesKnown"] is False
    assert analytics["alerts"] == analytics["cases"] == []
    assert analytics["status"] == result["current"]["status"]
    assert result["historicalRows"][0]["id"] == "fixture-history"


def test_dashboard_initial_scope_uses_exact_current_rows_and_window(snapshot):
    result = run_dashboard(_with_row(snapshot))
    analytics = result["analytics"]
    assert result["initialScope"] == analytics["scope"] == "current"
    assert analytics["known"] is True and analytics["casesKnown"] is False
    assert analytics["alerts"] == snapshot["current"]["alerts"]
    assert analytics["cases"] == []
    assert analytics["queryStart"] == snapshot["current"]["query"]["start"]
    assert analytics["queryEnd"] == snapshot["current"]["query"]["end"]
    assert all(row["origin"] == "CURRENT_REVIEWED_SOURCE_COMMITMENT" for row in analytics["alerts"])
    assert analytics["alerts"] != snapshot["alerts"]


@pytest.mark.parametrize("options", [{"withoutSnapshot": True}, {"loading": True},
                                    {"error": "TEST ONLY unavailable overview"}])
def test_unavailable_history_never_turns_existing_rows_into_confirmed_charts(snapshot, options):
    result = run_dashboard(snapshot, scope="historical", **options)
    analytics = result["analytics"]
    assert analytics["known"] is False and analytics["casesKnown"] is False
    assert analytics["alerts"] == analytics["cases"] == []


def test_complete_empty_current_window_is_known_without_inventing_current_cases(snapshot):
    result = run_dashboard(snapshot, scope="current")
    analytics = result["analytics"]
    assert analytics["known"] is True and analytics["casesKnown"] is False
    assert analytics["alerts"] == analytics["cases"] == []
    assert analytics["status"] == "QUERY_CONNECTED"
    assert analytics["queryStart"] == snapshot["current"]["query"]["start"]
    assert analytics["queryEnd"] == snapshot["current"]["query"]["end"]
    assert analytics["withheldCount"] == 0
    assert snapshot["historical"]["case_count"] == 1


def test_current_chart_receives_only_admitted_current_rows_and_never_retained_cases(snapshot):
    result = run_dashboard(_with_row(snapshot), scope="current")
    analytics = result["analytics"]
    assert analytics["known"] is True and analytics["casesKnown"] is False
    assert analytics["alerts"] == snapshot["current"]["alerts"]
    assert analytics["alerts"][0]["origin"] == "CURRENT_REVIEWED_SOURCE_COMMITMENT"
    assert analytics["alerts"][0]["case_id"] is None
    assert analytics["cases"] == []
    assert analytics["alerts"] != snapshot["alerts"]


def test_withheld_current_rows_leave_charts_unknown_even_with_one_admitted_row(snapshot):
    _with_row(snapshot)
    snapshot["current"]["query"].update(returned_count=3, total=3, withheld_count=2)
    result = run_dashboard(snapshot, scope="current")
    assert result["current"]["connected"] is True
    assert_unknown_current(result)
    assert result["analytics"]["withheldCount"] == 2


@pytest.mark.parametrize("status", ["NOT_VERIFIED", "QUERY_FAILED"])
def test_unknown_or_failed_current_scope_has_no_historical_fallback(snapshot, status):
    snapshot["meta"]["live_connected"] = False
    snapshot["collection"].update(status=status, last_observed_at=None)
    snapshot["collection"]["metrics"]["alerts"] = None
    snapshot["current"].update(query=None, expires_at=None)
    result = run_dashboard(snapshot, scope="current")
    assert_unknown_current(result)
    assert result["analytics"]["queryStart"] is None
    assert result["analytics"]["queryEnd"] is None
    assert result["analytics"]["withheldCount"] is None


@pytest.mark.parametrize("invalid", ["partial_query", "historical_origin"])
def test_invalid_current_contract_cannot_reach_chart_arrays(snapshot, invalid):
    _with_row(snapshot)
    if invalid == "partial_query":
        snapshot["current"]["query"]["complete"] = False
    else:
        snapshot["current"]["alerts"][0]["origin"] = "HISTORICAL_MEASURED"
    result = run_dashboard(snapshot, scope="current")
    assert_unknown_current(result)
    assert result["analytics"]["status"] == "NOT_VERIFIED"


def test_chart_scope_obeys_monotonic_expiry_instead_of_cached_connected_flag(snapshot):
    result = run_dashboard(_with_row(snapshot), scope="current", monotonic=1200,
                           expiryDeadline=1000)
    assert_unknown_current(result)
    assert result["analytics"]["status"] == "STALE"
    assert result["current"]["connected"] is False
