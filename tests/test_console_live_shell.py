"""Deferred JavaScript view contracts using explicit test-only fixtures.

These checks execute pure validators and an in-memory DOM facade, not a browser,
Indexer query, source admission, packet measurement, or end-to-end acceptance.
"""
from pathlib import Path
import json
import shutil
import subprocess

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "dashboard" / "static" / "console.js"
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js is required for the deferred JS contract checks")

HARNESS = r"""
const fs = require('fs');
const vm = require('vm');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const source = fs.readFileSync(process.argv[1], 'utf8');
const marker = '    document.addEventListener("click", event => {';
if (!source.includes(marker)) throw new Error('Console initialization boundary changed');
class FakeNode {
  constructor(tag) { this.tag = tag; this.attributes = {}; this.children = []; this.textContent = ''; this.className = ''; }
  setAttribute(key, value) { this.attributes[key] = value; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
}
const elements = new Map();
const context = {
  Intl, Date, performance: {now: () => input.monotonic || 0},
  clearTimeout: () => {}, setTimeout: (_callback, delay) => { context.timerDelay = delay; return 1; },
  document: {
    createElement: tag => new FakeNode(tag),
    getElementById: id => {
      if (!elements.has(id)) elements.set(id, new FakeNode('fixture'));
      return elements.get(id);
    },
  },
};
vm.createContext(context);
vm.runInContext(source.split(marker)[0] + `
  globalThis.contract = {validateOverview, validateCurrent, currentInfo, currentStatusLabel, state,
    alertsForView, scheduleSnapshotExpiry, renderAlertTable};
})();`, context);
try {
  const api = context.contract;
  const snapshot = api.validateOverview(input.snapshot);
  api.state.snapshot = snapshot;
  api.state.scope = input.scope || 'current';
  api.state.snapshotEpoch = 7;
  api.state.snapshotRequestAt = input.requestStartedAt === undefined ? null : input.requestStartedAt;
  if (input.schedule) api.scheduleSnapshotExpiry(snapshot, 7);
  if (input.expiryDeadline !== undefined) api.state.expiryDeadline = input.expiryDeadline;
  if (input.renderTable) api.renderAlertTable('test-alerts', api.alertsForView());
  process.stdout.write(JSON.stringify({
    current: api.currentInfo(), currentLabel: api.currentStatusLabel(api.currentInfo()), rows: api.alertsForView(),
    historical: snapshot.historical, historicalRows: snapshot.alerts,
    timerDelay: context.timerDelay === undefined ? null : context.timerDelay,
    table: elements.get('test-alerts') || null,
  }));
} catch (error) {
  process.stdout.write(JSON.stringify({rejected: true, message: error.message}));
}
"""


def _run(snapshot, **kwargs):
    result = subprocess.run(
        [NODE, "-e", HARNESS, str(SCRIPT)],
        input=json.dumps({"snapshot": snapshot, **kwargs}),
        text=True, encoding="utf-8", errors="strict", capture_output=True, timeout=10, check=False,
    )
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


@pytest.fixture
def snapshot():
    """SYNTHETIC unit fixture; never served or admitted by the app."""
    return {
        "fixture_provenance": "SYNTHETIC_TEST_ONLY",
        "meta": {"scope": "HISTORICAL_MEASURED_EVIDENCE_ONLY", "schema_version": 1,
                 "runtime_verified": False, "live_connected": True,
                 "response_generated_at": "2026-11-25T10:00:02Z"},
        "historical": {"alert_count": 1, "case_count": 1,
                       "window_start": "2026-11-24T00:00:00Z", "window_end": "2026-11-24T00:01:00Z"},
        "alerts": [{"id": "fixture-history", "case_id": "fixture-case", "origin": "HISTORICAL_MEASURED",
                    "timestamp": "2026-11-24T00:00:00Z", "signature": "TEST ONLY history sentinel",
                    "engine": "Suricata", "severity": "INFO", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
                    "sid": 9030001, "rev": 1}],
        "cases": [{"id": "fixture-case", "origin": "HISTORICAL_MEASURED", "title": "TEST ONLY case sentinel",
                   "observed_at": "2026-11-24T00:00:00Z", "alert_count": 1,
                   "verdict": "UNRESOLVED", "classification_verdict": None}],
        "sources": [], "zones": [], "trend": [{"timestamp": "2026-11-24T00:00:00Z", "count": 1}],
        "collection": {"status": "QUERY_CONNECTED", "last_observed_at": "2026-11-25T10:00:01Z",
                       "metrics": {"alerts": 0, "eps": None, "active_sensors": None, "blocked": None}},
        "current": {"alerts": [], "expires_at": "2026-11-25T10:01:00Z", "error_code": None,
                    "metrics_scope": "COMPLETE_REVIEWED_QUERY_WINDOW_WITH_NO_WITHHELD_ROWS_ONLY",
                    "query": {"start": "2026-11-25T09:55:00Z", "end": "2026-11-25T10:00:00Z",
                              "requested_at": "2026-11-25T10:00:00Z", "observed_at": "2026-11-25T10:00:01Z",
                              "indices": ["wazuh-alerts-4.x-2026.11.25"], "complete": True,
                              "returned_count": 0, "total": 0, "withheld_count": 0, "admitted_count": 0,
                              "window_time_basis": "WAZUH_MANAGER_TIMESTAMP_NOT_SOURCE_OCCURRED_OR_NTP_PROOF",
                              "profile_scope": "EXACT_REVIEWED_INDICES_AND_SENSOR_SURICATA_FILTER_ONLY",
                              "index_rollover_scope": "NO_AUTOMATIC_NEW_INDEX_DISCOVERY_OR_GRANT",
                              "response_sha256": "a" * 64, "authentication_response_sha256": "b" * 64}},
    }


def _current_row():
    return {"id": "wazuh-alerts-4.x-2026.11.25:TEST-ONLY-document", "case_id": None,
            "timestamp": "2026-11-25T09:59:00Z", "manager_timestamp": "2026-11-25T09:59:01Z",
            "engine": "Suricata", "origin": "CURRENT_REVIEWED_SOURCE_COMMITMENT", "severity": "NOT VERIFIED",
            "native_severity": 3, "signature": "<script>TEST ONLY inert text</script>",
            "sid": "9030001", "rev": "1", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
            "src_port": "1234", "dst_port": "80", "protocol": "TCP", "raw_event_ref": "sha256:" + "c" * 64,
            "evidence_id": "EV-SURI-999", "evidence_manifest_sha256": "d" * 64,
            "siem": {"index": "wazuh-alerts-4.x-2026.11.25", "document_id": "TEST-ONLY-document",
                     "manager_alert_id": "TEST-ONLY-alert"},
            "investigation_available": False, "runtime_verified": False,
            "admission_basis": "EXACT_CALLER_REVIEWED_METADATA_AND_INDEPENDENT_SOURCE_COMMITMENT"}


def _with_row(snapshot):
    snapshot["current"]["alerts"] = [_current_row()]
    snapshot["current"]["query"].update(returned_count=1, total=1, admitted_count=1)
    snapshot["collection"]["metrics"]["alerts"] = None
    return snapshot


def test_complete_empty_reviewed_window_can_show_zero_without_history_leak(snapshot):
    result = _run(snapshot)
    assert result["current"]["connected"] is True
    assert result["current"]["metric"] == 0
    assert result["rows"] == []
    assert result["historical"]["alert_count"] == 1
    assert _run(snapshot, scope="historical")["rows"][0]["id"] == "fixture-history"


def test_withheld_rows_are_quality_metadata_and_never_current_threat_rows(snapshot):
    snapshot["current"]["query"].update(returned_count=3, total=3, withheld_count=3)
    snapshot["collection"]["metrics"]["alerts"] = None
    result = _run(snapshot)
    assert result["current"]["connected"] is True
    assert result["current"]["query"]["withheld_count"] == 3
    assert result["current"]["metric"] is None
    assert result["rows"] == []


@pytest.mark.parametrize("mutation", [
    "positive_metric", "false_zero", "partial", "wildcard", "missing_expiry", "missing_hash",
    "future_observation", "claimed_health", "count_mismatch", "missing_current",
])
def test_invalid_live_receipts_fail_closed_without_losing_history(snapshot, mutation):
    current = snapshot["current"]
    if mutation == "positive_metric":
        snapshot["collection"]["metrics"]["alerts"] = 5
    elif mutation == "false_zero":
        current["query"].update(returned_count=1, total=1, withheld_count=1)
    elif mutation == "partial":
        current["query"]["complete"] = False
    elif mutation == "wildcard":
        current["query"]["indices"] = ["wazuh-alerts-*"]
    elif mutation == "missing_expiry":
        del current["expires_at"]
    elif mutation == "missing_hash":
        del current["query"]["response_sha256"]
    elif mutation == "future_observation":
        current["query"]["observed_at"] = "2026-11-25T09:59:00Z"
    elif mutation == "claimed_health":
        snapshot["collection"]["metrics"]["active_sensors"] = 1
    elif mutation == "count_mismatch":
        current["query"]["admitted_count"] = 1
    elif mutation == "missing_current":
        del snapshot["current"]
    result = _run(snapshot)
    assert result["current"]["status"] == "NOT_VERIFIED"
    assert result["current"]["metric"] is None
    assert result["rows"] == []
    assert result["historicalRows"][0]["id"] == "fixture-history"


@pytest.mark.parametrize("mutation", ["history_origin", "case_link", "claimed_runtime", "wrong_identity", "outside_window", "no_source_commitment"])
def test_current_rows_require_distinct_independent_source_contract(snapshot, mutation):
    _with_row(snapshot)
    row = snapshot["current"]["alerts"][0]
    if mutation == "history_origin":
        row["origin"] = "HISTORICAL_MEASURED"
    elif mutation == "case_link":
        row["case_id"] = "fixture-case"
    elif mutation == "claimed_runtime":
        row["runtime_verified"] = True
    elif mutation == "wrong_identity":
        row["siem"]["document_id"] = "different"
    elif mutation == "outside_window":
        row["manager_timestamp"] = "2026-11-24T09:59:01Z"
    elif mutation == "no_source_commitment":
        del row["admission_basis"]
    result = _run(snapshot)
    assert result["current"]["status"] == "NOT_VERIFIED"
    assert result["rows"] == []


def test_admitted_metadata_is_inert_and_has_no_historical_case_navigation(snapshot):
    result = _run(_with_row(snapshot), renderTable=True)
    assert result["current"]["connected"] is True
    assert result["current"]["metric"] is None
    assert result["rows"][0]["sid"] == "9030001"
    pending = [result["table"]]
    nodes = []
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            continue
        nodes.append(node)
        pending.extend(node["children"])
    assert not any(node["tag"] in ("button", "a", "script") for node in nodes)
    assert not any("data-case-id" in node["attributes"] for node in nodes)
    assert any(node["textContent"] == "<script>TEST ONLY inert text</script>" for node in nodes)
    assert any(node["textContent"] == "192.0.2.1:1234" for node in nodes)


def test_expiry_uses_server_time_and_monotonic_elapsed_and_clears_current_only(snapshot):
    result = _run(snapshot, schedule=True, monotonic=500, requestStartedAt=0)
    assert result["timerDelay"] == 57500
    assert result["current"]["connected"] is True
    result = _run(_with_row(snapshot), monotonic=1200, expiryDeadline=1000)
    assert result["current"]["status"] == "STALE"
    assert result["current"]["metric"] is None
    assert result["rows"] == []
    assert result["historicalRows"][0]["id"] == "fixture-history"


def _review_expired(snapshot):
    snapshot["meta"].update(live_connected=False, current_scope="CURRENT_READ_ONLY_QUERY_AND_ADMITTED_ROWS_ONLY")
    snapshot["collection"]["status"] = "STALE"
    snapshot["collection"]["metrics"]["alerts"] = None
    snapshot["current"].update(alerts=[], expires_at=None, review_expires_at="2026-11-25T10:00:01Z",
                               refresh_mode="ON_REQUEST_BOUNDED_METADATA_QUERY")
    return snapshot


@pytest.mark.parametrize("prior_query", [True, False])
def test_review_expiry_preserves_stale_status_and_clears_current_without_requiring_old_query(snapshot, prior_query):
    _review_expired(snapshot)
    if not prior_query:
        snapshot["current"]["query"] = None
        snapshot["collection"]["last_observed_at"] = None
    result = _run(snapshot, schedule=True)
    assert result["current"]["status"] == "STALE"
    assert result["current"]["connected"] is False
    assert result["current"]["reviewExpired"] is True
    assert result["currentLabel"] == "읽기 연동 검토기간 만료"
    assert result["current"]["metric"] is None
    assert result["rows"] == []
    assert result["timerDelay"] is None
    assert result["historicalRows"][0]["id"] == "fixture-history"


@pytest.mark.parametrize("mutation", ["future_review", "missing_review", "missing_scope", "wrong_refresh_mode",
                                     "connected_without_ttl", "residual_alerts", "zero_metric"])
def test_review_expiry_exception_cannot_validate_malformed_or_successful_live_receipts(snapshot, mutation):
    _review_expired(snapshot)
    if mutation == "future_review":
        snapshot["current"]["review_expires_at"] = "2026-11-25T10:10:00Z"
    elif mutation == "missing_review":
        del snapshot["current"]["review_expires_at"]
    elif mutation == "missing_scope":
        del snapshot["meta"]["current_scope"]
    elif mutation == "wrong_refresh_mode":
        snapshot["current"]["refresh_mode"] = "UNREVIEWED"
    elif mutation == "connected_without_ttl":
        snapshot["meta"]["live_connected"] = True
        snapshot["collection"]["status"] = "QUERY_CONNECTED"
    elif mutation == "residual_alerts":
        snapshot["current"]["alerts"] = [_current_row()]
    elif mutation == "zero_metric":
        snapshot["collection"]["metrics"]["alerts"] = 0
    result = _run(snapshot)
    assert result["current"]["status"] == "NOT_VERIFIED"
    assert result["current"]["metric"] is None
    assert result["rows"] == []
    assert result["historicalRows"][0]["id"] == "fixture-history"


@pytest.mark.parametrize("status", ["NOT_VERIFIED", "QUERY_FAILED"])
def test_unqueried_and_failed_states_have_no_previous_receipt_or_current_zero(snapshot, status):
    snapshot["meta"]["live_connected"] = False
    snapshot["collection"].update(status=status, last_observed_at=None)
    snapshot["collection"]["metrics"]["alerts"] = None
    snapshot["current"].update(query=None, expires_at=None)
    result = _run(snapshot)
    assert result["current"]["status"] == status
    assert result["current"]["query"] is None
    assert result["current"]["metric"] is None
    assert result["rows"] == []


def test_read_receipt_panel_has_explicit_unknown_bootstrap_and_no_inline_execution():
    from html.parser import HTMLParser

    class Tags(HTMLParser):
        def __init__(self):
            super().__init__()
            self.tags = []

        def handle_starttag(self, tag, attrs):
            self.tags.append((tag, dict(attrs)))

    parser = Tags()
    text = (ROOT / "dashboard" / "templates" / "console.html").read_text(encoding="utf-8")
    parser.feed(text)
    ids = {attrs.get("id") for _tag, attrs in parser.tags}
    assert {"current-query-panel", "current-query-facts", "current-query-indices", "current-query-quality",
            "current-query-status", "sidebar-current-status", "metric-connection-caption"} <= ids
    assert "Wazuh 읽기 조회 미확인" in text
    assert not any(name.startswith("on") for _tag, attrs in parser.tags for name in attrs)
    scripts = [attrs for tag, attrs in parser.tags if tag == "script"]
    assert [attrs.get("src") for attrs in scripts] == [
        "/static/workspace.js", "/static/investigation-work.js", "/static/console.js"]
    assert all("defer" in attrs for attrs in scripts)
