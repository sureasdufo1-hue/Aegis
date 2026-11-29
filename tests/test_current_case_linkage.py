"""SYNTHETIC packet/source/current-reader fixtures; never native event proof."""
import json
from copy import deepcopy
from dataclasses import replace
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from test_retained_cases import OCCURRED, encoded, put, reseal
from test_retained_cases import bundle as bundle  # noqa: PLC0414 - Explicit fixture re-export.

import dashboard.app as api
from dashboard.console_live import EventCommitment, LiveConsoleAdapter, ReadResponse
from dashboard.retained_cases import (
    CASE_ID,
    RetainedCaseError,
    RetainedCaseNotFound,
    RetainedCaseSource,
    ReviewedRetainedCases,
)
from dashboard.wazuh_reader_profile import ReaderProfile

NEW_CASE = "web-sql-20261126-01"
NOW = OCCURRED + timedelta(seconds=3)


def registry(state, *, case_id=NEW_CASE):
    state["facts"]["case_id"] = case_id
    state["facts_pin"] = put(state["root"], "facts.json", encoded(state["facts"]))
    source = RetainedCaseSource(state["root"], state["manifest_pin"], state["metadata_pin"],
                                state["metadata_sha"], "EV-E2E-999")
    return ReviewedRetainedCases(source, state["facts_pin"], expected_case_id=case_id, clock=lambda: NOW)


def source_commitment(state):
    return EventCommitment(state["row"]["index"], state["row"]["document_id"], state["metadata_sha"],
        OCCURRED, "sha256:" + state["pins"]["eve"].sha256, "EV-E2E-999", state["manifest_pin"].sha256,
        state["mode"])


def current_alert(detail):
    retained = detail["alerts"][0]
    row = {key: retained[key] for key in ("timestamp", "engine", "signature", "sid", "rev", "src_ip",
                                         "dst_ip", "src_port", "dst_port", "protocol", "raw_event_ref",
                                         "evidence_manifest_sha256")}
    row.update(id=retained["siem"]["index"] + ":" + retained["siem"]["document_id"], case_id=None,
        evidence_id=detail["case"]["evidence_id"], source_ingest_mode="ONLINE",
        origin="CURRENT_REVIEWED_SOURCE_COMMITMENT", runtime_verified=False, investigation_available=False,
        manager_timestamp=retained["siem"]["manager_timestamp"], siem={
            "index": retained["siem"]["index"], "document_id": retained["siem"]["document_id"],
            "manager_alert_id": retained["siem"]["manager_id"]})
    return row


def test_selected_case_id_requires_explicit_ctor_and_pinned_facts_equality(bundle):
    reg = registry(bundle)
    detail = reg.get_case(NEW_CASE)
    assert reg.case_ids == (NEW_CASE,) and detail["case"]["id"] == NEW_CASE
    assert all(item["id"].startswith("retained-" + NEW_CASE + "-") for item in detail["evidence"])
    assert detail["alerts"][0]["metadata_sha256"] == bundle["metadata_sha"]
    assert detail["alerts"][0]["evidence_manifest_sha256"] == bundle["manifest_pin"].sha256
    with pytest.raises(RetainedCaseNotFound):
        reg.get_case(CASE_ID)
    source = RetainedCaseSource(bundle["root"], bundle["manifest_pin"], bundle["metadata_pin"],
                                bundle["metadata_sha"], "EV-E2E-999")
    # A repinned safe ID is not authority to change the caller's original selection.
    with pytest.raises(RetainedCaseError):
        ReviewedRetainedCases(source, bundle["facts_pin"], clock=lambda: NOW).snapshot()
    for unsafe in ("../private", "has space", "C:/private", "UPPER", "x" * 97):
        with pytest.raises(RetainedCaseError):
            ReviewedRetainedCases(source, bundle["facts_pin"], expected_case_id=unsafe)


def test_current_link_preserves_historical_case_and_only_returns_source_binding(bundle):
    reg = registry(bundle)
    detail = reg.get_case(NEW_CASE)
    row = current_alert(detail)
    binding = reg.current_link(row, source_commitment(bundle))
    assert binding == {"basis": "EXACT_CURRENT_SOURCE_TO_REVERIFIED_RETAINED_CASE", "case_id": NEW_CASE,
        "index": bundle["row"]["index"], "document_id": bundle["row"]["document_id"],
        "metadata_sha256": bundle["metadata_sha"], "raw_event_ref": row["raw_event_ref"],
        "evidence_manifest_sha256": bundle["manifest_pin"].sha256, "source_timestamp": detail["alerts"][0]["timestamp"]}
    assert row["case_id"] is None and row["investigation_available"] is False
    assert reg.get_case(NEW_CASE) == detail and detail["case"]["origin"] == "HISTORICAL_MEASURED"
    assert detail["case"]["verdict"] == "UNRESOLVED" and detail["case"]["runtime_verified"] is False


@pytest.mark.parametrize("field,value", [("metadata_sha256", "0" * 64),
    ("evidence_manifest_sha256", "0" * 64), ("raw_event_ref", "sha256:" + "0" * 64),
    ("source_timestamp", NOW), ("ingest_mode", "OFFLINE_REPLAY"), ("document_id", "other")])
def test_current_source_commitment_mismatch_never_links(bundle, field, value):
    reg = registry(bundle)
    assert reg.current_link(current_alert(reg.get_case(NEW_CASE)),
                            replace(source_commitment(bundle), **{field: value})) is None


@pytest.mark.parametrize("field,value", [("origin", "HISTORICAL_MEASURED"),
    ("source_ingest_mode", "OFFLINE_REPLAY"), ("case_id", NEW_CASE), ("runtime_verified", True),
    ("sid", "9010002"), ("src_port", "45131"), ("evidence_id", "EV-E2E-998")])
def test_current_projection_mismatch_never_links(bundle, field, value):
    reg = registry(bundle)
    row = current_alert(reg.get_case(NEW_CASE))
    row[field] = value
    assert reg.current_link(row, source_commitment(bundle)) is None


def test_every_link_revalidates_pinned_source_instead_of_previous_case(bundle):
    reg = registry(bundle)
    row, commitment = current_alert(reg.get_case(NEW_CASE)), source_commitment(bundle)
    assert reg.current_link(row, commitment)
    (bundle["root"] / bundle["pins"]["eve"].relative_path).write_bytes(b"SYNTHETIC_PRIVATE_TAMPER")
    with pytest.raises(RetainedCaseError, match="^RETAINED_CASE_EVIDENCE_UNAVAILABLE$"):
        reg.current_link(row, commitment)


class SyntheticReader:
    def __init__(self, state, profile):
        self.profile, self.calls = profile, []
        source = {}
        for name, value in state["row"]["metadata"].items():
            cursor = source
            parts = name.split(".")
            for part in parts[:-1]:
                cursor = cursor.setdefault(part, {})
            cursor[parts[-1]] = value
        self.hit = {"_index": state["row"]["index"], "_id": state["row"]["document_id"], "_source": source}

    def request(self, method, path, body):
        self.calls.append((method, path))
        if method == "GET":
            payload = {"user_name": self.profile.username, "roles": [self.profile.role_name], "backend_roles": []}
        else:
            payload = {"timed_out": False, "_shards": {"total": 1, "successful": 1, "failed": 0, "skipped": 0},
                       "hits": {"total": {"value": 1, "relation": "eq"}, "hits": [self.hit]}}
        return ReadResponse(200, encoded(payload))


@pytest.fixture
def configured(bundle, monkeypatch):
    api.configure_console_cases(None)
    api.configure_console_live(None)
    bundle["row"]["metadata"].update({"rule.id": "100102", "rule.level": 10})
    reseal(bundle)
    times = {"now": NOW, "monotonic": 100.0}
    reg = registry(bundle)
    profile = ReaderProfile("synthetic_case_reader", "synthetic_case_role", (bundle["row"]["index"],))
    transport = SyntheticReader(bundle, profile)
    adapter = LiveConsoleAdapter(profile, transport, clock=lambda: times["now"], fresh_for_seconds=60,
                                 admissions=(source_commitment(bundle),))
    monkeypatch.setattr(api, "_console_query_now", lambda: times["now"])
    monkeypatch.setattr(api, "_console_monotonic", lambda: times["monotonic"])
    api.configure_console_cases(reg)
    api.configure_console_live(adapter, review_expires_at=NOW + timedelta(hours=1))
    client = TestClient(api.app)  # No lifespan/model/collector start.
    try:
        yield bundle, reg, adapter, transport, times, client
    finally:
        client.close()
        api.configure_console_cases(None)
        api.configure_console_live(None)


def test_current_api_links_same_case_report_without_promoting_historical_scope(configured):
    state, _reg, _adapter, transport, _times, client = configured
    data = client.get("/api/console/overview").json()
    assert data["collection"]["status"] == "QUERY_CONNECTED"
    assert len(data["current"]["alerts"]) == 1
    current = data["current"]["alerts"][0]
    assert current["case_id"] == NEW_CASE and current["investigation_available"] is True
    assert current["origin"] == "CURRENT_REVIEWED_SOURCE_COMMITMENT" and current["runtime_verified"] is False
    detail = client.get("/api/console/cases/" + NEW_CASE).json()
    report = client.get("/api/reports/incident?case_id=" + NEW_CASE).json()
    assert detail["case"]["origin"] == "HISTORICAL_MEASURED" and detail["case"]["verdict"] == "UNRESOLVED"
    assert current["investigation_binding"]["source_timestamp"] == detail["alerts"][0]["timestamp"]
    assert report["report_markdown"] == detail["report_markdown"] and len(detail["steps"]) == 14
    assert data["collection"]["metrics"]["alerts"] is None and data["meta"]["runtime_verified"] is False
    assert len(transport.calls) == 2 and state["eve"]["packet"] not in json.dumps(data)
    assert client.post("/api/console/cases", json={"case_id": NEW_CASE}).status_code in (404, 405)


def test_review_expiry_clears_current_links_but_preserved_investigation_remains(configured):
    _, _, _, transport, times, client = configured
    assert client.get("/api/console/overview").json()["current"]["alerts"][0]["investigation_available"] is True
    calls = len(transport.calls)
    times["now"] = NOW + timedelta(hours=1)
    times["monotonic"] += 3600
    stale = client.get("/api/console/overview").json()
    assert stale["collection"]["status"] == "STALE" and stale["current"]["alerts"] == []
    assert len(transport.calls) == calls
    assert client.get("/api/console/cases/" + NEW_CASE).status_code == 200


def test_registry_disable_drops_links_without_changing_current_source_admission(configured):
    _, _, _, _, _, client = configured
    assert client.get("/api/console/overview").json()["current"]["alerts"][0]["case_id"] == NEW_CASE
    api.configure_console_cases(None)
    current = client.get("/api/console/overview").json()["current"]["alerts"][0]
    assert current["case_id"] is None and current["investigation_available"] is False
    assert "investigation_binding" not in current
    assert client.get("/api/console/cases/" + NEW_CASE).status_code == 404


def test_concurrent_registry_snapshot_or_profile_change_never_links(configured):
    _, reg, adapter, _, _, _ = configured
    detail = reg.get_case(NEW_CASE)
    live = {"meta": {"live_connected": True}, "collection": {"status": "QUERY_CONNECTED"},
            "current": {"alerts": [current_alert(detail)]}}
    historical = reg.snapshot()
    stale_history = deepcopy(historical)
    stale_history["alerts"][0]["metadata_sha256"] = "0" * 64
    api._console_link_current_investigations(live, adapter, stale_history)
    assert live["current"]["alerts"][0]["case_id"] is None
    adapter.profile = ReaderProfile("synthetic_case_reader", "synthetic_case_role", ("wazuh-alerts-4.x-2026.11.26",))
    api._console_link_current_investigations(live, adapter, historical)
    assert live["current"]["alerts"][0]["case_id"] is None
