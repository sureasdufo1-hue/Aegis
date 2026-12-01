"""Deferred console contracts over preserved Lab evidence, not live SOC proof.

No test is executed during source implementation. TestClient is created without
a lifespan context; assertions about history never attest current collection,
actual browser rendering, authorization or native IDS/SIEM execution.
"""
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

import dashboard.app as dashboard_app
from dashboard import console_data


CASE_IDS = {"recon-20261124", "diagnostic-20261124", "web-sql-20261124"}
ASSET_IDS = (
    "recon-sensor", "recon-victim", "diagnostic-sensor", "diagnostic-victim",
    "web-normal-sensor", "web-normal-victim", "web-sql-sensor", "web-sql-victim",
)
PRIVATE_MARKER = "PRIVATE_SOURCE_CONTENT_MUST_NOT_BE_REFLECTED"


@pytest.fixture
def client():
    return TestClient(dashboard_app.app)


def nested_keys(value):
    if isinstance(value, dict):
        yield from value
        for item in value.values():
            yield from nested_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_keys(item)


def no_original_or_private_paths(response):
    data = response.json()
    forbidden = {"raw_data", "raw_evidence", "payload_printable", "payload",
                 "full_log", "source_path", "original"}
    assert set(nested_keys(data)).isdisjoint(forbidden)
    assert "C:\\Users\\" not in response.text
    assert "/var/lib/" not in response.text
    assert "/var/log/" not in response.text
    return data


def forbid_legacy(*_args, **_kwargs):
    raise AssertionError("Console must not fall back to legacy logs or templates")


def test_current_collection_stays_unknown_while_preserved_history_is_available(client, monkeypatch):
    monkeypatch.setattr(dashboard_app, "get_all_alerts", forbid_legacy)
    monkeypatch.setattr(dashboard_app, "get_current_incidents", forbid_legacy)
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_legacy)
    response = client.get("/api/console/overview")
    assert response.status_code == 200
    data = no_original_or_private_paths(response)
    assert response.headers["cache-control"] == "no-store"
    assert data["meta"]["scope"] == "HISTORICAL_MEASURED_EVIDENCE_ONLY"
    assert data["meta"]["runtime_verified"] is False
    assert data["meta"]["live_connected"] is False
    collection = data["collection"]
    assert collection["status"] == "NOT VERIFIED"
    assert collection["last_observed_at"] is None
    assert collection["metrics"] == {
        "alerts": None, "eps": None, "active_sensors": None, "blocked": None,
    }
    assert {case["id"] for case in data["cases"]} == CASE_IDS
    assert len(data["alerts"]) == 5
    assert sum(case["alert_count"] for case in data["cases"]) == 5
    assert all(case["origin"] == "HISTORICAL_MEASURED" for case in data["cases"])
    assert all(case["observed_at"].startswith("2026-11-24") for case in data["cases"])
    assert all(row["origin"] == "HISTORICAL_MEASURED" and row["runtime_verified"] is False
               for row in data["alerts"])
    assert all(source["status"] == "NOT VERIFIED" for source in data["sources"])


def test_legacy_synthetic_opt_in_cannot_enable_an_extra_console_source(client):
    ordinary = client.get("/api/console/overview").json()
    opted = client.get("/api/console/overview?include_synthetic=true").json()
    assert {case["id"] for case in opted["cases"]} == CASE_IDS
    assert opted["alerts"] == ordinary["alerts"]
    assert opted["collection"] == ordinary["collection"]
    assert opted["historical"] == ordinary["historical"]


@pytest.mark.parametrize("case_id", sorted(CASE_IDS))
def test_exact_historical_case_keeps_its_own_joins_and_fourteen_steps(client, case_id):
    response = client.get(f"/api/console/cases/{case_id}")
    assert response.status_code == 200
    data = no_original_or_private_paths(response)
    assert data["case"]["id"] == case_id
    assert data["case"]["origin"] == "HISTORICAL_MEASURED"
    assert len(data["steps"]) == 14
    assert len(data["alerts"]) == data["case"]["alert_count"]
    assert data["report_markdown"]
    # A stored correlation label must not turn harmless Lab probes into a
    # confirmed compromise or claim that an actual containment ran.
    assert data["case"]["verdict"] != "TRUE_POSITIVE"
    assert "CONFIRMED_COMPROMISE" not in json.dumps(data)
    assert response.headers["cache-control"] == "no-store"


def test_sql_case_does_not_hide_the_preserved_original_representation_failure(client):
    response = client.get("/api/console/cases/web-sql-20261124")
    assert response.status_code == 200
    serialized = json.dumps(response.json(), ensure_ascii=False)
    assert "FAIL" in serialized
    assert "UTF" in serialized.upper()
    assert response.json()["case"]["verdict"] == "BENIGN"


@pytest.mark.parametrize("case_id", ["IR-06", "recon-20261124-extra", "web-sql", "UNKNOWN"])
def test_missing_case_never_gets_a_template_or_prefix_alias(client, monkeypatch, case_id):
    monkeypatch.setattr(dashboard_app.incident_report_engine, "generate_report", forbid_legacy)
    response = client.get(f"/api/console/cases/{case_id}")
    assert response.status_code == 404
    assert "scenario_template" not in response.text


@pytest.mark.parametrize("asset_id", ASSET_IDS)
def test_downloads_only_exact_reviewed_pcaps_with_matching_digest(client, asset_id):
    response = client.get(f"/api/console/assets/{asset_id}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/vnd.tcpdump.pcap")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "attachment" in response.headers["content-disposition"].lower()
    digest = hashlib.sha256(response.content).hexdigest()
    assert response.headers["x-evidence-sha256"] == digest
    assert response.content[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                                   b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")


@pytest.mark.parametrize("asset_id", ["eve.json", "sql-eve.ndjson", "credentials.private.json",
                                      "web-sql-sensor.pcap", "..%2F..%2Fsecret", "C:%5Csecret"])
def test_download_input_cannot_become_a_filesystem_path_or_raw_event(client, asset_id):
    response = client.get(f"/api/console/assets/{asset_id}")
    assert response.status_code == 404
    assert PRIVATE_MARKER not in response.text


@pytest.mark.parametrize("endpoint,function_name", [
    ("/api/console/overview", "get_console_snapshot"),
    ("/api/console/cases/recon-20261124", "get_console_case"),
    ("/api/console/assets/recon-sensor", "get_console_asset"),
])
def test_evidence_rejection_is_a_fixed_unavailable_response_without_private_content(
    client, monkeypatch, endpoint, function_name,
):
    def rejected(*_args, **_kwargs):
        raise console_data.ConsoleEvidenceError(PRIVATE_MARKER)

    monkeypatch.setattr(dashboard_app, function_name, rejected)
    response = client.get(endpoint)
    assert response.status_code == 503
    assert PRIVATE_MARKER not in response.text
    assert "Traceback" not in response.text


def test_conventional_template_query_cannot_convert_an_unknown_console_case(client):
    response = client.get("/api/console/cases/IR-06?source=template&scenario=MULTI")
    assert response.status_code == 404
