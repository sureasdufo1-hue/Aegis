"""Console relationship API checks; constructed fixtures are not native proof.

Tests exercise reviewed local projections and deliberately constructed source
mutations. They do not attest attack intent, whole-window counts or new traffic.
"""
import json
from datetime import datetime

import pytest
from fastapi.testclient import TestClient
from test_current_case_linkage import NEW_CASE
from test_current_case_linkage import configured as configured  # noqa: PLC0414
from test_current_case_linkage import registry as current_registry
from test_retained_cases import PRIVATE
from test_retained_cases import bundle as bundle  # noqa: PLC0414

import dashboard.app as api

PATH = "/api/console/intelligence"


@pytest.fixture(autouse=True)
def isolated_cases():
    api.configure_console_cases(None)
    api.configure_console_live(None)
    yield
    api.configure_console_cases(None)
    api.configure_console_live(None)


def ids(data):
    return [row["id"] for row in data["cases"]]


def test_index_counts_only_registered_history_without_current_or_raw_payload(bundle):
    api.configure_console_cases(current_registry(bundle))
    with TestClient(api.app) as client:
        overview = client.get("/api/console/overview").json()
        response = client.get(PATH)
        assert response.status_code == 200
        data = response.json()
        assert response.headers["cache-control"] == "no-store"
        assert data["scope"] == "RETAINED_CASE_RELATIONSHIPS_ONLY"
        assert data["origin"] == "HISTORICAL_MEASURED"
        assert data["model_executed"] is data["runtime_verified"] is False
        assert data["filters"] == {"asset": None, "behavior": None, "case_id": None}
        coverage = data["coverage"]
        assert coverage["basis"] == "REGISTERED_RETAINED_CASES_ONLY"
        assert coverage["registered_case_count"] == coverage["matched_case_count"] == len(overview["cases"])
        assert coverage["registered_alert_count"] == coverage["matched_alert_count"] == len(overview["alerts"])
        assert set(ids(data)) == {row["id"] for row in overview["cases"]}
        assert NEW_CASE in ids(data)
        for row in data["cases"]:
            case = next(item for item in overview["cases"] if item["id"] == row["id"])
            source_alerts = [item for item in overview["alerts"] if item["case_id"] == row["id"]]
            assert row["verdict"] == case["verdict"]
            assert row["classification_verdict"] == case["classification_verdict"]
            assert row["observed_at"] == case["observed_at"]
            assert row["alert_count"] == len(source_alerts)
            assert row["source_ips"] == sorted({item["src_ip"] for item in source_alerts})
            assert row["destination_ips"] == sorted({item["dst_ip"] for item in source_alerts})
            assert set(row["evidence_refs"]) <= {case["evidence_id"], *(item["id"] for item in source_alerts)}
            assert row["relation_reasons"] == []
        stamps = [datetime.fromisoformat(row["observed_at"]) for row in data["cases"]]
        assert stamps == sorted(stamps, reverse=True)
        assert PRIVATE not in response.text and str(bundle["root"]) not in response.text
        assert bundle["eve"]["packet"] not in response.text
        assert not ({"full_log", "raw_event", "payload", "packet", "metadata"} & set(data))
        repeated = client.get(PATH).json()
        assert repeated == data


def test_asset_and_behavior_filters_intersect_without_shrinking_filter_options(bundle):
    api.configure_console_cases(current_registry(bundle))
    with TestClient(api.app) as client:
        baseline = client.get(PATH).json()
        asset, behavior = "10.77.30.20", "Suricata:9010001"
        expected = [row for row in baseline["cases"]
                    if asset in row["source_ips"] + row["destination_ips"]
                    and behavior in row["behavior_ids"]]
        assert expected and len(expected) < len(baseline["cases"])
        response = client.get(PATH, params={"asset": asset, "behavior": behavior})
        assert response.status_code == 200
        filtered = response.json()
        assert filtered["cases"] == expected
        assert filtered["assets"] == baseline["assets"]
        assert filtered["behaviors"] == baseline["behaviors"]
        assert filtered["coverage"]["registered_case_count"] == baseline["coverage"]["registered_case_count"]
        assert filtered["coverage"]["matched_case_count"] == len(expected)
        assert filtered["coverage"]["matched_alert_count"] == sum(row["alert_count"] for row in expected)


def test_related_anchor_excludes_itself_and_explains_each_shared_observation(bundle):
    api.configure_console_cases(current_registry(bundle))
    with TestClient(api.app) as client:
        baseline = client.get(PATH).json()
        anchor = next(row for row in baseline["cases"] if row["id"] == NEW_CASE)
        response = client.get(PATH, params={"case_id": NEW_CASE})
        assert response.status_code == 200
        related = response.json()
        assert related["cases"] and NEW_CASE not in ids(related)
        expected = {}
        for row in baseline["cases"]:
            if row["id"] == NEW_CASE:
                continue
            reasons = set()
            if set(row["source_ips"]) & set(anchor["source_ips"]):
                reasons.add("SAME_SOURCE")
            if set(row["destination_ips"]) & set(anchor["destination_ips"]):
                reasons.add("SAME_DESTINATION")
            if set(row["behavior_ids"]) & set(anchor["behavior_ids"]):
                reasons.add("SAME_BEHAVIOR")
            if reasons:
                expected[row["id"]] = reasons
        assert set(ids(related)) == set(expected)
        assert all(set(row["relation_reasons"]) == expected[row["id"]] for row in related["cases"])
        assert related["filters"] == {"asset": None, "behavior": None, "case_id": NEW_CASE}
        sql_only = client.get(PATH, params={"case_id": NEW_CASE, "behavior": "Suricata:9010001"}).json()
        assert all("Suricata:9010001" in row["behavior_ids"] for row in sql_only["cases"])
        assert all("SAME_BEHAVIOR" in row["relation_reasons"] for row in sql_only["cases"])


@pytest.mark.parametrize("query", [
    {"asset": "not-an-ip"}, {"asset": "<script>PRIVATE_QUERY</script>"},
    {"behavior": "Suricata:not-a-sid"}, {"case_id": "../PRIVATE_QUERY"},
])
def test_invalid_filter_is_fixed_400_and_never_echoes_query(query):
    with TestClient(api.app) as client:
        response = client.get(PATH, params=query)
        assert response.status_code == 400
        assert response.json() == {"detail": "CONSOLE_RELATION_QUERY_INVALID"}
        assert "PRIVATE_QUERY" not in response.text


@pytest.mark.parametrize("query", [
    {"asset": "203.0.113.10"}, {"behavior": "Suricata:9099999"},
    {"case_id": "unregistered-case"},
])
def test_well_formed_but_unregistered_filter_is_fixed_404(query):
    with TestClient(api.app) as client:
        response = client.get(PATH, params=query)
        assert response.status_code == 404
        assert response.json() == {"detail": "CONSOLE_RELATION_NOT_FOUND"}
        assert response.headers["cache-control"] == "no-store"


def test_corrupted_registered_source_never_returns_partial_relationships(bundle):
    api.configure_console_cases(current_registry(bundle))
    source = bundle["root"] / bundle["pins"]["eve"].relative_path
    source.write_bytes(b"PRIVATE_CORRUPTED_RELATION_SOURCE\n")
    with TestClient(api.app) as client:
        response = client.get(PATH)
        assert response.status_code == 503
        assert response.json() == {"detail": "CONSOLE_EVIDENCE_UNAVAILABLE"}
        assert "PRIVATE_CORRUPTED_RELATION_SOURCE" not in response.text
        assert "cases" not in response.json()


def test_relationship_read_never_queries_or_promotes_current_reader(configured):
    _state, _registry, _adapter, transport, _times, client = configured
    response = client.get(PATH)
    assert response.status_code == 200
    assert transport.calls == []
    before = client.get("/api/console/overview").json()
    count = len(transport.calls)
    assert count > 0 and before["collection"]["status"] == "QUERY_CONNECTED"
    assert client.get(PATH, params={"case_id": NEW_CASE}).status_code == 200
    assert len(transport.calls) == count
    after = client.get("/api/console/overview").json()
    assert after["current"] == before["current"]
    assert after["collection"]["metrics"] == before["collection"]["metrics"]
    serialized = json.dumps(response.json())
    assert "CURRENT_REVIEWED_SOURCE_COMMITMENT" not in serialized
