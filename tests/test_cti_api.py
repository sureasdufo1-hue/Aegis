"""Operational UNKNOWN versus explicitly selected synthetic CTI fixtures.

These local API contracts do not query external reputation providers.
"""
import pytest
from fastapi.testclient import TestClient

from dashboard.app import app
from dashboard.cti_engine import CTIEngine


@pytest.fixture
def client():
    return TestClient(app)


@pytest.mark.parametrize("indicator", ["198.51.100.44", "185.220.101.5", "evil-c2.lab"])
def test_cti_engine_default_excludes_bundled_labels_and_vendor_scores(indicator):
    report = CTIEngine().lookup(indicator)
    assert report.verdict == "UNKNOWN" and report.data_provenance == "NOT_VERIFIED"
    assert report.reputation_score is None and report.abuseipdb_score is None
    assert report.virustotal is None and report.total_reports is None
    assert report.last_reported_at is None and report.source_observed_at is None
    assert report.expires_at is None and report.asn is None and report.isp is None
    assert report.runtime_verified is False and report.external_provider_queried is False
    assert report.synthetic_sample is None


def test_cti_demo_is_a_labelled_reference_with_unmeasured_operational_fields():
    report = CTIEngine(include_synthetic=True).lookup("198.51.100.44")
    assert report.data_provenance == "SYNTHETIC" and report.verdict == "SYNTHETIC_MATCH"
    assert report.synthetic_sample["verdict"] == "MALICIOUS"
    assert report.synthetic_sample["virustotal"]["positives"] == 64
    assert report.reputation_score is None and report.virustotal is None
    assert report.last_reported_at is None and report.source_observed_at is None
    assert report.runtime_verified is False and report.external_provider_queried is False
    assert "do not act" in report.recommended_action.lower()


def test_private_ip_is_address_scope_not_a_safety_verdict():
    report = CTIEngine().lookup("172.31.2.3")
    assert report.is_private_ip is True and report.verdict == "UNKNOWN"
    assert report.reputation_score is None and report.asn is None
    assert "whitelist" not in report.recommended_action.lower()


def test_api_sample_lookup_is_unknown_not_a_provider_observation(client):
    response = client.get("/api/threats/intel/198.51.100.44")
    assert response.status_code == 200
    value = response.json()
    assert value["indicator"] == "198.51.100.44" and value["verdict"] == "UNKNOWN"
    assert value["data_provenance"] == "NOT_VERIFIED" and value["runtime_verified"] is False
    assert value["external_provider_queried"] is False and value["virustotal"] is None
    assert value["geo"]["code"] == "UNKNOWN" and value["last_reported_at"] is None


def test_api_read_only_batch_preserves_unknown_for_internal_and_sample_addresses(client):
    indicators = ["198.51.100.44", "10.77.20.20", "185.220.101.5"]
    response = client.post("/api/threats/intel/batch", json={"indicators": indicators})
    assert response.status_code == 200
    rows = response.json()
    assert [row["indicator"] for row in rows] == indicators
    assert all(row["verdict"] == "UNKNOWN" and row["reputation_score"] is None and
               row["synthetic_sample"] is None and row["external_provider_queried"] is False for row in rows)
