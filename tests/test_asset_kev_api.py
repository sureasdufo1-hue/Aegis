"""Synthetic asset rows against the pinned published reference, not asset proof."""
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from test_asset_briefing import ASSET, source_detail

import dashboard.app as api


@pytest.fixture
def asset_client(monkeypatch):
    detail = source_detail(producers=("patch",))
    detail["response_cases"][0]["vulnerability_ids"] = ["CVE-2021-44228", "GHSA-fixture"]
    detail["origin_filter"] = "measured"
    detail["references"][0]["id"] = "asset-ref-" + "a" * 24
    detail["response_cases"][0]["reference_ids"] = [detail["references"][0]["id"]]
    monkeypatch.setattr(api, "_integrated_asset_detail", lambda _asset, _origin: deepcopy(detail))
    monkeypatch.setattr(api, "_ASSET_BRIEFINGS", None)
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 55000)) as client:
        yield client, detail


def test_detail_report_and_briefing_share_public_reference_without_changing_source(asset_client):
    client, original = asset_client
    detail = client.get(f"/api/console/integrated-assets/{ASSET}").json()
    report = client.get(f"/api/console/integrated-assets/{ASSET}/report").json()
    envelope = client.get(f"/api/console/integrated-assets/{ASSET}/ai-briefing").json()
    reference = detail["external_intelligence"]["kev"]
    assert reference["status"] == "AVAILABLE" and reference["rows"][0]["cve_id"] == "CVE-2021-44228"
    assert reference["rows"][0]["catalog_membership"] == "IN_CATALOG"
    assert reference["asset_applicability"] == reference["incident_verdict"] == "NOT_EVALUATED"
    assert report["external_intelligence"]["kev"] == reference
    assert report["ai_briefing"] == envelope == detail["ai_briefing"]
    assert detail["context_sha256"] == report["context_sha256"] == original["context_sha256"]
    assert report["report_markdown"].startswith(original["report_markdown"])
    assert "CVE\\-2021\\-44228" in report["report_markdown"]
    assert detail["response_cases"] == original["response_cases"]
    assert envelope["briefing_draft"] is None and envelope["generation_available"] is False
    assert report["actions_created"] == 0 and report["approval_requests"] == []


def test_missing_catalog_keeps_asset_and_briefing_readable_without_zero_match_claim(asset_client, monkeypatch):
    client, original = asset_client
    monkeypatch.setattr(api, "_KEV_CATALOG", None)
    response = client.get(f"/api/console/integrated-assets/{ASSET}")
    assert response.status_code == 200
    detail = response.json()
    assert detail["external_intelligence"]["kev"]["status"] == "UNAVAILABLE"
    assert detail["external_intelligence"]["kev"]["counts"] is None
    assert detail["response_cases"] == original["response_cases"]
    assert detail["ai_briefing"]["briefing_draft"] is None


def test_read_scope_and_http_write_boundary_remain_enforced(asset_client):
    client, _ = asset_client
    assert client.get(f"/api/console/integrated-assets/{ASSET}",
                      headers={"Origin": "https://example.invalid"}).status_code == 403
    assert client.post("/api/threats/vulnerabilities/CVE-2021-44228", json={"apply": True}).status_code == 403
