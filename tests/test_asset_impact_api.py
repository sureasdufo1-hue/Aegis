"""Synthetic asset records over public references, no live asset/model claim."""
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from test_asset_briefing import ASSET, source_detail
from test_asset_impact import fixture

import dashboard.app as api
from dashboard.integrated_assets import IntegratedAssetError


@pytest.fixture
def impact_client(monkeypatch):
    _, _, evidence, _ = fixture()
    detail = source_detail(producers=("assessment",))
    detail.update(origin="NOT_VERIFIED", origin_filter="unverified")
    detail["references"][0].update(id="asset-ref-" + "b" * 24, sha256="b" * 64, origin="NOT_VERIFIED")
    detail["vulnerability_findings"][0].update(finding_id="83", source_asset_id="fixture-native",
        vulnerability_id="CVE-2014-0160", vulnerability_verdict="package_patch_confirmed", origin="NOT_VERIFIED",
        reference_ids=[detail["references"][0]["id"]])
    monkeypatch.setattr(api, "_integrated_asset_detail", lambda _asset, _origin: deepcopy(detail))
    monkeypatch.setattr(api, "_ASSET_BRIEFINGS", None)
    calls = []
    def read_evidence(asset, origin):
        calls.append((asset, origin))
        return [deepcopy(evidence)]
    monkeypatch.setattr(api, "_asset_impact_evidence", read_evidence)
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 53000)) as client:
        yield client, detail, evidence, calls


def test_unverified_asset_card_briefing_and_report_share_original_bound_review(impact_client):
    client, original, evidence, calls = impact_client
    base = f"/api/console/integrated-assets/{ASSET}"
    detail = client.get(base + "?origin=unverified").json()
    briefing = client.get(base + "/ai-briefing?origin=unverified").json()
    report = client.get(base + "/report?origin=unverified").json()
    review = detail["external_intelligence"]["impact_review"]
    assert review == briefing["external_intelligence"]["impact_review"] == report["external_intelligence"]["impact_review"]
    assert review["evidence"] == [evidence]
    assert review["status"] == "AVAILABLE" and review["impact_assessment"] == "NOT_VERIFIED"
    assert review["incident_verdict"] == "NOT_EVALUATED" and review["comparison"] == "RECORDED_SOURCE_FIX_CRITERION_MET"
    assert briefing["impact_annotation"] == detail["impact_annotation"]
    assert briefing["generation_available"] is False and briefing["review_writable"] is False
    assert briefing["briefing_draft"] is None
    assert detail["context_sha256"] == report["context_sha256"] == original["context_sha256"]
    assert detail["vulnerability_findings"] == original["vulnerability_findings"]
    assert report["report_markdown"].startswith(original["report_markdown"])
    assert "NOT_VERIFIED" in report["report_markdown"] and report["actions_created"] == 0
    assert calls == [(ASSET, "unverified")] * 3


def test_source_failure_keeps_asset_and_original_judgment_visible(impact_client, monkeypatch):
    client, original, _, _ = impact_client
    def unavailable(*_args):
        raise IntegratedAssetError("private path must not escape")
    monkeypatch.setattr(api, "_asset_impact_evidence", unavailable)
    response = client.get(f"/api/console/integrated-assets/{ASSET}?origin=unverified")
    assert response.status_code == 200
    review = response.json()["external_intelligence"]["impact_review"]
    assert review["status"] == "UNAVAILABLE" and review["evidence"] == []
    assert review["impact_assessment"] == "NOT_VERIFIED"
    assert response.json()["vulnerability_findings"] == original["vulnerability_findings"]
    assert "private path" not in response.text


def test_review_projection_does_not_grant_native_generation_or_operational_write(impact_client):
    client, _, _, _ = impact_client
    assert client.post(f"/api/console/integrated-assets/{ASSET}/ai-briefing?origin=unverified", json={},
        headers={"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"}).status_code == 403
    assert client.post("/api/action-proposals/nonexistent/approve", json={}).status_code == 403
