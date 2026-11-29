"""Synthetic source projections through the real guarded console application."""
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from test_asset_evidence_comparison import fixture
from test_asset_kev import FixtureCatalog

import dashboard.app as api
from dashboard.asset_kev import build_asset_kev
from dashboard.integrated_assets import IntegratedAssetError


@pytest.fixture
def comparison_client(monkeypatch):
    detail, kev, evidence, _runtime = fixture()
    detail, kev, evidence = deepcopy(detail), deepcopy(kev), deepcopy(evidence)
    detail.update(report_markdown="SYNTHETIC original report\r\n", soc_cases=[],
                  response_cases=[], product_assessments=[])
    kev = build_asset_kev(detail, FixtureCatalog())
    calls = []
    monkeypatch.setattr(api, "_integrated_asset_detail", lambda _id, _origin: deepcopy(detail))
    monkeypatch.setattr(api, "build_asset_kev", lambda supplied, _catalog: build_asset_kev(supplied, FixtureCatalog()))
    monkeypatch.setattr(api, "build_asset_impact", lambda *_args: None)
    monkeypatch.setattr(api, "_asset_runtime_annotation", lambda _id: None)
    monkeypatch.setattr(api, "_ASSET_BRIEFINGS", None)

    def read(asset, origin, identities):
        calls.append((asset, origin, deepcopy(identities)))
        return deepcopy(evidence)

    monkeypatch.setattr(api, "_asset_comparison_evidence", read)
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 54000)) as client:
        yield client, detail, kev, evidence, calls


def test_card_briefing_report_share_comparison_without_changing_source_or_ai(comparison_client):
    client, source, _, _, calls = comparison_client
    original = deepcopy(source)
    base = "/api/console/integrated-assets/" + source["asset"]["id"]
    query = "?origin=" + source["origin_filter"]
    card = client.get(base + query).json()
    briefing = client.get(base + "/ai-briefing" + query).json()
    report = client.get(base + "/report" + query).json()
    comparison = card["external_intelligence"]["evidence_comparison"]
    assert comparison == briefing["external_intelligence"]["evidence_comparison"]
    assert comparison == report["external_intelligence"]["evidence_comparison"]
    assert comparison["rows"] and len(calls) == 3
    assert all(call[:2] == (source["asset"]["id"], source["origin_filter"]) for call in calls)
    assert source == original and card["vulnerability_findings"] == original["vulnerability_findings"]
    assert card["context_sha256"] == briefing["context_sha256"] == report["context_sha256"] == source["context_sha256"]
    assert briefing["briefing_draft"] is None and briefing["generation_available"] is False
    assert briefing["evidence_comparison_annotation"]["comparison_sha256"] == comparison["comparison_sha256"]
    assert briefing["evidence_comparison_annotation"]["model_coverage"] == "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT"
    assert comparison["actions_created"] == comparison["model_calls"] == 0
    assert comparison["approval_requests"] == [] and comparison["asset_impact"] == "NOT_EVALUATED"
    assert report["report_markdown"].startswith(source["report_markdown"])
    assert "자산 취약점 원천·수집 시점 근거 대조" in report["report_markdown"]


def test_no_cve_findings_does_not_read_new_source_or_change_old_report(comparison_client, monkeypatch):
    client, source, _, _, calls = comparison_client
    source["vulnerability_findings"] = []
    base = "/api/console/integrated-assets/" + source["asset"]["id"] + "/report?origin=" + source["origin_filter"]
    with monkeypatch.context() as patch:
        patch.setattr(api, "build_asset_evidence_comparison", lambda *_args, **_kwargs: None)
        before = client.get(base).json()
    after = client.get(base).json()
    assert after == before and calls == []
    assert "evidence_comparison" not in after["external_intelligence"]


def test_source_failure_keeps_original_findings_and_hides_private_error(comparison_client, monkeypatch):
    client, source, _, _, _ = comparison_client

    def failed(*_args):
        raise IntegratedAssetError("private source path must not be reflected")

    monkeypatch.setattr(api, "_asset_comparison_evidence", failed)
    response = client.get("/api/console/integrated-assets/" + source["asset"]["id"] +
                          "?origin=" + source["origin_filter"])
    assert response.status_code == 200 and "private source path" not in response.text
    result = response.json()
    assert result["vulnerability_findings"] == source["vulnerability_findings"]
    comparison = result["external_intelligence"]["evidence_comparison"]
    assert comparison["status"] == "UNAVAILABLE" and comparison["rows"]
    assert all(row["source_record"] is None for row in comparison["rows"])
    assert comparison["asset_impact"] == "NOT_EVALUATED"


def test_projection_failure_isolated_from_existing_report_and_ai(comparison_client, monkeypatch):
    client, source, _, _, _ = comparison_client
    url = "/api/console/integrated-assets/" + source["asset"]["id"] + "/report?origin=" + source["origin_filter"]
    with monkeypatch.context() as patch:
        patch.setattr(api, "build_asset_evidence_comparison", lambda *_args, **_kwargs: None)
        before = client.get(url).json()

    def failed(*_args, **_kwargs):
        raise ValueError("private projection text")

    monkeypatch.setattr(api, "build_asset_evidence_comparison", failed)
    response = client.get(url)
    assert response.status_code == 200 and "private projection text" not in response.text
    after = response.json()
    assert after["report_markdown"] == before["report_markdown"]
    assert after["context_sha256"] == before["context_sha256"]
    assert after["external_intelligence"]["evidence_comparison"] == {
        "schema_version": 1, "scope": "ASSET_EVIDENCE_STRING_COMPARISON_ONLY", "status": "UNAVAILABLE",
        "asset_id": source["asset"]["id"], "source_context_sha256": source["context_sha256"],
        "error": "ASSET_EVIDENCE_COMPARISON_UNAVAILABLE"}


def test_annotation_grants_no_cross_origin_read_or_operational_write(comparison_client):
    client, source, _, _, calls = comparison_client
    url = "/api/console/integrated-assets/" + source["asset"]["id"] + "?origin=" + source["origin_filter"]
    assert client.get(url, headers={"Origin": "https://example.invalid"}).status_code == 403
    assert calls == []
    assert client.post("/api/action-proposals/fixture/execute", json={}).status_code == 403
