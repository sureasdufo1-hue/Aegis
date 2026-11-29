"""Synthetic adapter/proof fixtures: HTTP boundaries, not runtime/model evidence."""
from contextlib import nullcontext
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient
from test_asset_briefing import ASSET, body, dto, native, provider_fixture, source_detail

import analyzer.ai.asset_briefing as engine
import dashboard.app as api
from dashboard.asset_briefing import AssetBriefingService
from dashboard.case_ai_review import CaseAIReviewStore
from dashboard.case_briefing import CaseBriefingChanged, _md

ORIGIN = "http://127.0.0.1:8877"
HEADERS = {"Origin": ORIGIN, "X-Aegis-Review": "local", "Content-Type": "application/json"}
BASE = "/api/console/integrated-assets"


class SyntheticRegistry:
    def __init__(self):
        self.asset_ids = frozenset({ASSET})
        self.value = source_detail()

    def overview(self, origin="measured"):
        return {"origin_filter": origin, "assets": [self.value["asset"]]}

    def detail(self, asset_id, origin="measured"):
        assert asset_id in self.asset_ids
        value = deepcopy(self.value)
        value["origin_filter"] = origin
        if origin not in {"measured", "all"}:
            for key in ("soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "references"):
                value[key] = []
        return value


@pytest.fixture
def integrated(monkeypatch, tmp_path):
    import json

    registry = SyntheticRegistry()
    monkeypatch.setattr(api, "IntegratedAssetRegistry", SyntheticRegistry)
    prepared = engine.prepare_asset_briefing(registry.detail(ASSET))
    provider, calls = provider_fixture(monkeypatch, json.dumps(native(dto(prepared), prepared), ensure_ascii=False))
    store = CaseAIReviewStore(tmp_path / "asset-review.json", allowed_case_ids=registry.asset_ids)
    service = AssetBriefingService(source_loader=api._asset_briefing_source,
        allowed_asset_ids=registry.asset_ids, review_store=store,
        provider_session=lambda: nullcontext(provider))
    api.configure_integrated_assets(registry, service)
    client = TestClient(api.app, base_url=ORIGIN, client=("127.0.0.1", 56000), headers=HEADERS)
    try:
        yield client, registry, service, store, calls
    finally:
        client.close()
        api.configure_integrated_assets(None)


def review_payload(draft):
    return vars(body(draft, decision="ACCEPT", corrected_summary="별도로 보존한 합성 검토 의견입니다."))


def test_asset_gets_are_read_only_and_keep_source_when_model_is_unconfigured(integrated):
    client, registry, _, store, calls = integrated
    overview = client.get(BASE)
    detail = client.get(f"{BASE}/{ASSET}")
    assert overview.status_code == detail.status_code == 200
    assert detail.headers["cache-control"] == "no-store"
    assert detail.json()["ai_briefing"]["context_sha256"] == registry.value["context_sha256"]
    assert detail.json()["ai_briefing"]["briefing_draft"] is None
    api.configure_integrated_assets(registry)
    result = client.get(f"{BASE}/{ASSET}").json()
    assert result["soc_cases"] == registry.value["soc_cases"]
    assert result["ai_briefing"]["status"] == "unavailable"
    assert not calls and not store.path.exists()


def test_generation_local_review_and_report_preserve_each_producer_authority(integrated):
    client, registry, _, store, calls = integrated
    before = deepcopy(registry.value)
    generated = client.post(f"{BASE}/{ASSET}/ai-briefing", json={})
    assert generated.status_code == 200
    draft = generated.json()["briefing_draft"]
    assert draft["asset_id"] == ASSET and draft["kind"] == "AI_ASSET_INVESTIGATION_BRIEFING"
    assert draft["model_info"]["summary_mode"] == "SOURCE_FACT_SELECTION"
    assert "관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델이 선택" in generated.json()["report_markdown"]
    accepted = client.post(f"{BASE}/{ASSET}/ai-briefing/review", json=review_payload(draft))
    assert accepted.status_code == 200
    current = accepted.json()["briefing_draft"]
    assert current["review_status"] == "ACCEPTED" and current["briefing"] == draft["briefing"]
    assert current["review"]["principal_trust"] == "LOCAL_SELF_REPORTED"
    detail = client.get(f"{BASE}/{ASSET}").json()
    report = client.get(f"{BASE}/{ASSET}/report").json()
    assert detail["report_markdown"] == report["report_markdown"] == accepted.json()["report_markdown"]
    assert _md(draft["briefing"]["summary"]) in report["report_markdown"]
    assert "검토자 수정 의견:" in report["report_markdown"]
    assert registry.value == before and len(calls) == 1
    assert CaseAIReviewStore(store.path, allowed_case_ids=registry.asset_ids).latest(
        ASSET, draft["draft_sha256"]) == current["review"]
    assert current["actions_created"] == 0 and current["approval_requests"] == []


@pytest.mark.parametrize("origin", ["synthetic", "unverified", "all"])
def test_other_origin_views_never_generate_review_or_receive_measured_draft(integrated, origin):
    client, _, _, store, calls = integrated
    generated = client.post(f"{BASE}/{ASSET}/ai-briefing", json={}).json()["briefing_draft"]
    count = len(calls)
    query = {"origin": origin}
    detail = client.get(f"{BASE}/{ASSET}", params=query).json()
    assert detail["ai_briefing"]["generation_available"] is False
    assert detail["ai_briefing"]["briefing_draft"] is None
    assert "AI 조사 브리핑" not in detail["report_markdown"]
    assert client.post(f"{BASE}/{ASSET}/ai-briefing", params=query, json={}).status_code == 403
    assert client.post(f"{BASE}/{ASSET}/ai-briefing/review", params=query,
                       json=review_payload(generated)).status_code == 403
    assert len(calls) == count and not store.path.exists()


@pytest.mark.parametrize("headers", [{"Origin": "https://foreign.invalid"},
    {"Sec-Fetch-Site": "cross-site"}, {"Host": "foreign.invalid"}])
def test_cross_site_private_asset_reads_are_rejected_before_source_access(integrated, headers):
    client, _, _, _, calls = integrated
    assert client.get(BASE, headers=headers).status_code == 403
    assert client.get(f"{BASE}/{ASSET}", headers=headers).status_code == 403
    assert not calls


@pytest.mark.parametrize("suffix", ["?origin=invalid", "?db_path=PRIVATE_FIXTURE",
    "?origin=measured&origin=synthetic"])
def test_http_queries_cannot_select_files_or_ambiguous_origin(integrated, suffix):
    client, _, _, _, calls = integrated
    response = client.get(BASE + suffix)
    assert response.status_code == 400 and "PRIVATE_FIXTURE" not in response.text
    assert not calls


def test_invalid_body_is_redacted_and_model_lock_is_shared_with_case_flow(integrated):
    client, _, _, _, calls = integrated
    response = client.post(f"{BASE}/{ASSET}/ai-briefing", json={"path": "PRIVATE_FIXTURE"})
    assert response.status_code == 422 and "PRIVATE_FIXTURE" not in response.text
    with api._CASE_MODEL_LOCK:
        busy = client.post(f"{BASE}/{ASSET}/ai-briefing", json={})
        assert busy.status_code == 409
        assert busy.json()["context_sha256"] == "a" * 64
    assert not calls


def test_identity_failure_keeps_actual_input_binding_without_registering_draft_or_review(integrated, monkeypatch):
    client, registry, service, store, calls = integrated
    observation = {"stage": "POST_REQUEST_IDENTITY", "native_completion_received": True,
        "post_identity_verified": False, "source_context_sha256": "b" * 64,
        "input_sha256": "c" * 64, "reason_code": "LOCAL_OWNER_OBSERVATION_FAILED"}

    def unavailable(_asset):
        raise engine.AssetBriefingUnavailable("AI_ASSET_BRIEFING_GENERATION_UNAVAILABLE",
                                             failure_metadata=observation)

    monkeypatch.setattr(service, "generate", unavailable)
    result = client.post(f"{BASE}/{ASSET}/ai-briefing", json={})
    assert result.status_code == 503
    assert result.json()["context_sha256"] == "b" * 64
    assert result.json()["generation_observation"] == observation
    assert result.json()["briefing_draft"] is None
    assert not result.json()["review_writable"]
    assert not calls and not store.path.exists()
    detail = client.get(f"{BASE}/{ASSET}").json()
    assert detail["context_sha256"] == registry.value["context_sha256"]
    assert detail["soc_cases"] == registry.value["soc_cases"]


def test_stale_source_invalidates_briefing_and_cannot_approve_changed_results(integrated):
    client, registry, _, store, calls = integrated
    draft = client.post(f"{BASE}/{ASSET}/ai-briefing", json={}).json()["briefing_draft"]
    registry.value["context_sha256"] = "b" * 64
    registry.value["response_cases"][0]["approval_status"] = "CHANGED_SOURCE_RECORD"
    result = client.get(f"{BASE}/{ASSET}").json()
    assert result["ai_briefing"]["briefing_draft"] is None
    assert client.post(f"{BASE}/{ASSET}/ai-briefing/review", json=review_payload(draft)).status_code == 409
    assert len(calls) == 1 and not store.path.exists()


def test_report_cannot_mix_adapter_snapshot_a_with_briefing_snapshot_b(integrated, monkeypatch):
    client, _, service, _, _ = integrated
    envelope = client.post(f"{BASE}/{ASSET}/ai-briefing", json={}).json()
    foreign = deepcopy(envelope)
    foreign["briefing_draft"]["context_sha256"] = "b" * 64
    monkeypatch.setattr(service, "get", lambda _asset: deepcopy(foreign))
    detail = client.get(f"{BASE}/{ASSET}").json()
    assert detail["ai_briefing"]["briefing_draft"] is None
    assert "AI 조사 브리핑" not in detail["report_markdown"]
    with pytest.raises(CaseBriefingChanged):
        api._asset_briefing_reply(ASSET, foreign)
