"""Synthetic local HTTP boundaries; no native inference, service or network I/O."""
from test_briefing_security_preservation import audit, rejection, set_inspector
from test_case_briefing_api import bundle as bundle  # noqa: PLC0414
from test_case_briefing_api import configured as configured  # noqa: PLC0414
from test_case_briefing_api import endpoint
from test_integrated_assets_api import ASSET
from test_integrated_assets_api import integrated as integrated  # noqa: PLC0414
from test_observation_briefing_api import HEADERS
from test_observation_briefing_api import selected as selected  # noqa: PLC0414

import dashboard.app as api
from dashboard.observation_briefing import ObservationBriefingController


def assert_block(response):
    assert response.status_code == 403
    assert response.headers["cache-control"] == "no-store"
    value = response.json()
    assert value["detail"] == "AI_DISPATCH_INPUT_BLOCKED"
    assert value["security_inspection"]["generate_request_dispatched"] is False
    assert value["security_inspection"]["raw_content_saved"] is False
    assert set(value["security_inspection"]) == set(audit("a" * 64))


def test_case_generate_returns_typed_safe_403_without_opening_provider(configured, monkeypatch):
    client, state, _service, store = configured
    set_inspector(monkeypatch, rejection)
    assert_block(client.post(endpoint(), json={}))
    assert state["model_calls"] == state["session_entries"] == 0 and not store.path.exists()


def test_asset_generate_returns_typed_safe_403_without_opening_provider(integrated, monkeypatch):
    client, _registry, _service, store, calls = integrated
    set_inspector(monkeypatch, rejection)
    assert_block(client.post(f"/api/console/integrated-assets/{ASSET}/ai-briefing", json={}))
    assert not calls and not store.path.exists()


def test_observation_block_preserves_old_draft_and_final_report_prefix(selected, monkeypatch):
    client, wid = selected
    path = f"/api/console/investigation-work/{wid}"
    set_inspector(monkeypatch, lambda _prepared: {})
    old = client.post(path + "/ai-briefing", json={}, headers=HEADERS)
    assert old.status_code == 200
    original_report = client.get(path + "/report").json()["report_markdown"]
    controller = api._OBSERVATION_BRIEFINGS
    set_inspector(monkeypatch, rejection)
    assert_block(client.post(path + "/ai-briefing", json={}, headers=HEADERS))
    assert api._OBSERVATION_BRIEFINGS is controller and controller.provider_session is not None
    retained = client.get(path + "/ai-briefing").json()
    assert retained["briefing_draft"] == old.json()["briefing_draft"]
    report = client.get(path + "/report").json()["report_markdown"]
    assert report.startswith(original_report) and "AI 입력 보안 패턴 검사" in report


def test_provider_only_configuration_and_reset_preserve_trusted_selector(monkeypatch):
    def selector(_wid, _observation):
        return {"status": "UNAVAILABLE"}
    controller = ObservationBriefingController(work_loader=lambda _id: None,
        intelligence_loader=lambda _id: None, knowledge_selector=selector)
    monkeypatch.setattr(api, "_OBSERVATION_BRIEFINGS", controller)
    api.configure_observation_briefings(provider_session=None)
    assert api._OBSERVATION_BRIEFINGS is controller and controller.knowledge_selector is selector
    api.reset_observation_briefings()
    assert api._OBSERVATION_BRIEFINGS.knowledge_selector is selector
