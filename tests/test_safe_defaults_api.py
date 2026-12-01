"""Safe HTTP defaults and published references; no model, provider or Lab action."""
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import dashboard.app as api


def test_health_reports_retained_cache_without_claiming_generation_or_probing(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Health must not probe models or sources")

    service = SimpleNamespace(_lock=threading.RLock(), _drafts={"retained-fixture": {}},
                              _provider_session=None, get=forbidden, _prepare=forbidden)
    monkeypatch.setattr(api, "orchestrator", SimpleNamespace(provider=None))
    monkeypatch.setattr(api, "_CASE_BRIEFINGS", service)
    monkeypatch.setattr(api, "_ASSET_BRIEFINGS", service)
    monkeypatch.setattr(api, "_CONSOLE_LIVE_ADAPTER", None)
    monkeypatch.setattr(api, "_CONSOLE_REVIEW_EXPIRES", None)
    with TestClient(api.app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    value = response.json()
    assert value["status"] == "healthy" and value["scope"] == "application_liveness"
    assert value["ai_copilot_ready"] is False and value["ai"]["generation_configured"] is False
    assert value["ai"]["retained_history"] == {"case_cached_drafts": 1, "asset_cached_drafts": 1,
                                               "status": "CACHED_NOT_REVALIDATED"}
    assert value["ai"]["model_probed"] is False and value["reader"]["configured"] is False
    assert value["pipeline_status"] == "NOT VERIFIED" and value["legacy_writes_enabled"] is False


def test_health_does_not_wait_for_an_inflight_reader_or_claim_ready(monkeypatch):
    calls = []
    lock = threading.Lock()
    lock.acquire()
    reader = SimpleNamespace(_lock=lock, snapshot=lambda **_kwargs: calls.append("UNEXPECTED_SNAPSHOT"))
    monkeypatch.setattr(api, "_CONSOLE_LIVE_ADAPTER", reader)
    monkeypatch.setattr(api, "_CONSOLE_REVIEW_EXPIRES", datetime.now(UTC) + timedelta(minutes=1))
    try:
        with TestClient(api.app) as client:
            value = client.get("/api/health").json()
    finally:
        lock.release()
    assert calls == [] and value["reader"]["configured"] is True
    assert value["reader"]["cached_status"] == "NOT_VERIFIED" and value["reader"]["connected"] is False


def test_unprobed_configured_provider_is_unknown_instead_of_ready(monkeypatch):
    provider = SimpleNamespace(health_check=lambda: (_ for _ in ()).throw(AssertionError("No model probe")))
    monkeypatch.setattr(api, "orchestrator", SimpleNamespace(provider=provider))
    monkeypatch.setattr(api, "_CASE_BRIEFINGS", None)
    monkeypatch.setattr(api, "_ASSET_BRIEFINGS", None)
    with TestClient(api.app) as client:
        value = client.get("/health").json()
    assert value["ai_copilot_ready"] is None
    assert value["ai"]["provider_kind"] == "CONFIGURED_UNPROBED" and value["ai"]["model_readiness"] == "NOT_VERIFIED"


def test_approval_write_denied_before_body_validation_or_handler(monkeypatch):
    calls = []
    monkeypatch.setattr(api, "approval_repo", SimpleNamespace(review_approval=lambda **_kwargs: calls.append("WRITE")))
    with TestClient(api.app) as client:
        response = client.post("/api/action-proposals/nonexistent/approve", content=b"not valid JSON",
                               headers={"Content-Type": "application/json", "Origin": "https://example.invalid"})
    assert response.status_code == 403 and response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert response.headers["cache-control"] == "no-store" and calls == []
    assert "access-control-allow-origin" not in response.headers


def test_guarded_console_contract_is_retained_and_extra_action_input_rejected():
    with TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000)) as client:
        response = client.post("/api/console/investigation-work", json={"apply_rule": True},
                               headers={"Origin": "http://127.0.0.1:8878", "X-Aegis-Review": "local"})
    assert response.status_code == 422
    assert response.json() == {"detail": "INVESTIGATION_WORK_INPUT_INVALID"}


def test_public_kev_query_is_catalog_membership_not_an_asset_verdict():
    with TestClient(api.app) as client:
        response = client.get("/api/threats/vulnerabilities/CVE-2021-44228")
    assert response.status_code == 200
    value = response.json()
    assert value["origin"] == "EXTERNAL_PUBLISHED_REFERENCE" and value["catalog_membership"] == "IN_CATALOG"
    assert value["asset_applicability"] == value["incident_verdict"] == "NOT_EVALUATED"
    assert value["runtime_verified"] is False
    assert value["source"]["freshness"] == "PINNED_SNAPSHOT_NOT_LIVE"


@pytest.mark.parametrize("cve,status", [("not-a-cve", 422), ("CVE-2099-9999999", 200)])
def test_invalid_or_unlisted_kev_query_never_claims_safety(cve, status):
    with TestClient(api.app) as client:
        response = client.get(f"/api/threats/vulnerabilities/{cve}")
    assert response.status_code == status
    if status == 200:
        assert response.json()["catalog_membership"] == "NOT_LISTED_IN_THIS_SNAPSHOT"
        assert response.json()["asset_applicability"] == "NOT_EVALUATED"


def test_missing_kev_catalog_is_unavailable_without_network_or_empty_success(monkeypatch):
    monkeypatch.setattr(api, "_KEV_CATALOG", None)
    with TestClient(api.app) as client:
        response = client.get("/api/threats/vulnerabilities/CVE-2021-44228")
    assert response.status_code == 503 and response.json() == {"detail": "KEV_REFERENCE_UNAVAILABLE"}
