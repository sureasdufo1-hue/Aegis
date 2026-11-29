"""Local store failures remain visible without enabling retired write routes."""
import pytest
from fastapi.testclient import TestClient

import dashboard.app as app_module
from analyzer.ai.approvals.dual_control import DualControlUnavailable
from analyzer.ai.approvals.repository import ApprovalRepositoryError


@pytest.mark.parametrize("attribute,route,error", [
    ("approval_repo", "/api/action-proposals/SYNTHETIC-ID", ApprovalRepositoryError),
    ("dual_control_manager", "/api/v1/approval/dual/status/SYNTHETIC-ID", DualControlUnavailable),
    ("dual_control_manager", "/api/v1/approval/dual/requests", DualControlUnavailable),
])
def test_unavailable_optional_approval_store_is_fixed_503_and_core_page_still_serves(monkeypatch, attribute, route, error):
    class UnavailableStore:
        def get(self, *_args, **_kwargs):
            raise error()

        def list_all(self, *_args, **_kwargs):
            raise error()

    monkeypatch.setattr(app_module, attribute, UnavailableStore())
    # No lifespan tasks, model, network adapter or operating store mutations.
    client = TestClient(app_module.app)
    response = client.get(route)
    assert response.status_code == 503
    assert response.json() == {"detail": "LOCAL_APPROVAL_STORE_UNAVAILABLE"}
    assert response.headers["cache-control"] == "no-store"
    assert client.get("/").status_code == 200


def test_approval_failure_does_not_hide_model_configuration_or_invent_zero_stats(monkeypatch):
    class UnavailableStore:
        def list_all(self):
            raise ApprovalRepositoryError()

    monkeypatch.setattr(app_module, "approval_repo", UnavailableStore())
    response = TestClient(app_module.app).get("/api/ai/health")
    assert response.status_code == 200
    data = response.json()
    assert data["configured"] is (app_module.orchestrator.provider is not None)
    assert data["approval_store_status"] == "UNAVAILABLE" and data["approval_stats"] is None
    assert data["ready"] is False and data["model_executed"] is False


@pytest.mark.parametrize("route", ["approve", "reject", "execute"])
def test_single_approval_http_writes_stay_disabled_before_store_access(monkeypatch, route):
    class NeverReadStore:
        def get(self, *_args):
            pytest.fail("RETIRED_WRITE_MUST_NOT_ACCESS_APPROVAL_STORE")

        def review_approval(self, **_kwargs):
            pytest.fail("RETIRED_WRITE_MUST_NOT_CREATE_LOCAL_REVIEW")

        def execute_approved(self, *_args):
            pytest.fail("RETIRED_WRITE_MUST_NOT_DISPATCH")

    monkeypatch.setattr(app_module, "approval_repo", NeverReadStore())
    response = TestClient(app_module.app).post("/api/action-proposals/SYNTHETIC-ID/" + route,
        json={"reviewer": "synthetic-untrusted-caller", "auto_execute": True})
    assert response.status_code == 403
    assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
