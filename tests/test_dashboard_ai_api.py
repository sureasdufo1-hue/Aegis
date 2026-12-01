"""SYNTHETIC legacy handler units and default-denied HTTP writes.

Direct unit calls preserve the retired handler's analysis-only invariants;
they do not enable its production HTTP route or start a live provider.
"""

import json
import socket
import urllib.request
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from starlette.responses import JSONResponse

import dashboard.app as api
from analyzer.ai.actions.executor import ActionExecutor
from analyzer.ai.approvals.repository import ApprovalRepository
from analyzer.ai.orchestrator import AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.providers.mock_provider import MockLLMProvider
from analyzer.ai.providers.ollama_provider import OllamaProvider
from analyzer.ai.schemas.actions import (
    ActionType,
    ApprovalStatus,
    Direction,
    ExecutionMode,
    PolicyValidationResult,
    PolicyVerdict,
    ProposedAction,
)
from analyzer.ai.schemas.analysis import AIIncidentAnalysis
from analyzer.detection.correlation_engine import Incident
from analyzer.models import DataProvenance, EngineType, NormalizedAlert, Severity


class NoExternalTools:
    def __init__(self):
        self.calls = 0

    def list_tools(self):
        return []

    def execute_tool(self, *_args, **_kwargs):
        self.calls += 1
        raise AssertionError("Analysis-only API must not invoke tools")


class NoKnowledge:
    store = SimpleNamespace(chunks=[])

    def retrieve_for_incident(self, **_kwargs):
        return "No admitted SYNTHETIC fixture knowledge.", []


class SyntheticProvider:
    provider_name = "synthetic-api-fixture"
    model_name = "synthetic-api-fixture"

    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def analyze_incident(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise RuntimeError("PRIVATE_PROVIDER_ERROR_MUST_NOT_APPEAR")
        return ProviderResponse(
            analysis=AIIncidentAnalysis(
                incident_id=kwargs["incident_id"], summary="SYNTHETIC analysis-only fixture draft.",
                observed_facts=["A supplied SYNTHETIC fixture alert exists."],
                evidence_refs=["SYNTHETIC-alert-1"], risk_assessment=None,
                recommended_actions=["BLOCK_IP 10.77.20.20", "ISOLATE_HOST 10.77.30.20"],
            ),
            model_name=self.model_name,
        )


@pytest.fixture(autouse=True)
def isolated_api(monkeypatch, tmp_path):
    repo = ApprovalRepository(tmp_path / "approvals.json")
    tools = NoExternalTools()
    orchestrator = AIOrchestrator(provider=None, retriever=NoKnowledge(),
                                  tool_registry=tools, approval_repo=repo)
    monkeypatch.setattr(api, "approval_repo", repo)
    monkeypatch.setattr(api, "orchestrator", orchestrator)
    monkeypatch.setattr(api, "action_executor", ActionExecutor(mode=ExecutionMode.DRY_RUN))
    monkeypatch.setattr(api, "incident_ai_analyses", {})
    monkeypatch.setattr(api, "incident_ai_sources", {})
    monkeypatch.setattr(api, "get_current_incidents", lambda **_kwargs: [])

    def forbidden(*_args, **_kwargs):
        raise AssertionError("SYNTHETIC API tests must not contact a model or network")

    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden)
    monkeypatch.setattr(OllamaProvider, "health_check", forbidden)
    monkeypatch.setattr(OllamaProvider, "analyze_incident", forbidden)
    monkeypatch.setattr(MockLLMProvider, "analyze_incident", forbidden)
    monkeypatch.setattr(api, "activate_locked_provider", forbidden)
    assert repo.storage_path.resolve().is_relative_to(tmp_path)
    return SimpleNamespace(repo=repo, tools=tools, orchestrator=orchestrator)


@pytest.fixture
def client(isolated_api):
    # No lifespan: no broadcaster, private log read or model probe is started.
    return TestClient(api.app)


def synthetic_incident(monkeypatch):
    alert = NormalizedAlert(
        id="SYNTHETIC-alert-1", timestamp=datetime(2026, 11, 26, tzinfo=UTC),
        engine=EngineType.SURICATA, data_provenance=DataProvenance.SYNTHETIC,
        signature="SYNTHETIC harmless fixture", sid=9010001, rev=3,
        src_ip="10.77.20.20", dst_ip="10.77.30.20", severity=Severity.INFO,
        raw_data={"synthetic": True, "private_note": "PRIVATE_RAW_EVENT_MUST_NOT_APPEAR"},
    )
    incident = Incident(
        incident_id="INC-10.77.20.20-SYNTHETIC-A", src_ip=alert.src_ip,
        target_ips=[alert.dst_ip], attack_stages=[], alerts=[alert],
        start_time=alert.timestamp, last_seen=alert.timestamp,
        highest_severity=Severity.INFO, verdict="UNRESOLVED",
    )
    monkeypatch.setattr(api, "get_current_incidents", lambda **_kwargs: [incident])
    return incident


def handler_result(value):
    """Adapt a direct handler result for legacy unit assertions, without HTTP."""
    payload = json.loads(value.body) if isinstance(value, JSONResponse) else value
    return SimpleNamespace(status_code=getattr(value, "status_code", 200),
                           json=lambda: payload, text=json.dumps(payload))


def provider_selection_unit(payload):
    return handler_result(api.select_ai_provider(api.ProviderSelectRequest(**payload)))


def analysis_unit(incident_id):
    return handler_result(api.ai_investigate_incident(incident_id))


def test_ai_health_is_nullable_unconfigured_and_does_not_claim_runtime_ready(client, isolated_api):
    response = client.get("/api/ai/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "not_configured" and data["configured"] is False
    assert data["ready"] is False and data["runtime_status"] == "NOT VERIFIED"
    assert data["provider"] is None and data["provider_model"] is None
    assert data["model_executed"] is False and data["automatic_actions_enabled"] is False
    assert data["tools_available"] == 0 and data["tools"] == []
    assert data["rag_documents_loaded"] == 0 and data["rag_chunks_loaded"] == 0
    assert data["approval_stats"]["total"] == 0
    assert not isolated_api.repo.storage_path.exists()


def test_ai_provider_selection_uses_only_fake_activation_and_explicit_choices(client, isolated_api, monkeypatch):
    probes = []

    def fake_activation(*, model, timeout_seconds):
        probes.append((model, timeout_seconds))
        if model != "SYNTHETIC-available-model":
            raise api.RuntimeActivationUnavailable("SYNTHETIC_ACTIVATION_DENIED")
        return OllamaProvider(model=model, timeout_seconds=timeout_seconds, enable_fallback=False)

    monkeypatch.setattr(api, "activate_locked_provider", fake_activation)
    mock = provider_selection_unit({"provider": "mock"})
    assert mock.status_code == 200 and mock.json()["is_mock_provider"] is True
    response = provider_selection_unit({
        "provider": "ollama", "model": "SYNTHETIC-available-model",
    })
    assert response.status_code == 200 and response.json()["model_executed"] is False
    selected = isolated_api.orchestrator.provider
    failed = provider_selection_unit({
        "provider": "ollama", "model": "SYNTHETIC-unavailable-model",
    })
    assert failed.status_code == 503
    assert isolated_api.orchestrator.provider is selected
    assert probes == [("SYNTHETIC-available-model", 180.0), ("SYNTHETIC-unavailable-model", 180.0)]
    disabled = provider_selection_unit({"provider": "disabled"})
    assert disabled.status_code == 200 and disabled.json()["provider"] is None
    assert not isolated_api.repo.storage_path.exists()


def test_ai_protected_assets_endpoint(client):
    response = client.get("/api/ai/protected-assets")
    assert response.status_code == 200
    data = response.json()
    assert "10.77.10.1" in data["protected_ips"]
    assert any("10.77.10.0/24" in net for net in data["protected_networks"])


def test_ai_investigate_nonexistent_incident(client):
    response = analysis_unit("NONEXISTENT-999")
    assert response.status_code == 404
    assert "not found" in response.json()["error"]


def test_ai_get_analysis_not_found(client):
    response = client.get("/api/incidents/UNKNOWN-INC-001/ai-analysis")
    assert response.status_code == 404
    assert "No AI analysis found" in response.json()["error"]


def test_unconfigured_analysis_is_blocked_without_result_cache_approval_or_tool(client, isolated_api, monkeypatch):
    incident = synthetic_incident(monkeypatch)
    api.incident_ai_analyses[incident.incident_id] = {"summary": "stale fixture"}
    api.incident_ai_sources[incident.incident_id] = (0, "a" * 64)
    response = analysis_unit(incident.incident_id)
    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "BLOCKED" and data["error"] == "AI_PROVIDER_NOT_CONFIGURED"
    assert data["model_result_available"] is False and data["approval_requests"] == []
    assert "analysis" not in data and api.incident_ai_analyses == {} and api.incident_ai_sources == {}
    assert isolated_api.tools.calls == 0 and isolated_api.repo.list_all() == []
    assert not isolated_api.repo.storage_path.exists()


def test_ai_incident_lookup_requires_exact_id_not_an_ip_prefix(client, isolated_api, monkeypatch):
    synthetic_incident(monkeypatch)
    provider = SyntheticProvider()
    isolated_api.orchestrator.provider = provider
    response = analysis_unit("INC-10.77.20.20-SYNTHETIC-OTHER")
    assert response.status_code == 404 and provider.calls == []
    assert api.incident_ai_analyses == {} and isolated_api.tools.calls == 0
    assert not isolated_api.repo.storage_path.exists()


def test_explicit_provider_returns_draft_and_never_creates_actions_or_approvals(client, isolated_api, monkeypatch):
    incident = synthetic_incident(monkeypatch)
    provider = SyntheticProvider()
    isolated_api.orchestrator.provider = provider

    def no_action(*_args, **_kwargs):
        raise AssertionError("AI drafts must not create approvals or execute actions")

    monkeypatch.setattr(isolated_api.repo, "create_approval_request", no_action)
    monkeypatch.setattr(api.action_executor, "execute_approved_action", no_action)
    response = analysis_unit(incident.incident_id)
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "draft" and data["analysis_scope"] == "ANALYSIS_ONLY"
    assert data["approval_requests"] == [] and data["analysis"]["recommended_actions"] == []
    assert data["analysis"]["risk_assessment"] is None
    assert data["analysis"]["model_info"]["runtime_gate_verified"] is False
    assert data["analysis"]["model_info"]["review_status"] == "NOT_REVIEWED"
    assert client.get(f"/api/incidents/{incident.incident_id}/ai-analysis").json() == data["analysis"]
    assert len(provider.calls) == 1 and isolated_api.tools.calls == 0
    assert "PRIVATE_RAW_EVENT_MUST_NOT_APPEAR" not in str(provider.calls) + response.text
    assert not isolated_api.repo.storage_path.exists()


@pytest.mark.parametrize("change", ["provider", "input", "missing_incident"])
def test_cached_draft_is_invalidated_by_provider_or_incident_changes(client, isolated_api, monkeypatch, change):
    incident = synthetic_incident(monkeypatch)
    provider = SyntheticProvider()
    isolated_api.orchestrator.provider = provider
    assert analysis_unit(incident.incident_id).status_code == 200
    if change == "provider":
        isolated_api.orchestrator.provider = SyntheticProvider()
    elif change == "input":
        incident.alerts[0].signature = "SYNTHETIC changed source label"
    else:
        monkeypatch.setattr(api, "get_current_incidents", lambda **_kwargs: [])
    assert client.get(f"/api/incidents/{incident.incident_id}/ai-analysis").status_code == 404
    assert api.incident_ai_analyses == {} and api.incident_ai_sources == {}
    assert len(provider.calls) == 1 and not isolated_api.repo.storage_path.exists()


def test_provider_failure_returns_no_result_and_does_not_disclose_raw_error(client, isolated_api, monkeypatch):
    incident = synthetic_incident(monkeypatch)
    provider = SyntheticProvider(fail=True)
    isolated_api.orchestrator.provider = provider
    response = analysis_unit(incident.incident_id)
    assert response.status_code == 503
    assert response.json()["status"] == "BLOCKED" and response.json()["approval_requests"] == []
    assert response.json()["model_result_available"] is False
    assert "PRIVATE_PROVIDER_ERROR_MUST_NOT_APPEAR" not in response.text
    assert api.incident_ai_analyses == {} and api.incident_ai_sources == {}
    assert isolated_api.tools.calls == 0 and not isolated_api.repo.storage_path.exists()


@pytest.mark.parametrize("change", ["provider", "input"])
def test_analysis_changed_during_dispatch_is_discarded_before_cache(client, isolated_api, monkeypatch, change):
    incident = synthetic_incident(monkeypatch)

    class RacingSyntheticProvider(SyntheticProvider):
        def analyze_incident(self, **kwargs):
            # A bounded in-memory interleaving, not a model/thread/network run.
            old_response = super().analyze_incident(**kwargs)
            if change == "provider":
                isolated_api.orchestrator.provider = SyntheticProvider()
            else:
                incident.alerts[0].signature = "SYNTHETIC source changed during analysis"
            return old_response

    provider = RacingSyntheticProvider()
    isolated_api.orchestrator.provider = provider
    response = analysis_unit(incident.incident_id)
    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "BLOCKED" and data["error"] == "AI_INPUT_OR_PROVIDER_CHANGED"
    assert data["model_result_available"] is False and data["approval_requests"] == []
    assert "analysis" not in data
    assert api.incident_ai_analyses == {} and api.incident_ai_sources == {}
    assert client.get(f"/api/incidents/{incident.incident_id}/ai-analysis").status_code == 404
    assert len(provider.calls) == 1 and isolated_api.tools.calls == 0
    assert isolated_api.repo.list_all() == [] and not isolated_api.repo.storage_path.exists()


def test_action_proposals_list_and_lifecycle(client, isolated_api):
    approval_repo = isolated_api.repo
    # 1. Create a valid proposal in approval repository
    prop = ProposedAction(
        proposal_id="PROP-TEST-01",
        incident_id="INC-TEST-001",
        action_type=ActionType.BLOCK_IP,
        target="10.77.20.99",
        direction=Direction.INBOUND,
        rule_syntax_preview="nft add element inet filter blacklist { 10.77.20.99 }",
        rationale="Simulated test attack",
    )
    pol_res = PolicyValidationResult(
        target="10.77.20.99",
        is_valid=True,
        verdict=PolicyVerdict.ALLOWED,
        violations=[],
    )
    rec = approval_repo.create_approval_request(
        incident_id="INC-TEST-001",
        proposed_action=prop,
        policy_result=pol_res,
    )
    approval_id = rec.approval_id

    # 2. Query list of proposals
    list_resp = client.get("/api/action-proposals")
    assert list_resp.status_code == 200
    proposals = list_resp.json()
    assert any(p["approval_id"] == approval_id for p in proposals)

    # 3. Query single proposal
    get_resp = client.get(f"/api/action-proposals/{approval_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["approval_id"] == approval_id

    # 4. HTTP cannot approve or auto-execute even an isolated valid proposal.
    app_resp = client.post(
        f"/api/action-proposals/{approval_id}/approve",
        json={"reviewer": "test-analyst", "notes": "Approved for lab test", "auto_execute": True}
    )
    assert app_resp.status_code == 403
    assert app_resp.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert approval_repo.get(approval_id).status == ApprovalStatus.PENDING


def test_action_proposal_rejection(client, isolated_api):
    approval_repo = isolated_api.repo
    prop = ProposedAction(
        proposal_id="PROP-TEST-REJECT",
        incident_id="INC-TEST-002",
        action_type=ActionType.BLOCK_IP,
        target="10.77.20.88",
        direction=Direction.INBOUND,
        rule_syntax_preview="nft add element inet filter blacklist { 10.77.20.88 }",
        rationale="Simulated test for rejection",
    )
    pol_res = PolicyValidationResult(
        target="10.77.20.88",
        is_valid=True,
        verdict=PolicyVerdict.ALLOWED,
        violations=[],
    )
    rec = approval_repo.create_approval_request(
        incident_id="INC-TEST-002",
        proposed_action=prop,
        policy_result=pol_res,
    )
    approval_id = rec.approval_id

    rej_resp = client.post(
        f"/api/action-proposals/{approval_id}/reject",
        json={"reviewer": "test-analyst", "notes": "False positive suspected"}
    )
    assert rej_resp.status_code == 403
    assert rej_resp.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert approval_repo.get(approval_id).status == ApprovalStatus.PENDING


def test_action_proposal_cannot_approve_policy_violation(client, isolated_api):
    approval_repo = isolated_api.repo
    # Target is protected Gateway 10.77.10.1
    prop = ProposedAction(
        proposal_id="PROP-TEST-PROTECTED",
        incident_id="INC-TEST-003",
        action_type=ActionType.BLOCK_IP,
        target="10.77.10.1",
        direction=Direction.INBOUND,
        rule_syntax_preview="nft add element inet filter blacklist { 10.77.10.1 }",
        rationale="Dangerous proposal to block Gateway",
    )
    pol_res = PolicyValidationResult(
        target="10.77.10.1",
        is_valid=False,
        verdict=PolicyVerdict.DENIED_PROTECTED_ASSET,
        violations=["Explicitly protected gateway: 10.77.10.1"],
    )
    rec = approval_repo.create_approval_request(
        incident_id="INC-TEST-003",
        proposed_action=prop,
        policy_result=pol_res,
    )
    approval_id = rec.approval_id

    # Attempt to approve
    app_resp = client.post(
        f"/api/action-proposals/{approval_id}/approve",
        json={"reviewer": "malicious-actor", "notes": "Try bypass policy", "auto_execute": True}
    )
    assert app_resp.status_code == 403
    assert app_resp.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert approval_repo.get(approval_id).status == ApprovalStatus.PENDING


@pytest.mark.parametrize("path", ["/api/ai/provider/select", "/api/incidents/fixture/ai-investigate"])
def test_legacy_model_http_writes_are_disabled_without_activation_or_cache_change(client, isolated_api, path):
    response = client.post(path, json={"provider": "ollama", "model": "SYNTHETIC-fixture"})
    assert response.status_code == 403
    assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert isolated_api.orchestrator.provider is None
    assert api.incident_ai_analyses == api.incident_ai_sources == {}
    assert isolated_api.tools.calls == 0 and not isolated_api.repo.storage_path.exists()
