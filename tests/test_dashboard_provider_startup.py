"""SYNTHETIC provider configuration tests; no model, network or runtime claim."""

import importlib.util
import socket
import sys
import urllib.request
from copy import deepcopy
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from analyzer.ai.providers import activation
from analyzer.ai.providers.mock_provider import MockLLMProvider
from analyzer.ai.providers.ollama_provider import OllamaProvider

APP_SOURCE = Path(__file__).resolve().parents[1] / "dashboard" / "app.py"


@pytest.fixture
def load_dashboard(monkeypatch, tmp_path):
    """Load the real module with temporary stores and fail on any live probe."""
    monkeypatch.chdir(tmp_path)
    for name in ("LLM_PROVIDER", "LLM_BASE_URL", "LLM_MODEL", "LLM_TIMEOUT",
                 "LLM_ENABLE_FALLBACK", "LLM_EXECUTION_MODE"):
        monkeypatch.delenv(name, raising=False)
    calls = {"health": 0, "network": 0}

    def no_network(*_args, **_kwargs):
        calls["network"] += 1
        raise AssertionError("SYNTHETIC startup must not contact the network")

    def no_health(*_args, **_kwargs):
        calls["health"] += 1
        raise AssertionError("Import must not probe a model daemon")

    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    monkeypatch.setattr(OllamaProvider, "health_check", no_health)
    # Import/configuration must not attempt the real native/weight/API factory.
    monkeypatch.setattr(activation, "activate_locked_provider", no_network)

    def load(choice=None, **settings):
        if choice is not None:
            monkeypatch.setenv("LLM_PROVIDER", choice)
        for name, value in settings.items():
            monkeypatch.setenv(name, value)
        name = "dashboard._provider_startup_under_test"
        spec = importlib.util.spec_from_file_location(name, APP_SOURCE)
        module = importlib.util.module_from_spec(spec)
        monkeypatch.setitem(sys.modules, name, module)
        spec.loader.exec_module(module)
        assert module.approval_repo.storage_path == Path("logs/approvals_store.json")
        assert module.approval_repo.storage_path.resolve().is_relative_to(tmp_path)
        assert not module.approval_repo.storage_path.exists()
        return module

    yield load, calls
    assert calls["network"] == 0


@pytest.mark.parametrize("choice", [None, "", "unknown", "auto", "qwen3.5:4b", "disabled"])
def test_default_and_unknown_leave_provider_unconfigured_without_probe(load_dashboard, choice):
    load, calls = load_dashboard
    module = load(choice)
    assert module.initial_provider is None
    assert module.orchestrator.provider is None
    data = TestClient(module.app).get("/api/ai/health").json()
    assert data["status"] == "not_configured" and data["configured"] is False
    assert data["ready"] is False
    assert data["provider"] is None and data["provider_model"] is None
    assert data["model_executed"] is False and data["runtime_status"] == "NOT VERIFIED"
    assert data["automatic_actions_enabled"] is False
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("choice", ["mock", "MOCK"])
def test_explicit_mock_is_labelled_as_a_synthetic_fixture_only(load_dashboard, choice):
    load, calls = load_dashboard
    module = load(choice)
    assert isinstance(module.initial_provider, MockLLMProvider)
    assert module.orchestrator.provider is module.initial_provider
    data = TestClient(module.app).get("/api/ai/health").json()
    assert data["status"] == "configured" and data["configured"] is True
    assert data["ready"] is False and data["is_mock_provider"] is True
    assert "합성" in data["provider_status_label"]
    assert data["model_executed"] is False and data["runtime_status"] == "NOT VERIFIED"
    assert calls == {"health": 0, "network": 0}


def test_default_does_not_parse_unselected_live_settings(load_dashboard):
    load, calls = load_dashboard
    module = load(LLM_TIMEOUT="not-a-number", LLM_BASE_URL="http://127.0.0.1:1")
    assert module.initial_provider is None
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("choice", ["ollama", "live", "REAL"])
def test_explicit_live_configuration_requires_a_model_and_never_falls_back(load_dashboard, choice):
    load, calls = load_dashboard
    module = load(choice, LLM_BASE_URL="http://127.0.0.1:11434", LLM_MODEL="SYNTHETIC-selected-model",
                  LLM_TIMEOUT="12.5", LLM_ENABLE_FALLBACK="true")
    provider = module.initial_provider
    assert isinstance(provider, OllamaProvider)
    assert module.orchestrator.provider is provider
    assert (provider.endpoint, provider.model, provider.timeout, provider.enable_fallback) == (
        "http://127.0.0.1:11434", "SYNTHETIC-selected-model", 12.5, False,
    )
    data = TestClient(module.app).get("/api/ai/health").json()
    assert data["status"] == "configured" and data["configured"] is True
    assert data["ready"] is False and data["runtime_status"] == "NOT VERIFIED"
    assert data["model_executed"] is False
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("choice", ["ollama", "live", "real"])
def test_live_import_without_explicit_model_stays_unconfigured(load_dashboard, choice):
    load, calls = load_dashboard
    module = load(choice)
    assert module.initial_provider is None and module.orchestrator.provider is None
    assert calls == {"health": 0, "network": 0}


def test_invalid_live_configuration_keeps_core_import_available(load_dashboard):
    load, calls = load_dashboard
    module = load("ollama", LLM_MODEL="SYNTHETIC-model", LLM_TIMEOUT="not-a-number")
    assert module.orchestrator.provider is None
    assert TestClient(module.app).get("/api/ai/health").json()["status"] == "not_configured"
    assert calls == {"health": 0, "network": 0}


def assert_retired_selection_preserves_state(module, payload):
    """The retired HTTP boundary must run before provider/body/cache handlers."""
    selected, initial = module.orchestrator.provider, module.initial_provider
    names = ("incident_ai_analyses", "incident_ai_sources", "case_ai_drafts", "case_ai_bindings")
    caches = {name: getattr(module, name) for name in names}
    for name, cache in caches.items():
        cache.setdefault("SYNTHETIC-retained-case", {"fixture": name, "sha256": "a" * 64})
    before = deepcopy(caches)
    response = TestClient(module.app).post("/api/ai/provider/select", json=payload)
    assert response.status_code == 403
    assert response.json() == {"detail": "LEGACY_WRITE_ENDPOINT_DISABLED"}
    assert response.headers["cache-control"] == "no-store"
    assert module.orchestrator.provider is selected and module.initial_provider is initial
    for name, original in caches.items():
        assert getattr(module, name) is original and original == before[name]
    return response


@pytest.mark.parametrize("choice", ["ollama", "live", "real"])
def test_retired_api_live_selection_cannot_activate_even_an_explicit_fake_provider(load_dashboard, monkeypatch, choice):
    load, calls = load_dashboard
    module = load()
    probes = []

    def fake_activation(*, model, timeout_seconds):
        provider = OllamaProvider(model=model, timeout_seconds=timeout_seconds, enable_fallback=False)
        probes.append((provider.model, provider.timeout, provider.enable_fallback))
        return provider

    monkeypatch.setattr(module, "activate_locked_provider", fake_activation)
    assert_retired_selection_preserves_state(module, {
        "provider": choice, "model": "SYNTHETIC-selected-model", "timeout_seconds": 9.25,
    })
    assert module.orchestrator.provider is None and probes == []
    assert calls == {"health": 0, "network": 0}


def test_retired_api_rejects_before_a_failing_activation_and_preserves_selected_provider(load_dashboard, monkeypatch):
    load, calls = load_dashboard
    module = load("mock")
    selected = module.orchestrator.provider
    module.incident_ai_analyses["SYNTHETIC-case"] = {"summary": "old fixture draft"}
    module.incident_ai_sources["SYNTHETIC-case"] = (id(selected), "a" * 64)
    probes = []

    def fake_activation(*, model, timeout_seconds):
        probes.append(model)
        raise module.RuntimeActivationUnavailable("SYNTHETIC_ACTIVATION_DENIED")

    monkeypatch.setattr(module, "activate_locked_provider", fake_activation)
    assert_retired_selection_preserves_state(module, {
        "provider_type": "real", "model_name": "SYNTHETIC-unavailable-model",
    })
    assert module.orchestrator.provider is selected
    assert "SYNTHETIC-case" in module.incident_ai_analyses
    assert probes == []
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("payload", [
    {}, {"provider": "unknown"}, {"provider": "auto"},
    {"provider_type": "qwen3.5:4b", "model_name": "SYNTHETIC-unselected"},
    {"provider_type": "llama-synthetic-model", "model_name": "SYNTHETIC-unselected"},
])
def test_retired_api_unknown_or_model_as_provider_is_denied_before_selection_parsing(load_dashboard, payload):
    load, calls = load_dashboard
    module = load()
    assert_retired_selection_preserves_state(module, payload)
    assert module.orchestrator.provider is None
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("model", [None, "", "   "])
def test_retired_api_live_provider_without_model_is_denied_without_probe(load_dashboard, model):
    load, calls = load_dashboard
    module = load()
    assert_retired_selection_preserves_state(module, {"provider": "ollama", "model": model})
    assert module.orchestrator.provider is None
    assert calls == {"health": 0, "network": 0}


@pytest.mark.parametrize("selection", ["mock", "disabled"])
def test_retired_api_fixture_or_disabled_selection_cannot_clear_caches_or_replace_provider(load_dashboard, selection):
    load, calls = load_dashboard
    module = load("mock")
    module.incident_ai_analyses["SYNTHETIC-case"] = {"summary": "old fixture draft"}
    module.incident_ai_sources["SYNTHETIC-case"] = (id(module.orchestrator.provider), "a" * 64)
    selected = module.orchestrator.provider
    assert_retired_selection_preserves_state(module, {"provider": selection})
    assert module.orchestrator.provider is selected and isinstance(selected, MockLLMProvider)
    assert calls == {"health": 0, "network": 0}
