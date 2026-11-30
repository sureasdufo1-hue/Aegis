"""Synthetic transport/identity boundaries; no native attestation or inference."""
import pytest

from analyzer.ai.gateway import backend
from analyzer.ai.gateway.backend import GatewayBackendUnavailable, OwnedOllamaBackend
from analyzer.ai.providers.activation import MODEL
from analyzer.ai.providers.ollama_provider import OllamaProvider


def configured(monkeypatch, *, result=None, budget=1, change_identity=False):
    provider = OllamaProvider(model=MODEL)
    provider.remaining_generate_requests = lambda: budget
    calls, checks = [], []

    def identity(_provider):
        checks.append(True)
        return {"proof_sha256": "b" * 64 if change_identity and len(checks) > 1 else "a" * 64}

    def transport(path, *, payload, timeout):
        calls.append((path, payload, timeout))
        return {"model": MODEL, "done": True, "done_reason": "stop", "response": "합성 transport 응답"} if result is None else result

    monkeypatch.setattr(backend, "require_runtime_identity", identity)
    provider._request_json = transport
    return OwnedOllamaBackend(provider), calls


def test_only_fixed_model_loopback_transport_options_and_completed_result_are_used(monkeypatch):
    selected, calls = configured(monkeypatch)
    value = selected.generate("untrusted fixture data", trace_id="fixture")
    assert value.model_executed is True  # Fixture identity only; not a native evidence claim.
    assert len(calls) == 1 and calls[0][0] == "/api/generate"
    assert calls[0][1]["model"] == MODEL and calls[0][1]["options"]["num_ctx"] == 8192
    assert calls[0][1]["stream"] is False and calls[0][1]["prompt"] == "untrusted fixture data"
    assert calls[0][1]["keep_alive"] == 60
    assert calls[0][1]["options"]["num_predict"] == 1024
    assert "one to three short sentences" in calls[0][1]["system"]


@pytest.mark.parametrize("result", [{}, {"model": "not-approved", "done": True, "done_reason": "stop", "response": "x"},
    {"model": MODEL, "done": True, "done_reason": "length", "response": "x"},
    {"model": MODEL, "done": True, "done_reason": "stop", "response": ""}])
def test_wrong_model_incomplete_or_empty_completion_never_falls_back_or_reflects(result, monkeypatch):
    selected, calls = configured(monkeypatch, result=result)
    with pytest.raises(GatewayBackendUnavailable, match="^GATEWAY_BACKEND_UNAVAILABLE$"):
        selected.generate("fixture", trace_id="fixture")
    assert len(calls) == 1


def test_budget_zero_prevents_generation_and_epoch_change_rejects_completed_response(monkeypatch):
    selected, calls = configured(monkeypatch, budget=0)
    with pytest.raises(GatewayBackendUnavailable):
        selected.generate("fixture", trace_id="fixture")
    assert calls == []
    selected, calls = configured(monkeypatch, change_identity=True)
    with pytest.raises(GatewayBackendUnavailable):
        selected.generate("fixture", trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("seconds", [60, 180, 300])
def test_operator_residency_changes_only_keep_alive(monkeypatch, seconds):
    selected, calls = configured(monkeypatch)
    chosen = OwnedOllamaBackend(selected._provider, keep_alive_seconds=seconds)
    chosen.generate("fixture untrusted chat", trace_id="fixture")
    assert calls[0][1]["keep_alive"] == seconds
    assert calls[0][1]["model"] == MODEL
    assert calls[0][1]["options"] == {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024}


@pytest.mark.parametrize("seconds", [None, True, False, -1, 0, 59, 301, 180.0, "180"])
def test_unbounded_or_untyped_residency_cannot_enter_transport(monkeypatch, seconds):
    selected, calls = configured(monkeypatch)
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, keep_alive_seconds=seconds)
    assert calls == []
