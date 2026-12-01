"""SYNTHETIC HTTP fixtures only: no daemon, socket probe or inference."""
import io
import json
import socket
import urllib.error
from email.message import Message

import pytest

from analyzer.ai.providers.ollama_provider import ENDPOINT, MAX_RESPONSE_BYTES, OllamaProvider
from analyzer.ai.schemas.analysis import AnalysisStatus

MODEL = "explicit-fixture-model:v1"
INCIDENT = "SYNTHETIC-INC-1"
REAL_IDENTITY_CHECK = OllamaProvider.verified_identity_metadata


class FakeHTTP(io.BytesIO):
    def __init__(self, raw, *, path="/api/generate", status=200, headers=None, url=None):
        super().__init__(raw)
        self.status = status
        self.url = url or ENDPOINT + path
        self.headers = Message()
        for key, value in (headers or {"Content-Type": "application/json"}).items():
            self.headers[key] = value

    def geturl(self):
        return self.url


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("These tests must not open a real socket")
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.delenv("LLM_MODEL", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_TIMEOUT", raising=False)
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", lambda _self: {
        "proof_sha256": "a" * 64, "activation_scope": "SYNTHETIC_TEST_ONLY_NOT_RUNTIME_PROOF",
        "model_identity_verified": False,
    })


def install_http(monkeypatch, raw, **kwargs):
    calls = []

    class FakeOpener:
        def open(self, request, *, timeout):
            calls.append({"request": request, "timeout": timeout})
            return FakeHTTP(raw, **kwargs)

    def build(*handlers):
        calls.append({"handlers": handlers})
        return FakeOpener()

    monkeypatch.setattr("urllib.request.build_opener", build)
    return calls


def response_bytes(analysis=None, **outer):
    if analysis is None:
        analysis = {"incident_id": INCIDENT}
    return json.dumps({"model": MODEL, "done": True, "done_reason": "stop", "response": json.dumps(analysis), **outer}).encode()


def analyze(provider):
    return provider.analyze_incident(INCIDENT, "SYNTHETIC system", "SYNTHETIC user", "{}", "[]")


def rejected(provider):
    with pytest.raises(RuntimeError, match="^OLLAMA_ANALYSIS_REJECTED_NO_FALLBACK$"):
        analyze(provider)


def test_explicit_model_is_required_without_probing_or_selecting_a_version(monkeypatch):
    with pytest.raises(ValueError, match="EXPLICIT_OLLAMA_MODEL_REQUIRED"):
        OllamaProvider()
    monkeypatch.setenv("LLM_MODEL", MODEL)
    assert OllamaProvider().model_name == MODEL
    assert OllamaProvider(model="different-explicit-model:tag").model_name == "different-explicit-model:tag"


@pytest.mark.parametrize("endpoint", ["http://localhost:11434", "https://127.0.0.1:11434", "http://127.0.0.1:59999",
                                        "http://example.invalid", "http://127.0.0.1:11434/api"])
def test_endpoint_cannot_move_evidence_outside_fixed_loopback(endpoint):
    with pytest.raises(ValueError, match="EXACT_LOCAL_OLLAMA_ENDPOINT_REQUIRED"):
        OllamaProvider(endpoint=endpoint, model=MODEL)


@pytest.mark.parametrize("timeout", [True, 0, -1, float("inf"), 301])
def test_timeout_is_bounded(timeout):
    with pytest.raises(ValueError, match="BOUNDED_OLLAMA_TIMEOUT_REQUIRED"):
        OllamaProvider(model=MODEL, timeout_seconds=timeout)


def test_health_uses_exact_explicit_model_and_proxy_free_request(monkeypatch):
    calls = install_http(monkeypatch, json.dumps({"models": [{"name": MODEL}]}).encode(), path="/api/tags")
    assert OllamaProvider(model=MODEL).health_check() is True
    assert calls[0]["handlers"][0].proxies == {}
    assert calls[1]["request"].full_url == ENDPOINT + "/api/tags"
    assert calls[1]["request"].get_method() == "GET"
    install_http(monkeypatch, json.dumps({"models": [{"name": MODEL + "-other"}]}).encode(), path="/api/tags")
    assert OllamaProvider(model=MODEL).health_check() is False


def test_minimal_response_stays_pending_unknown_and_has_only_observed_execution_metadata(monkeypatch):
    calls = install_http(monkeypatch, response_bytes())
    result = analyze(OllamaProvider(model=MODEL))
    analysis = result.analysis
    assert analysis.incident_id == INCIDENT and analysis.analysis_status == AnalysisStatus.PENDING
    assert analysis.summary is analysis.risk_assessment is None
    assert analysis.attack_mapping == analysis.knowledge_refs == analysis.recommended_actions == []
    assert result.tokens_used is None
    assert analysis.model_info["tokens_used"] is analysis.model_info["prompt_tokens"] is None
    assert analysis.model_info["model_executed"] is True and analysis.model_info["is_mock"] is False
    assert analysis.model_info["runtime_identity"]["activation_scope"] == "SYNTHETIC_TEST_ONLY_NOT_RUNTIME_PROOF"
    assert analysis.model_info["fallback_used"] is False
    assert result.latency_ms >= 0
    payload = json.loads(calls[1]["request"].data)
    assert payload["model"] == MODEL and payload["stream"] is False
    assert isinstance(payload["format"], dict)
    assert payload["format"]["properties"]["recommended_actions"]["maxItems"] == 0
    assert payload["format"]["properties"]["observed_facts"]["maxItems"] == 2
    assert payload["format"]["properties"]["knowledge_refs"]["maxItems"] == 1
    assert not {"model_info", "generated_at"}.intersection(payload["format"]["properties"])
    assert payload["keep_alive"] == 0


@pytest.mark.parametrize("analysis", [
    {"incident_id": "OTHER"}, {"incident_id": INCIDENT, "model_info": {"model_executed": True}},
    {"incident_id": INCIDENT, "generated_at": "2026-11-26T00:00:00Z"},
    {"incident_id": INCIDENT, "unknown_field": "ignored?"},
    {"incident_id": INCIDENT, "attack_mapping": ["T1190"]},
    {"incident_id": INCIDENT, "knowledge_refs": ["fabricated-citation"]},
    {"incident_id": INCIDENT, "risk_assessment": {"level": "very urgent"}},
    {"incident_id": INCIDENT, "observed_facts": "wrong shape"},
])
def test_rejects_mismatched_identity_spoofed_metadata_or_invalid_schema(monkeypatch, analysis):
    install_http(monkeypatch, response_bytes(analysis))
    rejected(OllamaProvider(model=MODEL))


@pytest.mark.parametrize("outer", [{"done": False}, {"model": "other-model:v1"}, {"response": None},
                                    {"eval_count": True}, {"eval_count": "10"}, {"eval_count": -1},
                                    {"done_reason": "length"}, {"done_reason": None}])
def test_rejects_incomplete_wrong_model_or_invented_counter_types(monkeypatch, outer):
    install_http(monkeypatch, response_bytes(**outer))
    rejected(OllamaProvider(model=MODEL))


def test_records_actual_response_counters_without_adding_defaults(monkeypatch):
    install_http(monkeypatch, response_bytes(eval_count=12, prompt_eval_count=34, eval_duration=5000000))
    result = analyze(OllamaProvider(model=MODEL))
    assert result.tokens_used == 12
    assert result.analysis.model_info["prompt_tokens"] == 34
    assert result.analysis.model_info["eval_duration_ms"] == 5.0
    assert result.analysis.model_info["prompt_eval_duration_ms"] is None


@pytest.mark.parametrize("raw", [b'{"models":[],"models":[]}', b'{"models":NaN}', b'\xff', b'[]'])
def test_bad_health_json_is_unavailable_not_mock(monkeypatch, raw):
    install_http(monkeypatch, raw, path="/api/tags")
    assert OllamaProvider(model=MODEL, enable_fallback=True).health_check() is False


@pytest.mark.parametrize("text", [
    '{"incident_id":"SYNTHETIC-INC-1","incident_id":"OTHER"}',
    '{"incident_id":"SYNTHETIC-INC-1","risk_assessment":{"data_loss_risk":NaN}}',
    '```json\n{"incident_id":"SYNTHETIC-INC-1"}\n```',
])
def test_duplicate_nonfinite_or_markdown_model_json_is_rejected(monkeypatch, text):
    install_http(monkeypatch, response_bytes(response=text))
    rejected(OllamaProvider(model=MODEL))


@pytest.mark.parametrize("kwargs", [
    {"status": 500}, {"url": "http://example.invalid/api/generate"},
    {"headers": {"Content-Type": "text/html"}},
    {"headers": {"Content-Type": "application/json", "Content-Encoding": "gzip"}},
    {"headers": {"Content-Type": "application/json", "Content-Length": "1"}},
    {"headers": {"Content-Type": "application/json", "Content-Length": str(MAX_RESPONSE_BYTES + 1)}},
])
def test_http_target_encoding_and_length_are_bounded(monkeypatch, kwargs):
    install_http(monkeypatch, response_bytes(), **kwargs)
    rejected(OllamaProvider(model=MODEL))


def test_actual_response_body_is_bounded_even_without_length_header(monkeypatch):
    install_http(monkeypatch, b"x" * (MAX_RESPONSE_BYTES + 1))
    rejected(OllamaProvider(model=MODEL))


def test_fallback_request_never_returns_mock_or_reflects_private_error(monkeypatch, caplog):
    class FailedOpener:
        def open(self, *_args, **_kwargs):
            raise urllib.error.URLError("PRIVATE_FAILURE_DETAILS")
    monkeypatch.setattr("urllib.request.build_opener", lambda *_handlers: FailedOpener())
    provider = OllamaProvider(model=MODEL, enable_fallback=True)
    assert provider.enable_fallback is False and provider.fallback_requested is True
    rejected(provider)
    assert "PRIVATE_FAILURE_DETAILS" not in caplog.text


def test_direct_provider_without_activation_never_dispatches(monkeypatch):
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", REAL_IDENTITY_CHECK)
    calls = install_http(monkeypatch, response_bytes())
    with pytest.raises(RuntimeError) as caught:
        analyze(OllamaProvider(model=MODEL))
    assert calls == []
    assert caught.value.failure_metadata["model_executed"] is False
    assert caught.value.failure_metadata["generate_request_dispatched"] is False


def test_dispatched_timeout_preserves_unknown_execution_and_postchecks(monkeypatch):
    calls = []
    def check(_provider):
        calls.append("identity")
        return {"proof_sha256": "a" * 64}
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", check)
    def fail(*_args, **_kwargs):
        raise TimeoutError("private-text")
    monkeypatch.setattr(OllamaProvider, "_request_json", fail)
    with pytest.raises(RuntimeError) as caught:
        analyze(OllamaProvider(model=MODEL))
    assert caught.value.failure_metadata["model_executed"] is None
    assert caught.value.failure_metadata["generate_request_dispatched"] is True
    assert caught.value.failure_metadata["post_request_identity_rechecked"] is True
    assert calls == ["identity", "identity"]


def test_runtime_epoch_change_discards_response_and_activation(monkeypatch):
    epochs = iter([{"proof_sha256": "a" * 64}, {"proof_sha256": "b" * 64}])
    monkeypatch.setattr(OllamaProvider, "verified_identity_metadata", lambda _provider: next(epochs))
    install_http(monkeypatch, response_bytes())
    provider = OllamaProvider(model=MODEL)
    provider._runtime_identity = object()  # SYNTHETIC marker, never a real activation.
    with pytest.raises(RuntimeError) as caught:
        analyze(provider)
    assert provider.runtime_identity is None
    assert caught.value.failure_metadata["model_executed"] is None


def test_model_cannot_return_an_action_even_when_http_succeeds(monkeypatch):
    install_http(monkeypatch, response_bytes({"incident_id": INCIDENT, "recommended_actions": ["block host"]}))
    rejected(OllamaProvider(model=MODEL))
