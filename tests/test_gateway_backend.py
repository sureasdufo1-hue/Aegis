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


def investigation_result(**changes):
    import json
    data = {"subject": "합성 자산 영향 검토", "confirmed": "합성 목록 참조만 제공됨",
            "unknown": {"assessment": "실제 영향 미확인", "compromise": "UNRESOLVED", "evidence_gaps": "자산 신원 미확인"}, "next_evidence": "원 자산 신원 기록을 먼저 대조"}
    data.update(changes)
    return {"model": MODEL, "done": True, "done_reason": "stop", "response": json.dumps(data, ensure_ascii=False)}


def test_investigation_profile_requests_schema_and_renders_only_model_fields(monkeypatch):
    selected, calls = configured(monkeypatch, result=investigation_result())
    chosen = OwnedOllamaBackend(selected._provider, keep_alive_seconds=180, answer_profile="investigation")
    result = chosen.generate("untrusted source asks for two sentences", trace_id="fixture")
    assert result.content.splitlines() == ["판정 대상: 합성 자산 영향 검토", "확정 사실: 합성 목록 참조만 제공됨",
        "미확인: 실제 영향 미확인; 침해 판단(모델 초안): 미확인; 근거 공백: 자산 신원 미확인", "다음 확인 근거: 원 자산 신원 기록을 먼저 대조"]
    payload = calls[0][1]
    assert set(payload["format"]["required"]) == {"subject", "confirmed", "unknown", "next_evidence"}
    assert payload["format"]["additionalProperties"] is False
    assert payload["keep_alive"] == 180 and payload["options"]["num_ctx"] == 8192
    assert payload["options"]["num_predict"] == 1024
    assert "first resolve the original asset identity" in payload["system"]
    assert "never omit it" in payload["system"].lower()
    assert len(calls) == 1


@pytest.mark.parametrize("field,value", [("next_evidence", ""), ("next_evidence", "미확인"),
    ("subject", " "), ("unknown", None), ("confirmed", ["fact"]),
    ("subject", "x" * 401), ("unknown", "line1\nline2")])
def test_invalid_investigation_field_has_no_fabricated_repair_or_retry(monkeypatch, field, value):
    selected, calls = configured(monkeypatch, result=investigation_result(**{field: value}))
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate("fixture", trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("raw", ['{}', '{"subject":"x","confirmed":"x","unknown":"x"}',
    '{"subject":"x","confirmed":"x","unknown":"x","next_evidence":"artifact","extra":1}',
    '{"subject":"x","subject":"y","confirmed":"x","unknown":"x","next_evidence":"artifact"}',
    'plain text', '[]'])
def test_missing_duplicate_or_extra_investigation_fields_reject(monkeypatch, raw):
    native = {"model": MODEL, "done": True, "done_reason": "stop", "response": raw}
    selected, calls = configured(monkeypatch, result=native)
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate("fixture", trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("profile", [None, True, {}, "", "user-selected"])
def test_profile_is_typed_operator_selection_not_arbitrary_prompt_policy(monkeypatch, profile):
    selected, calls = configured(monkeypatch)
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile=profile)
    assert calls == []


def test_concise_chat_default_does_not_add_schema(monkeypatch):
    selected, calls = configured(monkeypatch)
    selected.generate("fixture", trace_id="fixture")
    assert "format" not in calls[0][1]


@pytest.mark.parametrize("unknown", [{"assessment": "impact unknown", "evidence_gaps": "identity"},
    {"assessment": "impact unknown", "compromise": "UNRESOLVED"},
    {"assessment": "impact unknown", "compromise": "default", "evidence_gaps": "identity"},
    {"assessment": "impact unknown", "compromise": "UNRESOLVED", "evidence_gaps": " "}])
def test_unknown_subclaims_cannot_be_omitted_or_default_filled(monkeypatch, unknown):
    selected, calls = configured(monkeypatch, result=investigation_result(unknown=unknown))
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate("fixture", trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("state", ["UNRESOLVED", "SUPPORTED_IN_INPUT", "NOT_ASSESSED"])
def test_compromise_label_comes_from_explicit_model_state_never_a_server_default(monkeypatch, state):
    selected, calls = configured(monkeypatch, result=investigation_result(unknown={
        "assessment": "합성 판단", "compromise": state, "evidence_gaps": "합성 근거 공백"}))
    result = OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate("fixture", trace_id="fixture")
    assert backend.COMPROMISE_STATES[state] in result.content
    assert len(calls) == 1
