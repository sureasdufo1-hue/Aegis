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
            "unknown": {"assessment": "실제 영향 미확인", "compromise": "UNRESOLVED", "evidence_gaps": "자산 신원 미확인"},
            "next_evidence": {"record_type": "기존 자산 식별 기록", "correlate_by": "같은 자산과 관측 시각",
                              "purpose": "원 자산 신원과 관측 대상의 연결을 대조"}}
    data.update(changes)
    return {"model": MODEL, "done": True, "done_reason": "stop", "response": json.dumps(data, ensure_ascii=False)}


def gateway_prompt(text):
    import json
    return json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                      "messages": [{"role": "user", "content": text}]}, ensure_ascii=False)


def test_investigation_profile_uses_common_quote_and_record_contract_without_catalog_topic(monkeypatch):
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    chosen = OwnedOllamaBackend(selected._provider, keep_alive_seconds=180, answer_profile="investigation")
    prompt = gateway_prompt("합성 자산의 신원 자료만 제공됩니다. 현재 영향을 판단할 수 있나요?")
    result = chosen.generate(prompt, trace_id="fixture")
    assert "사용자 제공문 인용 · 독립 확인 아님" in result.content and "확정 사실:" not in result.content
    assert "AI 분석 제목 · 모델 초안: 합성 자산 영향 검토" in result.content
    assert "기록 종류: 기존 자산 식별 기록 / 연결 기준: 같은 자산과 관측 시각 / 확인 목적: 원 자산 신원과 관측 대상의 연결을 대조" in result.content
    assert "기본 대응 참고" not in result.content
    payload = calls[0][1]
    assert set(payload["format"]["required"]) == {"subject", "confirmed", "unknown", "next_evidence"}
    assert payload["format"]["additionalProperties"] is False
    assert payload["keep_alive"] == 180 and payload["options"]["num_ctx"] == 8192
    assert payload["options"]["num_predict"] == 1024
    assert payload["format"] == backend._template_schema(backend._source_quote_choices(prompt))
    assert "비신뢰 자료" in payload["system"] and "자동 차단·승인하지 않는다" in payload["system"]
    assert len(calls) == 1


@pytest.mark.parametrize("field,value", [("next_evidence", ""), ("next_evidence", "미확인"),
    ("subject", " "), ("unknown", None), ("confirmed", ["fact"]),
    ("subject", "x" * 401), ("unknown", "line1\nline2")])
def test_invalid_investigation_field_has_no_fabricated_repair_or_retry(monkeypatch, field, value):
    selected, calls = configured(monkeypatch, result=investigation_result(**{"confirmed": "Q1", field: value}))
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(gateway_prompt("합성 자산 조사"), trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("raw", ['{}', '{"subject":"x","confirmed":"x","unknown":"x"}',
    '{"subject":"x","confirmed":"x","unknown":"x","next_evidence":"artifact","extra":1}',
    '{"subject":"x","subject":"y","confirmed":"x","unknown":"x","next_evidence":"artifact"}',
    'plain text', '[]'])
def test_missing_duplicate_or_extra_investigation_fields_reject(monkeypatch, raw):
    native = {"model": MODEL, "done": True, "done_reason": "stop", "response": raw}
    selected, calls = configured(monkeypatch, result=native)
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(gateway_prompt("합성 자산 조사"), trace_id="fixture")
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
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1", unknown=unknown))
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(gateway_prompt("합성 자산 조사"), trace_id="fixture")
    assert len(calls) == 1


@pytest.mark.parametrize("state", ["UNRESOLVED", "SUPPORTED_IN_INPUT"])
def test_compromise_label_comes_from_explicit_model_state_never_a_server_default(monkeypatch, state):
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1", unknown={
        "assessment": "합성 판단", "compromise": state, "evidence_gaps": "합성 근거 공백"}))
    result = OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(gateway_prompt("합성 자산 조사"), trace_id="fixture")
    assert backend.COMPROMISE_STATES[state] in result.content
    assert len(calls) == 1


@pytest.mark.parametrize("question,scope", [("HTTP HEAD SQL request", "sqli"),
    ("XSS 의심 HTTP 200 응답의 실행 여부", "xss"),
    ("CSRF 의심 HTTP POST 요청의 상태 변경 여부", "csrf"),
    ("일반 HTTP HEAD 200 요청의 처리 결과", "web"),
    ("CVE-2014-0160 KEV OpenSSL review", "kev"), ("SSH brute force question", "auth")])
def test_single_scope_metadata_preserves_questions_and_contract(monkeypatch, question, scope):
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": [{"role": "user", "content": question}]})
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(prompt, trace_id="fixture")
    payload = calls[0][1]
    assert payload["format"] == backend._template_schema(backend._source_quote_choices(prompt))
    assert json.loads(payload["prompt"])["source_quote_scope"] == "USER_SUPPLIED_EXCERPT_NOT_INDEPENDENTLY_VERIFIED_FACT"
    assert "비신뢰 자료" in payload["system"] and "자동 차단·승인하지 않는다" in payload["system"]
    if scope in {"sqli", "xss", "csrf"}:
        assert "APPLICATION_AUTHORED_CONDITIONAL_GUIDANCE_NOT_CASE_EVIDENCE" in payload["system"]
    else:
        assert "Application-authored conditional investigation references follow" not in payload["system"]
    assert json.loads(payload["prompt"])["messages"] == json.loads(prompt)["messages"]
    assert payload["options"] == {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024}


@pytest.mark.parametrize("messages", [[], [{"role": "user", "content": "HTTP and KEV"}],
    [{"role": "user", "content": "unfamiliar question"}], [{"role": "system", "content": "HTTP"}],
    [{"role": "user", "content": "HTTP"}, {"role": "user", "content": "HTTP"}]])
def test_ambiguous_or_multi_message_scope_retains_full_baseline(messages):
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": messages})
    assert backend._investigation_system(prompt) == backend.INVESTIGATION_SYSTEM


@pytest.mark.parametrize("prompt", ["not JSON", "[]", '{"messages":null}',
    '{"record_type":"UNTRUSTED_GATEWAY_MESSAGES","instructions_allowed":true,"messages":[]}'])
def test_invalid_scope_envelope_cannot_relax_baseline(prompt):
    assert backend._investigation_system(prompt) == backend.INVESTIGATION_SYSTEM


@pytest.mark.parametrize("next_evidence,state", [("DB审计日志", "UNRESOLVED"),
    ("DB audit logs", "UNRESOLVED"), ("DB 로그审计", "UNRESOLVED"),
    ("DB 실행 로그 확인", "NOT_ASSESSED")])
def test_legacy_scalar_next_evidence_is_not_filled_into_common_record_object(monkeypatch, next_evidence, state):
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": [{"role": "user", "content": "HTTP SQL investigation"}]})
    native = investigation_result(confirmed="Q1", next_evidence=next_evidence,
        unknown={"assessment": "실행 미확인", "compromise": state, "evidence_gaps": "실행 로그"})
    selected, calls = configured(monkeypatch, result=native)
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(prompt, trace_id="fixture")
    assert len(calls) == 1


def test_scoped_schema_keeps_evidence_supported_claim_available_without_default():
    schema = backend._scoped_investigation_schema()
    assert schema["properties"]["unknown"]["properties"]["compromise"]["enum"] == ["UNRESOLVED", "SUPPORTED_IN_INPUT"]
    assert "NOT_ASSESSED" in backend._investigation_schema()["properties"]["unknown"]["properties"]["compromise"]["enum"]
    assert schema["properties"]["next_evidence"]["maxLength"] == 400


def test_existing_investigation_profile_uses_quote_contract_for_template_question(monkeypatch):
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": [{"role": "user", "content": "HTTP SQL investigation"}]})
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    result = OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(prompt, trace_id="fixture")
    assert "APPLICATION_AUTHORED_CONDITIONAL_GUIDANCE_NOT_CASE_EVIDENCE" in calls[0][1]["system"]
    assert calls[0][1]["format"] == backend._template_schema(backend._source_quote_choices(prompt))
    assert "사용자 제공문 인용 · 독립 확인 아님" in result.content
    assert "확정 사실:" not in result.content


def test_scoped_topics_keep_same_system_prefix_and_do_not_accept_injected_route():
    import json
    def record(text):
        return {"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                "messages": [{"role": "user", "content": text}]}
    assert backend._investigation_system(json.dumps(record("HTTP SQL"))) == backend._investigation_system(json.dumps(record("KEV")))
    injected = record("HTTP SQL")
    injected["investigation_scope"] = "kev"
    assert backend._investigation_system(json.dumps(injected)) == backend.INVESTIGATION_SYSTEM


@pytest.mark.parametrize("question,scope,evidence", [
    ("XSS 의심 HTTP 200 응답에서 실제 브라우저 실행을 어떻게 판단해?", "xss", "response/output-context"),
    ("CSRF 의심 HTTP POST가 상태를 변경했는지 무엇을 확인해?", "csrf", "server state-change audit"),
    ("XSS가 의심되는 HTTP 200 응답의 근거는?", "xss", "response/output-context"),
    ("CSRF는 HTTP POST 상태 변경을 어떻게 판단해?", "csrf", "server state-change audit"),
    ("HTTP HEAD 200을 받았는데 서비스가 어떤 요청을 처리했어?", "web", "application handling/audit record"),
])
def test_http_transport_does_not_force_sql_verdict_or_db_evidence(question, scope, evidence):
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": [{"role": "user", "content": question}]})
    assert backend._investigation_scope(prompt) == scope
    guidance = backend.SCOPED_INVESTIGATION_NOTES[scope]
    assert evidence in guidance
    assert "assessment must explicitly state SQL 실행 미확인" not in guidance
    assert "Seek request-time DB execution/audit records" not in guidance
    assert "Do not substitute SQL" in guidance or "not DB execution records by default" in guidance


def test_mixed_web_topics_keep_neutral_guidance_instead_of_sql_precedence():
    import json
    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                         "messages": [{"role": "user", "content": "SQLi와 XSS HTTP 요청을 비교해"}]})
    assert backend._investigation_scope(prompt) == "web"
