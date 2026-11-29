"""Synthetic timing/receipt tests; no daemon, model, VM, or network execution."""

from __future__ import annotations

import hashlib
import json
import socket
from copy import deepcopy
from types import SimpleNamespace

import pytest

from analyzer.ai.providers import owned_runtime
from analyzer.ai.providers.native_metrics import (
    CLIENT_FIELDS,
    MAX_CLIENT_MS,
    MAX_DURATION_NS,
    MAX_TOKEN_COUNT,
    NATIVE_FIELDS,
    NativePerformanceError,
    native_performance,
    validate_native_performance,
)


def counters():
    return {
        "total_duration": 9_000_000_000, "load_duration": 1_000_000_000,
        "prompt_eval_count": 100, "prompt_eval_duration": 4_000_000_000,
        "eval_count": 15, "eval_duration": 3_000_000_000,
    }


@pytest.fixture(autouse=True)
def no_live_network(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Numeric performance tests may not connect sockets")

    monkeypatch.setattr(socket.socket, "connect", forbidden)


def test_original_nanoseconds_are_retained_and_rates_use_seconds():
    native = counters()
    before = deepcopy(native)
    result = native_performance(native, client_request_ms=250, identity_before_ms=25.5,
                                identity_after_ms=35)
    assert result["status"] == "AVAILABLE"
    assert result["native"] == native == before
    assert result["derived"] == {
        "total_ms": 9000.0, "load_ms": 1000.0, "prompt_eval_ms": 4000.0,
        "eval_ms": 3000.0, "prompt_tokens_per_second": 25.0,
        "eval_tokens_per_second": 5.0,
    }
    assert result["client"] == {
        "client_request_ms": 250.0, "identity_before_ms": 25.5, "identity_after_ms": 35.0,
    }
    assert result["units"]["native_duration"] == "nanoseconds"
    assert "NOT_END_TO_END_SLA" in result["limitations"][0]
    assert "EXCLUDES_SEPARATE_IDENTITY_CHECKS" in result["measurement_boundaries"]["client_request_ms"]
    assert "PASS" not in json.dumps(result)


def test_missing_metrics_remain_null_without_fabricating_latency_or_throughput():
    result = native_performance({})
    assert result["status"] == "UNAVAILABLE"
    assert set(result["native"]) == set(NATIVE_FIELDS)
    assert all(value is None for value in result["native"].values())
    assert all(value is None for value in result["derived"].values())
    assert all(value is None for value in result["client"].values())
    assert native_performance({}, client_request_ms=0)["status"] == "PARTIAL"
    partial = native_performance({"eval_count": 0})
    assert partial["status"] == "PARTIAL"
    assert partial["native"]["eval_count"] == 0
    assert partial["derived"]["eval_tokens_per_second"] is None


def test_explicit_zero_is_a_measurement_and_zero_duration_does_not_divide():
    result = native_performance(dict.fromkeys(NATIVE_FIELDS, 0), client_request_ms=0)
    assert result["status"] == "AVAILABLE"  # Metadata availability, never SLA acceptance.
    assert result["derived"]["total_ms"] == result["derived"]["load_ms"] == 0.0
    assert result["derived"]["eval_tokens_per_second"] is None
    assert result["derived"]["prompt_tokens_per_second"] is None
    assert result["client"]["client_request_ms"] == 0.0
    result = native_performance({"eval_count": 0, "eval_duration": 1_000_000_000})
    assert result["derived"]["eval_tokens_per_second"] == 0.0


@pytest.mark.parametrize("field", NATIVE_FIELDS)
def test_bool_is_not_a_native_counter(field):
    with pytest.raises(NativePerformanceError) as caught:
        native_performance({field: True})
    assert caught.value.invalid_fields == ("NATIVE_" + field.upper(),)
    assert str(caught.value) == "NATIVE_PERFORMANCE_METADATA_INVALID"


@pytest.mark.parametrize(("field", "value"), [
    ("total_duration", -1), ("eval_duration", 1.0), ("prompt_eval_count", "100"),
    ("load_duration", MAX_DURATION_NS + 1), ("eval_count", MAX_TOKEN_COUNT + 1),
])
def test_invalid_native_types_ranges_and_bounds_are_not_silently_coerced(field, value):
    with pytest.raises(NativePerformanceError) as caught:
        native_performance({field: value})
    assert caught.value.args == ("NATIVE_PERFORMANCE_METADATA_INVALID",)
    assert caught.value.invalid_fields == ("NATIVE_" + field.upper(),)


@pytest.mark.parametrize("field", CLIENT_FIELDS)
@pytest.mark.parametrize("value", [True, float("nan"), float("inf"), -0.01, MAX_CLIENT_MS + 1])
def test_client_intervals_are_finite_nonnegative_and_bounded(field, value):
    with pytest.raises(NativePerformanceError) as caught:
        native_performance({}, **{field: value})
    assert caught.value.invalid_fields == (field.upper(),)
    assert caught.value.args == ("NATIVE_PERFORMANCE_METADATA_INVALID",)


def test_unrelated_native_fields_and_invalid_values_are_never_reflected():
    raw_marker = "SYNTHETIC_PRIVATE_RESPONSE_MUST_NOT_BE_RETAINED"
    native = {**counters(), "model": raw_marker, "response": raw_marker,
              "context": [123456789, 987654321], "arbitrary": {"value": raw_marker}}
    result = native_performance(native)
    serialized = json.dumps(result)
    assert raw_marker not in serialized
    assert "123456789" not in serialized and "987654321" not in serialized
    assert set(result["native"]) == set(NATIVE_FIELDS)
    with pytest.raises(NativePerformanceError) as caught:
        native_performance({"eval_count": raw_marker})
    assert raw_marker not in str(caught.value)
    assert raw_marker not in repr(caught.value.__dict__)
    with pytest.raises(NativePerformanceError) as wrong_response:
        native_performance(raw_marker)
    assert wrong_response.value.invalid_fields == ("NATIVE_RESPONSE",)


def test_validator_recomputes_and_returns_an_independent_safe_copy():
    result = native_performance(counters(), client_request_ms=250)
    validated = validate_native_performance(result)
    assert validated == result and validated is not result
    assert validated["native"] is not result["native"]
    assert validated["derived"] is not result["derived"]
    validated["native"]["eval_count"] = 99
    assert result["native"]["eval_count"] == 15
    round_trip = json.loads(json.dumps(result))
    assert validate_native_performance(round_trip) == result


@pytest.mark.parametrize("change", [
    "scope", "units", "rate", "extra", "missing", "schema_bool", "derived_bool", "huge_derived",
])
def test_validator_rejects_wrong_scope_calculations_schema_and_unselected_values(change):
    result = native_performance(counters())
    if change == "scope":
        result["scope"] = "SYNTHETIC_UNTRUSTED_SCOPE"
    elif change == "units":
        result["units"]["native_duration"] = "seconds"
    elif change == "rate":
        result["derived"]["eval_tokens_per_second"] = 5000.0
    elif change == "extra":
        result["response"] = "SYNTHETIC_RAW_MUST_NOT_BE_REFLECTED"
    elif change == "missing":
        del result["native"]["eval_count"]
    elif change == "schema_bool":
        result["schema_version"] = True
    elif change == "derived_bool":
        result["derived"]["eval_ms"] = True
    else:
        result["derived"]["eval_ms"] = 10**500
    with pytest.raises(NativePerformanceError) as caught:
        validate_native_performance(result)
    assert str(caught.value) == "NATIVE_PERFORMANCE_METADATA_INVALID"
    assert caught.value.invalid_fields == ("PERFORMANCE_DTO",)


def test_owned_receipt_measures_transport_only_and_preserves_original_digest_body(monkeypatch, tmp_path):
    raw_marker = "SYNTHETIC_RESPONSE_NOT_RETAINED"
    native = {**counters(), "response": raw_marker, "model": "synthetic-model-not-retained",
              "context": [123456789, 987654321], "done": True}
    payload = {"model": "synthetic-model", "prompt": "합성 관측을 읽기 전용으로 확인합니다."}
    before = deepcopy((payload, native))
    now = [100.0]
    events = []

    def input_check(_payload):
        events.append("input-inspection")
        now[0] += 10.0
        return {"decision": "ALLOW"}

    def output_check(_text, **_kwargs):
        events.append("output-inspection")
        now[0] += 20.0
        return {"decision": "ALLOW"}

    def transport(path, *, payload, timeout):
        events.append("transport")
        assert path == "/api/generate" and timeout == 300
        assert payload == before[0]
        now[0] += 0.25
        return native

    monkeypatch.setattr(owned_runtime, "time", SimpleNamespace(perf_counter=lambda: now[0]))
    monkeypatch.setattr("analyzer.ai.dispatch_security.inspect_payload_input", input_check)
    monkeypatch.setattr("analyzer.ai.dispatch_security.inspect_model_output", output_check)
    budget = owned_runtime._GenerateBudget(1)
    receipt = {"generate_requests": 0}
    traced = owned_runtime._make_traced_transport(transport, directory=tmp_path, budget=budget, receipt=receipt)
    assert traced("/api/generate", payload=payload, timeout=300) is native
    assert events == ["input-inspection", "transport", "output-inspection"]
    request_record = json.loads((tmp_path / "native-request-001.private.json").read_bytes())
    response_record = json.loads((tmp_path / "native-response-001.private.json").read_bytes())
    assert request_record["content_sha256"] == hashlib.sha256(json.dumps(payload, allow_nan=False).encode()).hexdigest()
    assert response_record["content_sha256"] == hashlib.sha256(json.dumps(native, allow_nan=False).encode()).hexdigest()
    assert request_record["raw_content_saved"] is response_record["raw_content_saved"] is False
    assert "numeric_performance" not in request_record
    performance = validate_native_performance(response_record["numeric_performance"])
    assert performance["client"]["client_request_ms"] == 250.0
    assert performance["client"]["identity_before_ms"] is None
    assert performance["client"]["identity_after_ms"] is None
    assert response_record["client_request_measurement"] == "UNDERLYING_TRANSPORT_CALL_ONLY"
    assert receipt["generate_requests"] == 1 and budget.remaining() == 0
    serialized = json.dumps(response_record)
    assert raw_marker not in serialized and "synthetic-model-not-retained" not in serialized
    assert "123456789" not in serialized and "987654321" not in serialized
    assert (payload, native) == before


def test_invalid_owned_numeric_response_fails_without_saving_raw_or_false_metrics(monkeypatch, tmp_path):
    marker = "SYNTHETIC_INVALID_COUNTER_MUST_NOT_BE_SAVED"
    native = {"response": "합성 응답입니다.", "done": True, "eval_count": marker}
    monkeypatch.setattr("analyzer.ai.dispatch_security.inspect_payload_input", lambda _value: {"decision": "ALLOW"})
    monkeypatch.setattr("analyzer.ai.dispatch_security.inspect_model_output", lambda *_a, **_kw: {"decision": "ALLOW"})
    budget = owned_runtime._GenerateBudget(1)
    traced = owned_runtime._make_traced_transport(
        lambda *_a, **_kw: native, directory=tmp_path, budget=budget, receipt={},
    )
    with pytest.raises(NativePerformanceError) as caught:
        traced("/api/generate", payload={"prompt": "합성"}, timeout=300)
    assert caught.value.invalid_fields == ("NATIVE_EVAL_COUNT",)
    assert budget.remaining() == 0  # Actual transport already happened; never claim zero attempts.
    assert (tmp_path / "native-request-001.private.json").is_file()
    assert not (tmp_path / "native-response-001.private.json").exists()
    assert marker not in str(caught.value)
    assert marker not in "".join(path.read_text(encoding="utf-8") for path in tmp_path.iterdir())
