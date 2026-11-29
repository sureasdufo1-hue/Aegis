"""Synthetic production adapters; no model, VM, telemetry source or network."""
import json

import pytest
import test_briefing_dispatch_security as fixture
from test_case_briefing_service import CASE
from test_case_briefing_service import setup as setup  # noqa: PLC0414

from analyzer.ai.investigation_briefing import BriefingUnavailable
from analyzer.ai.providers.native_metrics import native_performance, validate_native_performance
from analyzer.ai.providers.ollama_provider import OllamaProvider
from dashboard.case_briefing import append_briefing_markdown

case_sources = fixture.case_sources
METRICS = {"total_duration": 7_000_000_000, "load_duration": 0,
           "prompt_eval_count": 100, "prompt_eval_duration": 2_000_000_000,
           "eval_count": 40, "eval_duration": 5_000_000_000}


@pytest.mark.parametrize("kind", fixture.KINDS)
def test_each_briefing_preserves_native_counters_without_copying_response_text(kind, case_sources, monkeypatch):
    _module, generate, prepared, native, expected = fixture.bundle(kind, case_sources)
    provider, requests, _identities, _marker = fixture.provider(monkeypatch, json.dumps(native, ensure_ascii=False))
    request = OllamaProvider._request_json

    def measured(self, path, *, payload, timeout):
        result = request(self, path, payload=payload, timeout=timeout)
        result.update(METRICS)
        result["context"] = [100, 200, 300]  # Context token IDs are never performance metadata.
        return result

    monkeypatch.setattr(OllamaProvider, "_request_json", measured)
    result = generate(provider, prepared)
    assert result["briefing"] == expected and len(requests) == 1
    performance = validate_native_performance(result["model_info"]["performance"])
    assert performance["native"] == METRICS
    assert performance["derived"]["load_ms"] == 0.0
    assert performance["derived"]["prompt_tokens_per_second"] == 50.0
    assert performance["derived"]["eval_tokens_per_second"] == 8.0
    assert all(value is not None and value >= 0 for value in performance["client"].values())
    assert "response" not in performance and "context" not in performance and "model" not in performance


@pytest.mark.parametrize("kind", fixture.KINDS)
def test_invalid_native_duration_is_not_a_successful_briefing_or_zero(kind, case_sources, monkeypatch):
    _module, generate, prepared, native, _expected = fixture.bundle(kind, case_sources)
    provider, requests, _identities, _marker = fixture.provider(monkeypatch, json.dumps(native, ensure_ascii=False))
    request = OllamaProvider._request_json

    def invalid(self, path, *, payload, timeout):
        result = request(self, path, payload=payload, timeout=timeout)
        result["load_duration"] = True
        return result

    monkeypatch.setattr(OllamaProvider, "_request_json", invalid)
    with pytest.raises(BriefingUnavailable) as caught:
        generate(provider, prepared)
    assert len(requests) == 1
    assert caught.value.failure_metadata["model_executed"] is True
    assert caught.value.failure_metadata["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


def test_report_shows_measured_zero_missing_and_separate_boundaries_without_mutating_old_draft(setup):
    envelope = setup.service.generate(CASE)
    baseline = append_briefing_markdown("SYNTHETIC report", envelope)
    envelope["briefing_draft"]["model_info"]["performance"] = native_performance(
        {"load_duration": 0}, client_request_ms=2000)
    report = append_briefing_markdown("SYNTHETIC report", envelope)
    assert "모델 로드: 0.000초" in report and "입력 처리: 미제공" in report
    assert "합산하지 않습니다" in report and "SLA" in report
    envelope["briefing_draft"]["model_info"].pop("performance")
    assert append_briefing_markdown("SYNTHETIC report", envelope) == baseline


def test_bad_performance_annotation_never_reflects_arbitrary_text_in_report(setup):
    envelope = setup.service.generate(CASE)
    envelope["briefing_draft"]["model_info"]["performance"] = {"response": "DO_NOT_REFLECT_SYNTHETIC"}
    report = append_briefing_markdown("SYNTHETIC report", envelope)
    assert "DO_NOT_REFLECT_SYNTHETIC" not in report and "세부 시간의 형식을 확인하지 못했습니다" in report
