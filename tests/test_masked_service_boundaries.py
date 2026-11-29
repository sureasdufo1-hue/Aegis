"""Synthetic service lifecycle; no model, source admission or operational action."""
import pytest
from test_briefing_security_preservation import rejection
from test_case_briefing_service import CASE, review_body
from test_case_briefing_service import setup as setup  # noqa: PLC0414

from analyzer.ai.dispatch_security import SecurityInspectionRejected, inspect_model_output
from dashboard.case_briefing import CaseBriefingChanged


def test_tcp_banner_does_not_establish_a_sent_http_request():
    from test_observation_briefing import output
    from test_observation_intelligence import build

    from analyzer.ai.investigation_briefing import BriefingUnavailable
    from analyzer.ai.observation_briefing import (
        prepare_observation_briefing,
        validate_observation_briefing,
    )

    prepared = prepare_observation_briefing(build(), reviewed_knowledge=[])
    value = output(prepared)
    value["summary"] = "접수 당시 미검토 관측 O1은 10.77.30.20에서 10.77.20.20으로 HTTP 요청을 보냈습니다."
    with pytest.raises(BriefingUnavailable, match="OBSERVATION_HTTP_REQUEST_NOT_PROVIDED"):
        validate_observation_briefing(value, prepared)
    value["summary"] = "접수 당시 미검토 관측 O1에는 HTTP 탐지명과 출발지·목적지 주소가 기록되어 있습니다."
    assert validate_observation_briefing(value, prepared) == value


@pytest.mark.parametrize("text", [
    '{"text":"[PII_EMAIL_2]"}',
    r'{"text":"\u005bPII_EMAIL_2\u005d"}',
    '{"text":"%5BPII_EMAIL_2%5D"}',
    '{"text":"[PII_EMAIL_999"}',
    '{"text":"[PII_EMAIL_' + '9' * 81 + ']"}',
])
def test_output_token_scope_checks_decoded_json_and_url_strings(text):
    with pytest.raises(SecurityInspectionRejected) as caught:
        inspect_model_output(text, allowed_tokens=("[PII_EMAIL_1]",))
    assert caught.value.audit["reason_codes"] == ["DLP_TOKEN_SCOPE_INVALID"]
    assert caught.value.audit["execution_outcome"] == "COMPLETED_OUTPUT_REJECTED"


def test_preparation_refusal_preserves_existing_review_before_provider_entry(setup, monkeypatch):
    draft = setup.service.generate(CASE)["briefing_draft"]
    setup.service.review(CASE, review_body(draft))
    original_bytes = setup.store.path.read_bytes()
    original_calls = dict(setup.calls)
    original_drafts = dict(setup.service._drafts)
    monkeypatch.setattr(setup.service, "_prepare", lambda _case: rejection({"input_sha256": None}))
    with pytest.raises(SecurityInspectionRejected):
        setup.service.generate(CASE)
    assert setup.calls == original_calls
    assert setup.store.path.read_bytes() == original_bytes
    assert setup.service._drafts == original_drafts
    assert not setup.service._inflight
    assert setup.service.security_inspection(CASE)["execution_outcome"] == "NOT_DISPATCHED"


def test_new_source_refusal_after_generation_is_not_reported_as_undispatched(setup, monkeypatch):
    prepare = setup.service._prepare
    calls = []

    def changed_after_dispatch(case_id):
        calls.append(case_id)
        if len(calls) > 1:
            rejection({"input_sha256": None})
        return prepare(case_id)

    monkeypatch.setattr(setup.service, "_prepare", changed_after_dispatch)
    with pytest.raises(CaseBriefingChanged, match="CASE_BRIEFING_CONTEXT_CHANGED"):
        setup.service.generate(CASE)
    assert setup.calls["generate"] == setup.calls["sessions"] == setup.calls["closed"] == 1
    assert setup.service.security_inspection(CASE) is None
    assert not setup.service._drafts and not setup.service._inflight
