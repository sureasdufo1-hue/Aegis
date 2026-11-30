"""Synthetic integration checks, not native model-quality acceptance."""
import json
from copy import deepcopy

import pytest

from analyzer.ai.security_response_templates import (
    SECTIONS,
    response_template,
    template_catalog,
    template_for_observation,
    template_markdown,
    templates_for_chat,
)


def chat(text, role="user"):
    return json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
                       "messages": [{"role": role, "content": text}]})


@pytest.mark.parametrize("topic", ["sqli", "xss", "csrf"])
def test_complete_conditional_draft_is_not_training_evidence_or_authorization(topic):
    row = response_template(topic)
    assert all(row[key] for key, _ in SECTIONS)
    assert row["review_status"] == "DRAFT_REFERENCE"
    assert row["model_trained"] is False and row["operational_approval"] is False and row["applied"] is False
    assert row["source"].startswith("https://cheatsheetseries.owasp.org/")
    assert "미확인" in row["unknown"]
    assert "별도" in row["priority"] or "미적용" in row["priority"]
    assert "기본 대응 초안" in template_markdown(row)
    changed = response_template(topic)
    changed["secure_coding"] = "Local caller edit"
    assert response_template(topic)["secure_coding"] == row["secure_coding"]


def test_sid_selection_needs_exact_sensor_identity_and_never_infers_csrf_from_web_rule():
    sensor = {"agent_id": "001", "agent_name": "soc-sensor", "manager_name": "soc-wazuh-manager",
              "rule_id": "100102", "sid": 9010001}
    assert template_for_observation(sensor)["topic"] == "sqli"
    assert template_for_observation({**sensor, "sid": "9010010"})["topic"] == "xss"
    assert template_for_observation({**sensor, "sid": 9010020})["topic"] == "path_traversal"
    for changes in ({"sid": None}, {"sid": True}, {"sid": 9010999}, {"sid": "9010001<script>"},
                    {"agent_id": "002"}, {"manager_name": "unknown"}):
        assert template_for_observation({**sensor, **changes}) is None
    assert response_template("csrf")["sids"] == []


def test_chat_topics_are_reference_routing_not_substring_detectors_or_assistant_instructions():
    assert [row["topic"] for row in templates_for_chat(chat("SQL 인젝션 대응과 XSS·CSRF 시큐어코딩"))] == ["sqli", "xss", "csrf"]
    assert templates_for_chat(chat("XSS", role="assistant")) == []
    assert templates_for_chat(chat("HTTP 200이나 SELECT만으로 무엇을 알 수 있나요?")) == []
    assert templates_for_chat("not JSON") == []


def test_gateway_passes_reference_to_model_and_appends_separately_without_repairing_facts(monkeypatch):
    from analyzer.ai.gateway.backend import OwnedOllamaBackend
    from tests.test_gateway_backend import configured, investigation_result
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    result = OwnedOllamaBackend(selected._provider, answer_profile="investigation").generate(
        chat("SQL 인젝션 대응 방법"), trace_id="synthetic")
    assert len(calls) == 1 and calls[0][1]["options"]["num_ctx"] == 8192
    assert "APPLICATION_AUTHORED_CONDITIONAL_GUIDANCE_NOT_CASE_EVIDENCE" in calls[0][1]["system"]
    assert "AI 분석 제목 · 모델 초안: 합성 자산 영향 검토" in result.content
    assert "기본 대응 참고 · AI 생성문과 별도" in result.content
    assert "파라미터 바인딩" in result.content and "미적용" in result.content


def test_observation_preparation_includes_template_in_hashed_exact_wire_and_handoff_report(tmp_path):
    from analyzer.ai.observation_briefing import (
        OBS_SOURCE_GROUNDING_V2,
        _generation_payload,
        prepare_observation_briefing,
    )
    from dashboard.investigation_handoff import build_handoff, handoff_markdown
    from tests.test_retained_observation_comparison import intelligence, setup
    _, _, (_, anchor) = setup(tmp_path, sql_native=True)
    prepared = prepare_observation_briefing(intelligence(anchor), reviewed_knowledge=[], grounding_policy=OBS_SOURCE_GROUNDING_V2)
    assert prepared["context"]["response_template"]["topic"] == "sqli"
    payload = _generation_payload(prepared, "SYNTHETIC_NO_MODEL")
    assert json.loads(payload["prompt"])["response_template"]["sha256"] == response_template("sqli")["sha256"]
    assert not any(row["kind"] == "REVIEWED_KNOWLEDGE" and row.get("text") == response_template("sqli")["secure_coding"] for row in prepared["references"])
    handoff = build_handoff({**anchor, "source_binding_status": "CURRENT"})
    assert handoff["suggested_response_template"] == "sqli"
    assert "시큐어코딩" in handoff_markdown(handoff) and "CSRF" in handoff_markdown(handoff)


def test_browser_renderer_shows_templates_as_text_and_keeps_workflow_readonly():
    from tests.test_investigation_handoff_renderer import model, render, text
    # Reuse the existing DOM harness; no transport/model/source access.
    data = deepcopy(model.__wrapped__())
    handoff = data["handoff"]["handoff"]
    handoff["response_templates"] = template_catalog()
    handoff["suggested_response_template"] = "sqli"
    output = text(render(data)["root"])
    assert "기본 대응 초안" in output and "파라미터 바인딩" in output and "CSRF" in output
    assert "조치 승인이 아닙니다" in output


def test_browser_renderer_keeps_complete_web_network_catalog_and_only_sid_suggestion_open():
    from tests.test_investigation_handoff_renderer import model, nodes, render, text
    catalog = template_catalog()
    assert 19 <= len(catalog) <= 32
    assert {"ssrf", "cc_attack", "slowloris"} <= {row["topic"] for row in catalog}
    data = deepcopy(model.__wrapped__())
    data["handoff"]["handoff"].update(response_templates=catalog, suggested_response_template="sqli")
    result = render(data)["root"]
    output = text(result)
    assert "웹 공격 대응" in output and "네트워크 공격 대응" in output
    assert all(row["title"] in output for row in catalog)
    final_network = next(row for row in reversed(catalog) if row["family"] == "network")
    assert final_network["title"] in output
    details = [row for row in nodes(result) if row.get("tagName") == "DETAILS" and row.get("className") == "iw-handoff-step"]
    assert len(details) == len(catalog)
    opened = [row for row in details if row.get("open") is True]
    assert len(opened) == 1 and "SQL 인젝션" in text(opened[0])
    # A manual-only reference never auto-opens as if a detector had selected it.
    manual = next(row for row in catalog if not row["sids"])
    data["handoff"]["handoff"]["suggested_response_template"] = manual["topic"]
    assert not any(row.get("open") is True for row in nodes(render(data)["root"]) if row.get("tagName") == "DETAILS")


def test_browser_catalog_bounds_ids_families_and_literal_text_without_transport():
    from tests.test_investigation_handoff_renderer import model, nodes, render, text
    base = response_template("sqli")
    rows = [{**deepcopy(base), "topic": f"synthetic-{index}", "family": "network",
             "title": f"합성 참고 {index}"} for index in range(33)]
    rows[0]["title"] = "<img src=x onerror=alert(1)> 합성 참고"
    rows[1]["family"] = "unknown"
    rows[2]["topic"] = "<script>"
    rows[3]["topic"] = rows[0]["topic"]
    data = deepcopy(model.__wrapped__())
    data["handoff"]["handoff"].update(response_templates=rows, suggested_response_template=None)
    result = render(data)["root"]
    output = text(result)
    assert rows[0]["title"] in output and "합성 참고 1 " not in output
    assert "합성 참고 2 " not in output and "합성 참고 3 " not in output
    assert "합성 참고 31" in output and "합성 참고 32" not in output
    details = [row for row in nodes(result) if row.get("tagName") == "DETAILS" and row.get("className") == "iw-handoff-step"]
    assert len(details) == 29
