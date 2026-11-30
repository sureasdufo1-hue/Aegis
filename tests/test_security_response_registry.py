"""Catalog registration and routing checks use synthetic inputs only."""
import json
import re
from pathlib import Path

import pytest

from analyzer.ai.gateway.backend import _investigation_scope
from analyzer.ai.security_response_templates import (
    MAX_CHAT_TEMPLATES,
    SECTIONS,
    chat_template_selection,
    template_catalog,
    template_for_observation,
)

ROOT = Path(__file__).resolve().parents[1]


def prompt(text):
    return json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
        "messages": [{"role": "user", "content": text}]}, ensure_ascii=False)


def test_registered_catalog_is_complete_bounded_and_all_sid_links_exist_in_owned_rules():
    rows = template_catalog()
    assert 18 <= len(rows) <= 32 and len({row["topic"] for row in rows}) == len(rows)
    source = "\n".join(path.read_text(encoding="utf-8-sig") for path in (ROOT / "suricata/rules").glob("*.rules"))
    owned = {int(value) for value in re.findall(r"\bsid:(\d+);", source)}
    assigned = []
    for row in rows:
        assert row["family"] in {"web", "network"}
        assert row["registration_status"] == "REGISTERED_REFERENCE"
        assert row["review_status"] == "DRAFT_REFERENCE" and row["operational_approval"] is False
        assert row["model_trained"] is False and row["applied"] is False
        assert all(type(row[key]) is str and row[key] for key, _ in SECTIONS)
        assert row["source"].startswith("https://") and row["aliases"]
        assert set(row["sids"]) <= owned
        assigned += row["sids"]
    assert len(assigned) == len(set(assigned))
    assert 9000020 not in assigned  # A connectivity diagnostic is not an ICMP flood.


@pytest.mark.parametrize("question,topic", [
    ("SSRF가 의심될 때 확인 근거는?", "ssrf"),
    ("CC어택 대응 방법", "cc_attack"),
    ("Slowloris는 어떤 서버 설정을 확인하나요?", "slowloris"),
    ("포트 스캔 조사", "port_scan"),
    ("SYN flood 대응", "syn_flood"),
    ("ICMP flood 검토", "icmp_flood"),
    ("DNS tunneling 조사", "dns_tunneling"),
])
def test_explicit_topics_with_korean_particles_select_correct_reference_and_neutral_model_scope(question, topic):
    selected = chat_template_selection(prompt(question))
    assert [row["topic"] for row in selected["selected"]] == [topic]
    assert not selected["omitted"] and _investigation_scope(prompt(question)) == "template"


def test_large_request_is_bounded_and_omissions_are_explicit_not_hidden():
    selection = chat_template_selection(prompt("SQLi XSS CSRF SSRF Slowloris CC어택 포트 스캔"))
    assert len(selection["selected"]) == MAX_CHAT_TEMPLATES
    assert len(selection["omitted"]) >= 4
    assert {row["topic"] for row in selection["selected"]}.isdisjoint(row["topic"] for row in selection["omitted"])


def test_ssrf_cc_slowloris_manual_references_do_not_claim_new_detectors():
    rows = {row["topic"]: row for row in template_catalog()}
    for topic in ("ssrf", "cc_attack", "slowloris"):
        assert rows[topic]["sids"] == []
        assert rows[topic]["detection_link"] == "MANUAL_REFERENCE_NO_DETECTOR"
    native = {"agent_id": "001", "agent_name": "soc-sensor", "manager_name": "soc-wazuh-manager", "sid": 9000020}
    assert template_for_observation(native) is None
    assert template_for_observation({**native, "sid": 9000001})["topic"] == "port_scan"


def test_gateway_reports_omitted_topics_and_preserves_primary_model_assessment(monkeypatch):
    from analyzer.ai.gateway.backend import OwnedOllamaBackend
    from tests.test_gateway_backend import configured, investigation_result
    selected, calls = configured(monkeypatch, result=investigation_result())
    output = OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(
        prompt("SSRF XSS CSRF Slowloris CC어택"), trace_id="synthetic")
    assert len(calls) == 1 and "최대 3종" in output.content and "생략" in output.content
    assert output.content.startswith("판정 대상: 합성 자산 영향 검토")
    assert "server" not in json.loads(calls[0][1]["prompt"])  # No fabricated asset/tool result.


@pytest.mark.parametrize("confirmed", ["GET/POST/123/200/1024", "합성 제보 METHOD/SID/STATUS/LENGTH"])
def test_fabricated_numeric_coordinates_and_schema_placeholders_are_rejected_not_repaired(monkeypatch, confirmed):
    from analyzer.ai.gateway.backend import GatewayBackendUnavailable, OwnedOllamaBackend
    from tests.test_gateway_backend import configured, investigation_result
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed=confirmed))
    with pytest.raises(GatewayBackendUnavailable):
        OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(
            prompt("합성 SSRF 제보만 있고 서버 발신 기록은 없습니다."), trace_id="synthetic")
    assert len(calls) == 1


def test_new_topics_do_not_receive_other_topics_schema_examples_and_supplied_values_survive(monkeypatch):
    from analyzer.ai.gateway.backend import OwnedOllamaBackend
    from tests.test_gateway_backend import configured, investigation_result
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="합성 HTTP200 관측"))
    result = OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(
        prompt("합성 SSRF 제보와 HTTP200 관측만 제공됩니다."), trace_id="synthetic")
    assert "확정 사실: 합성 HTTP200 관측" in result.content
    assert "METHOD/SID/STATUS/LENGTH" not in calls[0][1]["system"]
    assert "TOPIC sqli" not in calls[0][1]["system"]


def test_multi_message_fallback_does_not_prescribe_sql_evidence_for_generic_http():
    from analyzer.ai.gateway.backend import _investigation_system
    value = json.loads(prompt("XSS의 HTTP200 관측을 조사해주세요."))
    value["messages"].insert(0, {"role": "user", "content": "웹 보안 조사"})
    system = _investigation_system(json.dumps(value))
    assert "assessment: SQL 실행 미확인" not in system
