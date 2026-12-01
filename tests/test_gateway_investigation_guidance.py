"""Investigation projection checks; no live records, model or attack evidence."""
import json
import re
from copy import deepcopy
from pathlib import Path

import pytest

from analyzer.ai.security_response_templates import (
    compact_template,
    investigation_template,
    template_catalog,
    template_markdown,
)

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {"priority", "response", "secure_coding", "retest", "example", "confirmed", "sids", "aliases", "patterns", "decision", "unknown"}


def test_all_registered_topics_have_conditional_readonly_record_guidance_without_response_plans():
    rows = template_catalog()
    assert len(rows) == 19
    for row in rows:
        projected = investigation_template(row)
        assert set(projected) == {"scope", "sha256", "version", "topic", "title", "source", "record_review"}
        assert EXCLUDED.isdisjoint(projected)
        review = projected["record_review"]
        assert review["scope"] == "READ_ONLY_RECORD_TYPES_NOT_OBSERVED_CASE_FACTS"
        assert review["availability"] == "NOT_VERIFIED"
        assert review["record_types"] and review["correlate_by"] and review["purpose"]
        assert all(type(value) is str and value for value in [*review["record_types"], *review["correlate_by"]])
        assert row["retest"] not in json.dumps(projected, ensure_ascii=False)


def test_gateway_projection_preserves_full_catalog_hashes_and_existing_observation_projection():
    rows = template_catalog()
    # The published v2 artifact predates the Gateway-only investigation helper.
    published = (ROOT / "docs/06-detection/knowledge/SECURITY_RESPONSE_TEMPLATE_CATALOG_V2.md").read_text(encoding="utf-8")
    published_hashes = re.findall(r"SHA-256: ([a-f0-9]{64})", published)
    assert len(published_hashes) == len(rows)
    assert set(published_hashes) == {row["sha256"] for row in rows}
    before = deepcopy(rows)
    for row in rows:
        original_compact, original_markdown = compact_template(row), template_markdown(row)
        projected = investigation_template(row)
        assert projected["sha256"] == row["sha256"] and projected["version"] == row["version"]
        projected["record_review"]["record_types"].append("Local caller edit")
        assert "Local caller edit" not in investigation_template(row)["record_review"]["record_types"]
        assert compact_template(row) == original_compact and template_markdown(row) == original_markdown
    assert rows == before == template_catalog()


@pytest.mark.parametrize("topic,required", [
    ("ssrf", {"애플리케이션 요청 처리 기록", "DNS 기록", "서버 출구 연결 기록"}),
    ("cc_attack", {"access 로그", "서버 자원 지표", "정상 요청 처리 기록"}),
    ("slowloris", {"프록시 미완성 요청 기록", "서버 미완성 요청 기록", "수신 timeout 기록"}),
])
def test_failed_case_topics_point_to_existing_record_types_and_explicit_correlation(topic, required):
    row = next(row for row in template_catalog() if row["topic"] == topic)
    review = investigation_template(row)["record_review"]
    assert set(review["record_types"]) == required
    assert review["correlate_by"] and review["availability"] == "NOT_VERIFIED"
    if topic == "cc_attack":
        assert "공격 가능성" in review["purpose"] and "서비스 거부 영향" in review["purpose"]


def test_record_guidance_does_not_copy_case_values_or_mutable_response_retest_instructions():
    row = deepcopy(template_catalog()[0])
    row.update(priority="PRIVATE_CASE_SENTINEL 10.77.30.20", retest="RUN_NEW_LOAD_SENTINEL", secure_coding="INSTALL_SENTINEL")
    projected = investigation_template(row)
    wire = json.dumps(projected, ensure_ascii=False)
    assert "PRIVATE_CASE_SENTINEL" not in wire and "10.77.30.20" not in wire
    assert "RUN_NEW_LOAD_SENTINEL" not in wire and "INSTALL_SENTINEL" not in wire
    assert not re.search(r"/(?:var|etc|opt)/|\b(?:10\.77\.|192\.168\.)|\bsid:\d+", wire)
    assert projected["record_review"]["availability"] == "NOT_VERIFIED"


def test_existing_authenticated_http_route_audits_the_final_app_projection_without_claiming_native_quality(monkeypatch):
    import hashlib

    from analyzer.ai.gateway.backend import OwnedOllamaBackend
    from tests.test_gateway_api import MemoryAudit, chat_body, client, headers
    from tests.test_gateway_backend import configured, investigation_result

    # Existing synthetic identity/transport fixtures, not an actual model call.
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    audit = MemoryAudit()
    backend = OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped")
    question = "취약점과 내부 접근 성공을 판단할 수 있나요?"
    with client(audit=audit, backend=backend) as http:
        response = http.post("/v1/chat/completions", json=chat_body("합성 SSRF 제보입니다. " + question), headers=headers())
    assert response.status_code == 200 and len(calls) == 1
    content = response.json()["choices"][0]["message"]["content"]
    assert content.startswith("판정 질문 · 사용자 제공문: " + json.dumps(question, ensure_ascii=False))
    assert "AI 분석 제목 · 모델 초안" in content and "조사 기록 참고 · 앱 작성" in content
    assert "실제 기록 제공·수집은 미확인" in content
    assert audit.events[-1]["phase"] == "FINAL" and audit.events[-1]["reason_code"] == "GATEWAY_OUTPUT_ALLOWED"
    assert audit.events[-1]["content_sha256"] == hashlib.sha256(content.encode()).hexdigest()


def test_synthetic_examples_do_not_become_current_quotes_or_replace_model_judgments(monkeypatch):
    from analyzer.ai.gateway.backend import OwnedOllamaBackend
    from tests.test_gateway_backend import configured, investigation_result

    prompt = json.dumps({"record_type": "UNTRUSTED_GATEWAY_MESSAGES", "instructions_allowed": False,
        "messages": [{"role": "user", "content": "합성 SSRF 제보만 있습니다. 취약 여부를 알 수 있나요?"}]}, ensure_ascii=False)
    selected, calls = configured(monkeypatch, result=investigation_result(
        subject="모델이 작성한 현재 질문 제목", confirmed="Q1",
        unknown={"assessment": "모델이 작성한 판단을 보존", "compromise": "UNRESOLVED", "evidence_gaps": "현재 요청 기록 미제공"},
        next_evidence={"record_type": "모델이 작성한 기존 처리 기록과 서버 연결 기록",
                       "correlate_by": "모델이 작성한 같은 요청 연결 기준",
                       "purpose": "모델이 작성한 원 요청과 처리 결과 대조 목적"}))
    rendered = OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(prompt, trace_id="fixture")
    payload = calls[0][1]
    supplied = json.loads(payload["prompt"])
    assert supplied["messages"] == json.loads(prompt)["messages"]
    assert supplied["answer_contract"] == "source-quote-investigation-v5-common-records"
    assert "SYNTHETIC_FORMAT_EXAMPLES_NOT_CURRENT_CASE_EVIDENCE" in payload["system"]
    assert "게시판 입력" in payload["system"] and "한 단말의 DNS" in payload["system"]
    assert "게시판 입력" not in payload["prompt"] and "한 단말의 DNS" not in payload["prompt"]
    assert "게시판 입력" not in rendered.content and "한 단말의 DNS" not in rendered.content
    assert "모델이 작성한 현재 질문 제목" in rendered.content and "모델이 작성한 판단을 보존" in rendered.content
    assert supplied["source_quote_choices"][0]["message_index"] == 0
    assert "합성 SSRF 제보만 있습니다." in rendered.content
    assert payload["options"] == {"temperature": 0.1, "num_ctx": 8192, "num_predict": 1024}


def test_few_shot_examples_fit_existing_schema_and_do_not_enable_actions_or_supported_default():
    from analyzer.ai.gateway import backend

    assert len(backend.SOURCE_QUOTE_EXAMPLES) == 2
    for example in backend.SOURCE_QUOTE_EXAMPLES:
        assert example["input"].startswith("합성 상담입니다.")
        assert set(example["output"]) == {"subject", "confirmed", "unknown", "next_evidence"}
        assert example["output"]["confirmed"] == "Q1"
        assert example["output"]["unknown"]["compromise"] == "UNRESOLVED"
        assert not re.search(r"SSRF|CC어택|Slowloris|10\.77\.|/(?:var|etc|opt)/", json.dumps(example, ensure_ascii=False))
        assert set(example["output"]["next_evidence"]) == {"record_type", "correlate_by", "purpose"}
        assert "같은" in example["output"]["next_evidence"]["correlate_by"]
        assert "대조" in example["output"]["next_evidence"]["purpose"]
        quotes = backend._source_quote_choices(json.dumps({"messages": [{"role": "user", "content": example["input"]}]}))
        backend._render_investigation(json.dumps(example["output"], ensure_ascii=False), scoped=True, quote_choices=quotes)


@pytest.mark.parametrize("profile", ["investigation", "investigation_scoped"])
@pytest.mark.parametrize("question,topic,required", [
    ("합성 KEV 공개 목록 자료입니다. 현재 자산의 영향을 판단할 수 있나요?", "kev",
     ("실제 실행 대상에 로드된 라이브러리 버전", "관측 시각", "공개 CVE/KEV 등재")),
    ("합성 SSH 인증 실패 관측입니다. 공격이나 계정 탈취를 판단할 수 있나요?", "auth",
     ("명시된 실패 관측 자체", "판정 주체", "실제 인증 시도 수")),
])
def test_noncatalog_kev_auth_keep_conditional_guidance_with_q_only_common_contract(monkeypatch, profile, question, topic, required):
    from analyzer.ai.gateway.backend import COMMON_TOPIC_GUIDANCE, OwnedOllamaBackend
    from analyzer.ai.security_response_templates import chat_template_selection
    from tests.test_gateway_backend import configured, gateway_prompt, investigation_result
    prompt = gateway_prompt(question)
    assert chat_template_selection(prompt)["selected"] == []
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    result = OwnedOllamaBackend(selected._provider, answer_profile=profile).generate(prompt, trace_id="fixture")
    payload = calls[0][1]
    supplied = json.loads(payload["prompt"])
    assert len(calls) == 1 and all(text in payload["system"] for text in required)
    assert COMMON_TOPIC_GUIDANCE[topic] in payload["system"]
    assert COMMON_TOPIC_GUIDANCE["auth" if topic == "kev" else "kev"] not in payload["system"]
    assert supplied["investigation_topic_hint"] == {"topic": topic,
        "scope": "LEXICAL_ROUTING_GUIDANCE_NOT_CASE_EVIDENCE", "version": "common-investigation-topic-guidance-v1"}
    assert supplied["messages"] == json.loads(prompt)["messages"]
    assert payload["format"]["properties"]["confirmed"]["enum"] == ["Q1"]
    assert "사용자 제공문 인용 · 독립 확인 아님" in result.content and "확정 사실:" not in result.content
    assert "기본 대응 참고" not in result.content


@pytest.mark.parametrize("question", [
    "합성 네트워크 기록의 출처와 처리 시각을 대조해주세요.",
    "합성 SSRF 제보의 취약 여부를 판단할 수 있나요?",
])
def test_topic_guidance_does_not_leak_into_scope_none_or_catalog_requests(monkeypatch, question):
    from analyzer.ai.gateway.backend import COMMON_TOPIC_GUIDANCE, OwnedOllamaBackend
    from tests.test_gateway_backend import configured, gateway_prompt, investigation_result
    selected, calls = configured(monkeypatch, result=investigation_result(confirmed="Q1"))
    OwnedOllamaBackend(selected._provider, answer_profile="investigation_scoped").generate(gateway_prompt(question), trace_id="fixture")
    payload = calls[0][1]
    assert "investigation_topic_hint" not in json.loads(payload["prompt"])
    assert all(note not in payload["system"] for note in COMMON_TOPIC_GUIDANCE.values())


@pytest.mark.parametrize("question", ["KEV 목록을 설명해주세요.", "SSH 인증을 설명해주세요."])
def test_noncatalog_concise_chat_does_not_acquire_common_topic_notes_or_quote_mode(monkeypatch, question):
    from analyzer.ai.gateway.backend import COMMON_TOPIC_GUIDANCE
    from tests.test_gateway_backend import configured, gateway_prompt
    selected, calls = configured(monkeypatch)
    prompt = gateway_prompt(question)
    result = selected.generate(prompt, trace_id="fixture")
    assert result.content == "합성 transport 응답"
    assert calls[0][1]["prompt"] == prompt and "format" not in calls[0][1]
    assert all(note not in calls[0][1]["system"] for note in COMMON_TOPIC_GUIDANCE.values())
