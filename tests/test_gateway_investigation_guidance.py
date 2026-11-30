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
