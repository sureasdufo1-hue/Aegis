"""Synthetic case envelopes + fixed repository knowledge; no model invocation."""
import json
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.rag.reviewed_registry import CATALOG_PATH, build_reviewed_retriever

ROOT = Path(__file__).resolve().parents[1]
CATALOG = json.loads((ROOT / CATALOG_PATH).read_text(encoding="utf-8"))
REVIEW_TIME = datetime.fromisoformat(CATALOG["documents"][0]["admission"]["reviewed_at"])


class NoModelCalls:
    def __getattr__(self, name):
        raise AssertionError("Preparation must not inspect or invoke a provider")


def card_for(case_id):
    return {
        "case_id": case_id, "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
        "origin": "HISTORICAL_MEASURED", "generator": "REVIEWED_CASE_PROJECTION",
        "model_executed": False,
        # This is a synthetic envelope, not source admission or a new verdict.
        "facts": [{"text": "합성 Suricata PCAP의 SID 9010001 ACK SQL ICMP 9000020을 시험에 사용합니다.",
                   "evidence_refs": ["EV-SYNTHETIC-PREP"]}],
        "unknowns": ["합성 입력에서 SQL 실행과 현재 운영 배포는 확인되지 않았습니다."],
        "next_investigations": [{"text": "합성 입력의 경보와 원 근거를 읽기 전용으로 대조합니다.",
                                 "evidence_refs": ["EV-SYNTHETIC-PREP"]}],
        "review": {"verdict": "BENIGN", "analyst": None,
                   "classification_verdict": ("FALSE_POSITIVE" if case_id == "diagnostic-20261124" else None),
                   "reason": "합성 fixture의 기존 검토 서술문입니다."},
        "raw_payload": "MUST_NOT_BECOME_INPUT", "local_path": "C:/private/MUST_NOT_BECOME_INPUT",
    }


@pytest.mark.parametrize("case_id,document_id", [
    ("web-sql-20261125", "web-marker-packet-context"),
    ("diagnostic-20261124", "diagnostic-classification-boundary"),
])
def test_preparation_is_json_with_one_case_knowledge_and_no_provider(case_id, document_id):
    retriever = build_reviewed_retriever(case_id=case_id, clock=lambda: REVIEW_TIME + timedelta(seconds=1))
    driver = AIOrchestrator(provider=NoModelCalls(), retriever=retriever)
    prepared = driver.prepare_reviewed_case(card_for(case_id))
    assert prepared["scope"] == "ANALYSIS_ONLY_PREPARATION"
    assert prepared["model_executed"] is False and prepared["runtime_gate_verified"] is False
    assert prepared["model_execution_status"] == "NOT VERIFIED" and prepared["knowledge_status"] == "AVAILABLE"
    assert prepared["provider_input"]["incident_id"] == case_id
    assert prepared["evidence_refs"] == ["EV-SYNTHETIC-PREP"]
    assert prepared["knowledge_refs"]
    assert all(item["chunk_id"].startswith(document_id + "-sec") for item in prepared["knowledge_refs"])
    assert all(item["sha256"] and item["source_version"] for item in prepared["knowledge_refs"])
    assert "MUST_NOT_BECOME_INPUT" not in json.dumps(prepared)
    assert len(prepared["provider_input"]["rag_context"]) <= 8192
    source_review = json.loads(prepared["provider_input"]["user_prompt"])["existing_review_not_to_override"]
    assert source_review["verdict"] == "BENIGN" and source_review["analyst"] is None
    assert source_review["classification_verdict"] == (
        "FALSE_POSITIVE" if case_id == "diagnostic-20261124" else None)
    if case_id == "diagnostic-20261124":
        assert source_review["decision_authority"] == "FOLLOW_UP_CASE_REVIEW"
        assert "reason" not in source_review
        assert card_for(case_id)["review"]["reason"] not in prepared["provider_input"]["user_prompt"]
    else:
        assert source_review == card_for(case_id)["review"]
    json.dumps(prepared, allow_nan=False)


def test_none_provider_can_prepare_but_cannot_infer():
    driver = AIOrchestrator(retriever=build_reviewed_retriever(
        case_id="web-sql-20261125", clock=lambda: REVIEW_TIME + timedelta(seconds=1)))
    assert driver.prepare_reviewed_case(card_for("web-sql-20261125"))["model_executed"] is False
    with pytest.raises(AIAnalysisUnavailable, match="AI_PROVIDER_NOT_CONFIGURED"):
        driver.analyze_reviewed_case(card_for("web-sql-20261125"))


@pytest.mark.parametrize("scope", [None, "diagnostic-20261124"])
def test_registered_global_or_other_case_knowledge_must_not_prepare_web_case(scope):
    driver = AIOrchestrator(retriever=build_reviewed_retriever(
        case_id=scope, clock=lambda: REVIEW_TIME + timedelta(seconds=1)))
    with pytest.raises(AIAnalysisUnavailable, match="AI_CASE_SCOPED_KNOWLEDGE_REQUIRED"):
        driver.prepare_reviewed_case(card_for("web-sql-20261125"))


def test_expired_knowledge_is_not_returned_as_available_preparation():
    driver = AIOrchestrator(retriever=build_reviewed_retriever(
        case_id="web-sql-20261125", clock=lambda: REVIEW_TIME + timedelta(days=30)))
    prepared = driver.prepare_reviewed_case(card_for("web-sql-20261125"))
    assert prepared["knowledge_refs"] == []
    assert prepared["knowledge_status"] == "UNAVAILABLE"
    assert json.loads(prepared["provider_input"]["rag_context"])["admission_result"] == "NO_APPROVED_MATCHING_KNOWLEDGE"


def test_inert_model_manifest_keeps_conflicting_identity_unselected():
    spec = json.loads((ROOT / "docs/ai/local-model-connection.preparation.json").read_text(encoding="utf-8"))
    assert spec["enabled"] is False and spec["model_activation_result"] == "BLOCKED"
    assert spec["endpoint"] == "http://127.0.0.1:11434"
    assert spec["expected_model_name"] is spec["expected_server_version"] is None
    assert spec["authority_decision_reference"] is spec["expected_model_blob_sha256"] is None
    assert spec["fallback_enabled"] is False
