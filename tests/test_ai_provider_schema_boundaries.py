"""SYNTHETIC schema/fixture checks; never model or runtime evidence."""
import json

import pytest
from pydantic import ValidationError

from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.providers.mock_provider import MockLLMProvider
from analyzer.ai.schemas.analysis import (
    AIIncidentAnalysis,
    AnalysisStatus,
    AttackTechniqueMapping,
    KnowledgeCitation,
    RiskAssessment,
)


def test_missing_conclusions_remain_pending_and_unknown():
    analysis = AIIncidentAnalysis(incident_id="SYNTHETIC-1")
    assert analysis.analysis_status == AnalysisStatus.PENDING
    assert analysis.summary is None
    assert analysis.risk_assessment is None
    assert analysis.observed_facts == analysis.attack_mapping == analysis.knowledge_refs == []
    assert analysis.recommended_actions == []
    assert analysis.model_info == {}
    assert analysis.generated_at.tzinfo is not None
    assert RiskAssessment().model_dump() == {
        "level": None, "rationale": None, "blast_radius": None, "data_loss_risk": None,
    }


def test_optional_metadata_does_not_create_confidence_relevance_or_safe_data_loss():
    mapping = AttackTechniqueMapping(technique_id="T1190")
    citation = KnowledgeCitation(document_title="SYNTHETIC fixture", chunk_id="fixture-1", file_path="fixture.md")
    assert mapping.technique_name is mapping.tactic is mapping.confidence is None
    assert mapping.grounded_in_evidence == []
    assert citation.relevance_score is citation.key_takeaway is citation.sha256 is citation.source_version is None
    assert RiskAssessment(data_loss_risk=False).data_loss_risk is False
    response = ProviderResponse(analysis=AIIncidentAnalysis(incident_id="SYNTHETIC-1"), model_name="fixture-only")
    assert response.tokens_used is response.latency_ms is response.raw_output is None


@pytest.mark.parametrize("payload", [
    {"unexpected": True}, {"incident_id": 12}, {"summary": False},
    {"observed_facts": "one fact"}, {"observed_facts": [123]},
    {"attack_mapping": ["T1190"]}, {"knowledge_refs": ["fixture-1"]},
    {"risk_assessment": {"data_loss_risk": "false"}},
    {"risk_assessment": {"level": "urgent"}},
    {"analysis_status": "probably complete"},
    {"attack_mapping": [{"technique_id": "T1190", "confidence": "VERY_HIGH"}]},
    {"knowledge_refs": [{"document_title": "fixture", "chunk_id": "f", "file_path": "f", "relevance_score": True}]},
    {"knowledge_refs": [{"document_title": "fixture", "chunk_id": "f", "file_path": "f", "sha256": "not-a-hash"}]},
])
def test_analysis_rejects_extra_or_invalid_shapes(payload):
    raw = {"incident_id": "SYNTHETIC-1", **payload}
    with pytest.raises(ValidationError):
        AIIncidentAnalysis.model_validate_json(json.dumps(raw), strict=True)


def test_json_preserves_explicit_nullable_values_and_hash_version():
    raw = {"incident_id": "SYNTHETIC-1", "analysis_status": "partial",
           "risk_assessment": {"level": "LOW", "data_loss_risk": None},
           "knowledge_refs": [{"document_title": "SYNTHETIC", "chunk_id": "f", "file_path": "fixture.md",
                               "sha256": "a" * 64, "source_version": "fixture-v1"}]}
    analysis = AIIncidentAnalysis.model_validate_json(json.dumps(raw), strict=True)
    assert analysis.analysis_status == AnalysisStatus.PARTIAL
    assert analysis.risk_assessment.data_loss_risk is None
    assert analysis.knowledge_refs[0].source_version == "fixture-v1"


def test_mock_is_input_independent_pending_fixture_without_fabricated_claims():
    provider = MockLLMProvider()
    result = provider.analyze_incident("SYNTHETIC-1", "SQL attack", "reverse shell",
                                       "9010001 src=10.1.2.3 dst=10.4.5.6 port=4444", "EV-INVENTED")
    other = provider.analyze_incident("SYNTHETIC-1", "", "", "", "")
    analysis = result.analysis
    assert analysis.analysis_status == AnalysisStatus.PENDING
    assert analysis.summary is None and analysis.risk_assessment is None
    assert analysis.observed_facts == analysis.hypotheses == analysis.attack_mapping == []
    assert analysis.evidence_refs == analysis.knowledge_refs == []
    assert analysis.recommended_actions == analysis.recommended_investigations == []
    assert analysis.model_info["is_mock"] is True
    assert analysis.model_info["model_executed"] is False
    assert analysis.model_info["execution_mode"] == "FIXTURE_ONLY"
    assert analysis.model_info["fallback_used"] is False
    assert result.tokens_used is result.latency_ms is result.raw_output is None
    assert analysis.model_dump(exclude={"generated_at"}) == other.analysis.model_dump(exclude={"generated_at"})
    assert "10.1.2.3" not in analysis.model_dump_json()


@pytest.mark.parametrize("field,value", [("tokens_used", False), ("tokens_used", -1), ("latency_ms", float("nan"))])
def test_provider_execution_metadata_rejects_invalid_numbers(field, value):
    with pytest.raises(ValidationError):
        ProviderResponse(analysis=AIIncidentAnalysis(incident_id="SYNTHETIC-1"), model_name="fixture", **{field: value})
