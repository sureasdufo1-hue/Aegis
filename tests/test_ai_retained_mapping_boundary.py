"""SYNTHETIC software fixtures only; no model/native or semantic PASS proof."""
import json
from datetime import UTC, datetime

import pytest

from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.schemas.analysis import AIIncidentAnalysis, AttackTechniqueMapping
from analyzer.detection.correlation_engine import Incident
from analyzer.models import DataProvenance, NormalizedAlert


class EmptyRetriever:
    def retrieve_for_incident(self, **_kwargs):
        return "", []


class FixtureProvider:
    def __init__(self, technique=None):
        self.technique, self.calls, self.original = technique, 0, None

    def analyze_incident(self, **kwargs):
        self.calls += 1
        policy = json.loads(kwargs["evidence_context"]).get("reviewed_output_contract")
        output = {}
        if policy is not None:
            output = {"analysis_status": "partial", "summary": "제공된 합성 자료에 대한 검토 전 조사 초안입니다.",
                      "observed_facts": [policy["observed_facts"][0]["text"]],
                      "unknowns": [policy["unknowns"][0]],
                      "recommended_investigations": [policy["recommended_investigations"][0]["text"]]}
            if policy["case_id"] == "diagnostic-20261124":
                output["summary"] = policy["summary_choices"][0]
        self.original = AIIncidentAnalysis(
            incident_id=kwargs["incident_id"],
            attack_mapping=[] if self.technique is None else [AttackTechniqueMapping(
                technique_id=self.technique, grounded_in_evidence=["SYNTHETIC-EVIDENCE"]
            )],
            evidence_refs=["SYNTHETIC-EVIDENCE"],
            model_info={"model_executed": False, "is_mock": True, "fixture_only": True},
            **output,
        )
        return ProviderResponse(analysis=self.original, model_name="SYNTHETIC-FIXTURE-NO-MODEL")


def card(case_id):
    return {
        "case_id": case_id, "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
        "origin": "HISTORICAL_MEASURED", "generator": "REVIEWED_CASE_PROJECTION",
        "model_executed": False,
        # Shape fixtures only: not evidence admission or actual case facts.
        "facts": [{"text": "검토 형태 검사용 합성 사실 문장입니다.", "evidence_refs": ["SYNTHETIC-EVIDENCE"]}],
        "unknowns": ["합성 입력에서 실제 행위 매핑은 확인되지 않았습니다."],
        "next_investigations": [{"text": "제공된 합성 근거를 읽기 전용으로 대조합니다.",
                                  "evidence_refs": ["SYNTHETIC-EVIDENCE"]}],
        "review": {"verdict": "BENIGN", "classification_verdict":
                   "FALSE_POSITIVE" if case_id == "diagnostic-20261124" else None},
    }


@pytest.mark.parametrize("case_id,technique", [
    ("web-sql-20261125", "T1190"), ("diagnostic-20261124", "T1046"),
])
def test_reviewed_case_rejects_unsupported_mapping_even_with_existing_reference(case_id, technique):
    provider = FixtureProvider(technique)
    driver = AIOrchestrator(provider=provider, retriever=EmptyRetriever())
    prepared = driver.prepare_reviewed_case(card(case_id))
    assert prepared["verified_attack_technique_ids"] == []
    assert provider.calls == 0
    with pytest.raises(AIAnalysisUnavailable, match="^AI_RESULT_UNSUPPORTED_ATTACK_MAPPING$"):
        driver.analyze_reviewed_case(card(case_id))
    assert provider.calls == 1
    # Reject the whole output, preserving the original instead of deleting a mapping.
    assert provider.original.attack_mapping[0].technique_id == technique
    assert provider.original.attack_mapping[0].grounded_in_evidence == ["SYNTHETIC-EVIDENCE"]
    assert provider.original.model_info == {"model_executed": False, "is_mock": True, "fixture_only": True}


@pytest.mark.parametrize("case_id", ["web-sql-20261125", "diagnostic-20261124"])
def test_empty_mapping_remains_acceptable_draft_without_changing_review(case_id):
    source = card(case_id)
    provider = FixtureProvider()
    analysis, approvals = AIOrchestrator(provider=provider, retriever=EmptyRetriever()).analyze_reviewed_case(source)
    assert analysis.attack_mapping == [] and approvals == []
    assert analysis.model_info["review_status"] == "NOT_REVIEWED"
    assert source["review"] == {"verdict": "BENIGN", "classification_verdict":
                                "FALSE_POSITIVE" if case_id == "diagnostic-20261124" else None}


def test_generic_normalized_incident_retains_existing_mapping_reference_contract():
    when = datetime(2026, 11, 26, tzinfo=UTC)
    alert = NormalizedAlert(id="SYNTHETIC-EVIDENCE", signature="SYNTHETIC fixture", sid=1,
        timestamp=when, src_ip="10.77.20.20", dst_ip="10.77.30.20", data_provenance=DataProvenance.SYNTHETIC)
    incident = Incident(incident_id="SYNTHETIC-INCIDENT", src_ip=alert.src_ip, target_ips=[alert.dst_ip],
        attack_stages=[], alerts=[alert], start_time=when, last_seen=when,
        highest_severity=alert.severity, verdict="UNRESOLVED")
    provider = FixtureProvider("T1046")
    analysis, approvals = AIOrchestrator(provider=provider, retriever=EmptyRetriever()).investigate_incident(incident)
    assert analysis.attack_mapping[0].technique_id == "T1046"
    assert approvals == [] and analysis.model_info["runtime_gate_verified"] is False
