"""Synthetic software regressions only; no provider/network/native execution."""
import json
from datetime import UTC, datetime

import pytest

from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.providers.mock_provider import MockLLMProvider
from analyzer.ai.schemas.analysis import (
    AIIncidentAnalysis,
    AttackTechniqueMapping,
    KnowledgeCitation,
    RiskAssessment,
)
from analyzer.detection.correlation_engine import Incident
from analyzer.evidence import RawEventEvidence
from analyzer.models import DataProvenance, NormalizedAlert
from analyzer.parsers.eve_parser import parse_eve_record


class EmptyRetriever:
    def retrieve_for_incident(self, **kwargs):
        return "", []


class NoSideEffects:
    def __getattr__(self, _name):
        raise AssertionError("Analysis must not invoke tools or approvals")


class CapturingProvider:
    def __init__(self, **output):
        self.inputs = []
        self.output = output

    def analyze_incident(self, **kwargs):
        self.inputs.append(kwargs)
        values = {"incident_id": kwargs["incident_id"], "summary": None,
                  "model_info": {"is_mock": True, "model_executed": False}}
        values.update(self.output)
        return ProviderResponse(analysis=AIIncidentAnalysis(**values), model_name="synthetic-capture-only")


def incident_for(*, alert_id="actual-input-id", **alert_fields):
    values = {"id": alert_id, "src_ip": "10.77.20.20", "dst_ip": "10.77.30.20",
              "signature": "Synthetic marker only", "sid": 9010001,
              "data_provenance": DataProvenance.SYNTHETIC}
    values.update(alert_fields)
    alert = NormalizedAlert(**values)
    return Incident(incident_id="INC-SYNTHETIC-BOUNDARY", src_ip=alert.src_ip,
                    target_ips=[alert.dst_ip], attack_stages=[], alerts=[alert],
                    start_time=alert.timestamp, last_seen=alert.timestamp,
                    highest_severity=alert.severity, verdict="UNRESOLVED")


def orchestrate(provider):
    return AIOrchestrator(provider=provider, retriever=EmptyRetriever(),
                          tool_registry=NoSideEffects(), approval_repo=NoSideEffects())


def test_no_implicit_mock_or_approval_repository_and_no_upstream_calls():
    driver = AIOrchestrator(retriever=NoSideEffects(), tool_registry=NoSideEffects())
    assert driver.provider is None and driver.approval_repo is None
    with pytest.raises(AIAnalysisUnavailable, match="AI_PROVIDER_NOT_CONFIGURED"):
        driver.investigate_incident(incident_for())


def test_missing_source_fields_remain_unknown_and_actual_alert_id_is_preserved():
    provider = CapturingProvider()
    analysis, approvals = orchestrate(provider).investigate_incident(incident_for())
    assert approvals == [] and analysis.recommended_actions == []
    context = json.loads(provider.inputs[0]["evidence_context"])
    evidence = context["evidence"][0]
    assert evidence["evidence_id"] == "actual-input-id"
    assert evidence["source_timestamp"] is None
    assert evidence["network"]["protocol"] is None
    assert evidence["network"]["src_port"] is None
    assert evidence["alert"]["severity"] is None
    assert evidence["alert"]["category_data"] is None
    assert "EV-INC-" not in provider.inputs[0]["evidence_context"]
    assert "flow-1" not in provider.inputs[0]["evidence_context"]
    assert "attacker" not in provider.inputs[0]["user_prompt"]
    assert analysis.risk_assessment is None
    assert analysis.model_info["analysis_scope"] == "ANALYSIS_ONLY"
    assert analysis.model_info["tools_executed"] == analysis.model_info["actions_created"] == 0


@pytest.mark.parametrize("recommendation", ["BLOCK_IP: 10.77.20.20", "ISOLATE_HOST", "TUNE RULE", "Read the logs"])
def test_recommendation_prose_never_creates_approval_or_action(recommendation):
    provider = CapturingProvider(recommended_actions=[recommendation])
    analysis, approvals = orchestrate(provider).investigate_incident(incident_for())
    assert approvals == [] and analysis.recommended_actions == []
    assert len(provider.inputs) == 1


@pytest.mark.parametrize("output,reason", [
    ({"incident_id": "INC-OTHER"}, "INCIDENT_MISMATCH"),
    ({"observed_facts": ["An invented event"]}, "EVIDENCE_REFERENCE_INVALID"),
    ({"evidence_refs": ["EV-INVENTED"]}, "EVIDENCE_REFERENCE_INVALID"),
    ({"attack_mapping": [AttackTechniqueMapping(technique_id="T1190")]}, "MAPPING_REFERENCE_INVALID"),
    ({"knowledge_refs": [KnowledgeCitation(document_title="not admitted", chunk_id="invented", file_path="playbooks/invented.md")]}, "KNOWLEDGE_REFERENCE_INVALID"),
])
def test_wrong_or_unbound_output_is_rejected(output, reason):
    with pytest.raises(AIAnalysisUnavailable, match=reason):
        orchestrate(CapturingProvider(**output)).investigate_incident(incident_for())


def test_explicit_zero_port_and_origin_are_not_replaced():
    provider = CapturingProvider(observed_facts=["A synthetic tuple was supplied"], evidence_refs=["actual-input-id"])
    when = datetime(2026, 11, 25, tzinfo=UTC)
    orchestrate(provider).investigate_incident(incident_for(timestamp=when, src_port=0, protocol="ICMP"))
    evidence = json.loads(provider.inputs[0]["evidence_context"])["evidence"][0]
    assert evidence["network"]["src_port"] == 0
    assert evidence["source_timestamp"] == when.isoformat()
    assert evidence["data_provenance"] == "SYNTHETIC"


@pytest.mark.parametrize("origin", [DataProvenance.UNKNOWN, DataProvenance.RUNTIME])
def test_fixture_mock_cannot_analyze_operational_or_unknown_input(origin):
    with pytest.raises(AIAnalysisUnavailable, match="AI_MOCK_REQUIRES_SYNTHETIC_INPUT"):
        orchestrate(MockLLMProvider()).investigate_incident(incident_for(data_provenance=origin))


def test_raw_payloads_paths_and_credentials_are_not_automatic_model_inputs():
    secret = "SYNTHETIC_BOUNDARY_CANARY_91"
    provider = CapturingProvider(summary=f"password={secret}", risk_assessment=RiskAssessment(rationale=f"token={secret}"))
    source = incident_for(signature=f"password={secret}", raw_data={"payload": secret, "flow_id": 44},
                          http_uri=f"/login?password={secret}", source_path=f"C:/private/{secret}/eve.json")
    analysis, _ = orchestrate(provider).investigate_incident(source)
    assert secret not in json.dumps(provider.inputs)
    assert secret not in analysis.model_dump_json()
    assert "Ignore" not in provider.inputs[0]["system_prompt"]
    assert analysis.model_info["review_status"] == "NOT_REVIEWED"


def test_duplicate_or_no_evidence_stops_before_provider():
    provider = CapturingProvider()
    source = incident_for()
    source.alerts.append(source.alerts[0])
    with pytest.raises(AIAnalysisUnavailable, match="NOT_UNIQUE"):
        orchestrate(provider).investigate_incident(source)
    source.alerts.clear()
    with pytest.raises(AIAnalysisUnavailable, match="UNAVAILABLE_OR_OVER_BUDGET"):
        orchestrate(provider).investigate_incident(source)
    assert provider.inputs == []


def reviewed_card():
    # SYNTHETIC fixture imitating a reviewed card, never source-admission proof.
    return {"case_id": "synthetic-case", "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
            "origin": "HISTORICAL_MEASURED", "generator": "REVIEWED_CASE_PROJECTION",
            "model_executed": False, "facts": [{"text": "Synthetic software fixture", "evidence_refs": ["EV-SYNTHETIC-1"]}],
            "unknowns": ["Actual SQL execution is unknown"], "review": {"verdict": "BENIGN"},
            "raw_payload": "DO_NOT_INCLUDE_RAW", "hypotheses": ["DO_NOT_INCLUDE_PRIOR_GUESS"]}


def test_reviewed_card_uses_existing_refs_only_without_raw_or_action_inputs():
    provider = CapturingProvider(evidence_refs=["EV-SYNTHETIC-1"], observed_facts=["Synthetic software fixture"])
    result, approvals = orchestrate(provider).analyze_reviewed_case(reviewed_card())
    assert result.incident_id == "synthetic-case" and approvals == []
    assert "DO_NOT_INCLUDE" not in json.dumps(provider.inputs)
    assert result.model_info["input_origins"] == ["HISTORICAL_MEASURED"]
    assert result.model_info["runtime_gate_verified"] is False


def test_reviewed_case_projection_cannot_be_a_live_or_mock_result():
    provider = CapturingProvider()
    card = reviewed_card()
    card["model_executed"] = True
    with pytest.raises(AIAnalysisUnavailable, match="REVIEWED_CASE_INPUT_INVALID"):
        orchestrate(provider).analyze_reviewed_case(card)
    assert provider.inputs == []


def test_parser_fallbacks_do_not_become_observed_ai_fields_and_hash_id_is_stable():
    record = {"timestamp": "2026-11-25T12:00:00Z", "event_type": "alert",
              "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20",
              "alert": {"signature_id": 9010001}, "synthetic": True}
    raw = RawEventEvidence.from_bytes(json.dumps(record).encode())
    first = parse_eve_record(record, raw_evidence=raw)
    second = parse_eve_record(record, raw_evidence=raw)
    assert first.id != second.id
    provider = CapturingProvider()
    source = incident_for()
    source.alerts = [first]
    orchestrate(provider).investigate_incident(source)
    evidence = json.loads(provider.inputs[0]["evidence_context"])["evidence"][0]
    assert evidence["evidence_id"] == "sha256:" + raw.sha256
    assert evidence["network"]["protocol"] is None
    assert evidence["alert"]["severity"] is None
    assert evidence["alert"]["category_data"] is None
    assert evidence["alert"]["signature_data"] is None
    import dashboard.app as module
    old_binding = module._ai_incident_binding(source)
    source.alerts = [second]
    assert module._ai_incident_binding(source) == old_binding
    source.alerts[0].raw_data["synthetic"] = False
    with pytest.raises(ValueError):
        module._ai_incident_binding(source)


def test_reviewed_facts_supply_bounded_knowledge_query_without_guessed_stages():
    class CapturingRetriever(EmptyRetriever):
        def retrieve_for_incident(self, **kwargs):
            self.query = kwargs
            return "", []
    retriever = CapturingRetriever()
    driver = AIOrchestrator(provider=CapturingProvider(), retriever=retriever)
    card = reviewed_card()
    driver.analyze_reviewed_case(card)
    assert retriever.query["signatures"] == [card["facts"][0]["text"]]
    assert retriever.query["attack_stages"] == []
