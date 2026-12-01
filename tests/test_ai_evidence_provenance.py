"""Synthetic regression inputs for the AI evidence origin boundary; no live provider."""

import json
from datetime import UTC, datetime

import pytest

from analyzer.ai.orchestrator import AIAnalysisUnavailable, AIOrchestrator
from analyzer.ai.providers.base import ProviderResponse
from analyzer.ai.schemas.analysis import AIIncidentAnalysis, RiskAssessment
from analyzer.ai.schemas.evidence import (
    AlertMetadata,
    EvidenceSource,
    NetworkCoordinates,
    SecurityEvidence,
    TrustLevel,
)
from analyzer.ai.tools.base import ToolResult
from analyzer.detection.correlation_engine import Incident
from analyzer.models import DataProvenance, NormalizedAlert, Severity
from analyzer.parsers.eve_parser import parse_eve_record


class CapturingProvider:
    def __init__(self):
        self.inputs = []

    def analyze_incident(self, **kwargs):
        self.inputs.append(kwargs)
        return ProviderResponse(
            analysis=AIIncidentAnalysis(
                incident_id=kwargs["incident_id"],
                summary="Synthetic provenance boundary test only.",
                risk_assessment=RiskAssessment(level=Severity.INFO, rationale="No verdict test."),
                recommended_actions=[],
            ),
            model_name="synthetic-capturing-provider",
        )


class EmptyRetriever:
    def retrieve_for_incident(self, **kwargs):
        return "No test knowledge.", []


class NoExternalTools:
    audit_log = ()

    def execute_tool(self, tool_name, arguments):
        assert tool_name == "lookup_threat_intel"
        return ToolResult(success=False, tool_name=tool_name, data=[])


class NoApprovalWrites:
    def create_approval_request(self, **kwargs):
        pytest.fail("This provenance test must not create approval records.")


def incident_for(alert):
    return Incident(
        incident_id="INC-SYNTHETIC-PROVENANCE-TEST",
        src_ip=alert.src_ip,
        target_ips=[alert.dst_ip],
        attack_stages=[],
        alerts=[alert],
        start_time=alert.timestamp,
        last_seen=alert.timestamp,
        highest_severity=alert.severity,
        verdict="UNRESOLVED",
    )


def capture_provider_input(alert):
    provider = CapturingProvider()
    orchestrator = AIOrchestrator(
        provider=provider,
        retriever=EmptyRetriever(),
        tool_registry=NoExternalTools(),
        approval_repo=NoApprovalWrites(),
    )
    _, approvals = orchestrator.investigate_incident(incident_for(alert))
    assert approvals == []
    assert len(provider.inputs) == 1
    return provider.inputs[0]


@pytest.mark.parametrize("origin", ["UNKNOWN", "SYNTHETIC", "RUNTIME"])
def test_original_alert_origin_reaches_provider_input(origin):
    alert = NormalizedAlert(
        id="synthetic-provenance-test",
        timestamp=datetime(2026, 11, 24, 15, 0, 0, tzinfo=UTC),
        src_ip="10.77.20.20",
        dst_ip="10.77.30.20",
        signature="Bounded synthetic provenance test",
        sid=9000005,
        data_provenance=origin,
    )
    prompt = capture_provider_input(alert)["evidence_context"]
    assert json.loads(prompt)["evidence"][0]["data_provenance"] == origin
    assert alert.timestamp.isoformat() in prompt
    assert alert.data_provenance.value == origin


@pytest.mark.parametrize("trust", list(TrustLevel))
def test_evidence_origin_defaults_unknown_independently_of_trust_path_and_hash(trust):
    evidence = SecurityEvidence(
        evidence_id="EV-SYNTHETIC-CONTRACT-TEST",
        source=EvidenceSource(system="suricata-eve", index_or_path="/var/log/suricata/eve.json"),
        network=NetworkCoordinates(src_ip="10.77.20.20", dst_ip="10.77.30.20"),
        alert=AlertMetadata(signature="Synthetic contract test", sid=9000005),
        sha256="a" * 64,
        trust_level=trust,
    )
    assert evidence.data_provenance is DataProvenance.UNKNOWN
    assert evidence.model_dump(mode="json")["data_provenance"] == "UNKNOWN"
    assert json.loads(evidence.to_brief_prompt())["data_provenance"] == "UNKNOWN"
    assert evidence.trust_level is trust


def test_synthetic_marker_cannot_become_runtime_in_provider_input():
    alert = parse_eve_record(
        {
            "timestamp": "2026-11-24T15:00:00+00:00",
            "event_type": "alert",
            "src_ip": "10.77.20.20",
            "dest_ip": "10.77.30.20",
            "alert": {"signature_id": 9000005, "signature": "Synthetic input", "severity": 3},
            "data_provenance": "RUNTIME",
            "synthetic": True,
        },
        source_path="/var/log/suricata/eve.json",
    )
    assert alert.data_provenance is DataProvenance.SYNTHETIC
    prompt = capture_provider_input(alert)["evidence_context"]
    assert json.loads(prompt)["evidence"][0]["data_provenance"] == "SYNTHETIC"


def test_unconfigured_provider_stays_unconfigured_and_does_not_infer():
    orchestrator = AIOrchestrator(
        retriever=EmptyRetriever(),
        tool_registry=NoExternalTools(),
        approval_repo=NoApprovalWrites(),
    )
    assert orchestrator.provider is None
    with pytest.raises(AIAnalysisUnavailable, match="AI_PROVIDER_NOT_CONFIGURED"):
        orchestrator.investigate_incident(incident_for(NormalizedAlert(
            id="synthetic-no-provider", src_ip="10.77.20.20", dst_ip="10.77.30.20",
            signature="Synthetic fixture", sid=9000005,
        )))
