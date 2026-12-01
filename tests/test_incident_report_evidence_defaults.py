"""Missing observations must stay unverified in report JSON and both exports."""

import pytest

from dashboard.incident_report_generator import (
    AssetAndActorProfile,
    ExecutiveSummary,
    IncidentInvestigationReport,
)


def summary(**observations):
    return ExecutiveSummary(
        incident_id="IR-TEST-UNMEASURED",
        incident_title="Synthetic report fixture",
        severity="INFO",
        verdict="UNRESOLVED",
        threat_actor_ip="10.77.20.20",
        target_asset_ip="10.77.30.20",
        first_detected_at="NOT VERIFIED",
        contained_at="NOT VERIFIED",
        summary_ko="Synthetic fixture; no runtime measurements supplied.",
        **observations,
    )


def report(**observations):
    executive = summary(**observations.pop("timings", {}))
    actor = AssetAndActorProfile(
        attacker_ip="10.77.20.20", victim_ip="10.77.30.20", **observations
    )
    return IncidentInvestigationReport(
        metadata={
            "doc_number": "IR-TEST-UNMEASURED",
            "generated_at": "2026-11-25T00:00:00Z",
        },
        executive_summary=executive,
        asset_and_actor=actor,
        kill_chain_stages=[],
        forensic_evidence={
            "five_tuple": {},
            "eve_json_snippet": {},
            "snort_cross_check": "NOT VERIFIED",
            "pcap_hash_sha256": "NOT VERIFIED",
            "packet_count": 0,
            "pcap_file_name": "NOT VERIFIED",
        },
        ai_and_xai={
            "ach_verdict": "UNRESOLVED",
            "proven_hypothesis": "NOT VERIFIED",
            "refuted_hypothesis": "NOT VERIFIED",
            "confidence_score": 0,
            "xai_top_features": [],
        },
        soar_containment={
            "quarantine_id": "NOT VERIFIED",
            "target_ip": "10.77.20.20",
            "action_type": "NOT VERIFIED",
            "applied_rule": "NOT VERIFIED",
            "ttl_seconds": 0,
            "status": "NOT VERIFIED",
            "rollback_safeguard": "NOT VERIFIED",
        },
        root_cause_and_remediation={
            "root_cause_analysis": "NOT VERIFIED",
            "short_term_actions": [],
            "mid_term_actions": [],
            "long_term_actions": [],
        },
    )


def test_missing_observations_remain_explicitly_unverified_in_json():
    value = report().model_dump()
    assert value["executive_summary"]["mttd"] == "NOT VERIFIED"
    assert value["executive_summary"]["mttr"] == "NOT VERIFIED"
    assert value["asset_and_actor"]["victim_hostname"] == "NOT VERIFIED"
    assert value["asset_and_actor"]["capture_point"] == "NOT VERIFIED"
    assert value["asset_and_actor"]["victim_services"] == []
    assert value["runtime_verified"] is False
    assert value["data_provenance"] == "SYNTHETIC"


def test_service_lists_are_not_shared_between_reports():
    first = report()
    first.asset_and_actor.victim_services.append("Fixture-only service")
    assert report().asset_and_actor.victim_services == []


@pytest.mark.parametrize("renderer", ["to_markdown", "to_html_printable"])
def test_exports_display_unknown_services_without_inventing_measurements(renderer):
    output = getattr(report(), renderer)()
    assert "SYNTHETIC" in output
    assert "NOT VERIFIED" in output
    assert "0.4s" not in output
    assert "1.2s" not in output
    assert "Apache HTTP Server 2.4.52" not in output
    assert "OpenSSH Server 8.9p1" not in output
    assert "Promiscuous AF_PACKET Zero-Drop" not in output
    if renderer == "to_markdown":
        assert "- **표적 서비스:**\n  - NOT VERIFIED" in output
        assert "- **패킷 수집 경로:** NOT VERIFIED" in output
    else:
        assert "<li>NOT VERIFIED</li>" in output
        assert "<td>NOT VERIFIED</td>" in output


@pytest.mark.parametrize("renderer", ["to_markdown", "to_html_printable"])
def test_explicit_observations_are_preserved_without_runtime_promotion(renderer):
    observed = report(
        timings={"mttd": "2.75s (fixture observation)", "mttr": "8.50s (fixture observation)"},
        victim_hostname="fixture-victim",
        victim_services=["Fixture HTTP listener on 8080/TCP"],
        capture_point="Fixture VMware victim segment; EV-MIRROR-TEST",
    )
    value = observed.model_dump()
    assert value["executive_summary"]["mttd"] == "2.75s (fixture observation)"
    assert value["executive_summary"]["mttr"] == "8.50s (fixture observation)"
    assert value["asset_and_actor"]["victim_services"] == ["Fixture HTTP listener on 8080/TCP"]
    output = getattr(observed, renderer)()
    for supplied in (
        "2.75s (fixture observation)",
        "8.50s (fixture observation)",
        "fixture-victim",
        "Fixture HTTP listener on 8080/TCP",
        "Fixture VMware victim segment; EV-MIRROR-TEST",
    ):
        assert supplied in output
    assert value["runtime_verified"] is False
    assert value["data_provenance"] == "SYNTHETIC"
