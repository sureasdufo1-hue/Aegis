"""Deferred SYNTHETIC investigation contracts; no runtime or ECS acceptance."""
import json
import traceback
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from analyzer.evidence import RawEventEvidence
from analyzer.investigation import (
    AnalystDecision, EvidenceKind, EvidenceLink, InvestigationError, Verdict,
    build_investigation_report,
)
from analyzer.models import DataProvenance, EngineType, NormalizedAlert
from analyzer.parsers.eve_parser import parse_eve_record


def source_alert(alert_id="a-1", **changes):
    value = {"timestamp": "2026-11-24T23:20:13.448538+0000", "event_type": "alert",
             "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20", "src_port": 40123,
             "dest_port": 80, "proto": "TCP", "synthetic": True,
             "alert": {"gid": 1, "signature_id": 9010001, "rev": 2,
                       "signature": "Fixture SQL marker", "severity": 2},
             "payload_printable": "PRIVATE_ORIGINAL_DO_NOT_EXPORT"}
    value.update(changes)
    raw = b" " + json.dumps(value, ensure_ascii=False).encode() + b" \r\n"
    evidence = RawEventEvidence.from_bytes(raw, source_path="/private/original-secret-path.json", byte_offset=0)
    alert = parse_eve_record(value, raw_evidence=evidence)
    alert.id = alert_id
    return alert


def test_report_uses_selected_alerts_without_a_fabricated_verdict_or_artifact():
    alert = source_alert()
    report = build_investigation_report("case-1", [alert])
    value = report.model_dump(mode="json")
    assert value["scope"] == "evidence_based_case_report"
    assert value["decision"]["verdict"] == "UNRESOLVED"
    assert value["runtime_verified"] is False
    assert value["validation_status"] == "NOT VERIFIED"
    assert value["data_provenance"] == "SYNTHETIC"
    assert value["provenance_counts"] == {"SYNTHETIC": 1}
    assert value["evidence_links"] == []
    assert value["alerts"][0]["raw_event_ref"] == "sha256:" + alert.raw_evidence.sha256
    assert value["alerts"][0]["rule"] == {"gid": 1, "sid": 9010001, "rev": 2}
    assert len(value["steps"]) == 14
    assert [step["number"] for step in value["steps"]] == list(range(1, 15))
    assert value["steps"][7]["status"] == "NOT VERIFIED"
    assert value["steps"][10]["status"] == "NOT VERIFIED"
    combined = json.dumps(value) + report.to_markdown() + report.to_html_printable()
    for private in ("PRIVATE_ORIGINAL_DO_NOT_EXPORT", "/private/original-secret-path.json", "raw_data", "source_path"):
        assert private not in combined
    assert "pcaps/samples" not in combined


def test_no_evidence_keeps_unknown_reference_and_no_default_protocol_or_rule_components():
    alert = NormalizedAlert(id="a-1", timestamp=datetime(2026, 11, 24, tzinfo=UTC),
                            engine=EngineType.SNORT, signature="Fixture", sid=9100010,
                            src_ip="10.77.20.20", dst_ip="10.77.30.20")
    report = build_investigation_report("case-1", [alert])
    selected = report.alerts[0]
    assert selected.raw_event_ref is None
    assert selected.raw_reference_status == "NOT VERIFIED"
    assert selected.protocol is None
    assert selected.rule.gid is None and selected.rule.rev is None
    assert report.data_provenance == "UNKNOWN"


def test_omitted_source_rule_components_remain_unknown():
    value = {"timestamp": "2026-11-24T23:20:13+0000", "event_type": "alert",
             "src_ip": "10.77.20.20", "dest_ip": "10.77.30.20",
             "alert": {"signature_id": 9010001, "signature": "Fixture"}}
    raw = json.dumps(value).encode() + b"\n"
    alert = parse_eve_record(value, raw_evidence=RawEventEvidence.from_bytes(raw))
    report = build_investigation_report("case-1", [alert])
    assert report.alerts[0].rule.gid is None
    assert report.alerts[0].rule.rev is None
    assert report.alerts[0].protocol is None


def test_input_provenance_is_separate_from_runtime_acceptance_and_cannot_hide_synthetic_markers():
    synthetic = source_alert("a-synthetic")
    synthetic.data_provenance = DataProvenance.RUNTIME
    runtime = source_alert("a-runtime", synthetic=False, data_provenance="RUNTIME")
    report = build_investigation_report("case-1", [runtime, synthetic])
    assert report.provenance_counts == {"RUNTIME": 1, "SYNTHETIC": 1}
    assert report.data_provenance == "MIXED"
    assert report.runtime_verified is False
    counts = report.provenance_counts
    counts["RUNTIME"] = 999
    assert report.provenance_counts["RUNTIME"] == 1


def test_source_attacks_are_only_unverified_labels_and_do_not_assign_a_verdict():
    alert = source_alert(alert={"signature_id": 9010001, "signature": "Fixture", "rev": 1,
                                "metadata": {"attack_technique": ["T1190"]}})
    report = build_investigation_report("case-1", [alert])
    assert report.alerts[0].source_attack_labels == "T1190"
    assert report.steps[10].status == "NOT VERIFIED"
    assert report.decision.verdict == Verdict.UNRESOLVED


def test_normalized_enrichment_does_not_rewrite_source_classification_or_attack_labels():
    alert = source_alert()
    alert.category = "CALLER_ENRICHMENT"
    alert.severity = "CRITICAL"
    alert.mitre_technique = "T0000"
    report = build_investigation_report("case-1", [alert])
    assert report.alerts[0].category == "General Alert"
    assert report.alerts[0].severity.value == "HIGH"
    assert report.alerts[0].source_attack_labels is None


def test_unknown_source_cannot_be_promoted_by_mutating_normalized_origin():
    alert = source_alert(synthetic=False)
    alert.data_provenance = DataProvenance.RUNTIME
    report = build_investigation_report("case-1", [alert])
    assert report.alerts[0].data_provenance == DataProvenance.UNKNOWN
    assert report.alerts[0].normalized_data_provenance == DataProvenance.RUNTIME
    assert report.provenance_counts == {"UNKNOWN": 1}


def test_explicit_evidence_and_reasoned_analyst_verdict_stay_caller_supplied():
    alert = source_alert()
    link = EvidenceLink(evidence_id="pcap-1", kind=EvidenceKind.PCAP,
                        reference="EV-TEST-001/pcap-reference.json", sha256="a" * 64,
                        alert_ids=(alert.id,))
    decision = AnalystDecision(verdict=Verdict.BENIGN, reasoning="Authorized harmless fixture marker.",
                              analyst="fixture-analyst", alert_ids=(alert.id,), evidence_ids=(link.evidence_id,))
    report = build_investigation_report("case-1", [alert], evidence_links=[link], decision=decision)
    assert report.decision.verdict == Verdict.BENIGN
    assert report.runtime_verified is False
    assert report.steps[7].status == "CALLER_SUPPLIED_NOT_VERIFIED"
    assert report.evidence_links[0].verification_status == "NOT VERIFIED"


@pytest.mark.parametrize("reasoning", [None, AnalystDecision().reasoning,
                                       "  " + AnalystDecision().reasoning + "  "])
def test_decided_verdict_cannot_use_the_default_unresolved_reasoning(reasoning):
    values = {"verdict": "TRUE_POSITIVE", "analyst": "fixture-analyst", "alert_ids": ("a-1",)}
    if reasoning is not None:
        values["reasoning"] = reasoning
    with pytest.raises(ValidationError, match="EXPLICIT_ANALYST_REASONING_REQUIRED"):
        AnalystDecision(**values)


def test_constructed_decision_with_default_reasoning_is_rejected_when_report_revalidates():
    unvalidated = AnalystDecision.model_construct(verdict=Verdict.TRUE_POSITIVE,
                                                  analyst="fixture-analyst", alert_ids=("a-1",))
    with pytest.raises(InvestigationError):
        build_investigation_report("case-1", [source_alert()], decision=unvalidated)


@pytest.mark.parametrize("kwargs", [
    {"alerts": []},
    {"alerts": [source_alert()] * 129},
    {"alerts": [source_alert(), source_alert()]},
    {"alerts": [source_alert()], "evidence_links": [EvidenceLink(evidence_id="x", kind="PCAP", reference="opaque", alert_ids=("other",))]},
    {"alerts": [source_alert()], "decision": AnalystDecision(analyst="fixture", verdict="BENIGN", reasoning="Fixture review", alert_ids=("other",))},
])
def test_empty_duplicate_overbudget_or_unbound_inputs_are_rejected(kwargs):
    with pytest.raises(InvestigationError):
        build_investigation_report("case-1", **kwargs)


@pytest.mark.parametrize("field,value", [
    ("src_ip", "10.77.20.21"), ("timestamp", datetime(2026, 11, 25, tzinfo=UTC)),
    ("sid", 9010002), ("signature", "Changed signature"), ("raw_data", {}),
])
def test_mutable_alert_cannot_relabel_attached_source_evidence(field, value):
    alert = source_alert()
    setattr(alert, field, value)
    with pytest.raises(InvestigationError):
        build_investigation_report("case-1", [alert])


def test_implicit_current_timestamp_and_naive_timestamp_are_rejected():
    values = dict(id="a-1", signature="Fixture", sid=9010001,
                  src_ip="10.77.20.20", dst_ip="10.77.30.20")
    for alert in (NormalizedAlert(**values), NormalizedAlert(**values, timestamp=datetime(2026, 11, 24))):
        with pytest.raises(InvestigationError, match="EXPLICIT_AWARE_SOURCE_TIMESTAMP_REQUIRED"):
            build_investigation_report("case-1", [alert])


def test_report_and_decision_copies_cannot_bypass_acceptance_constants():
    report = build_investigation_report("case-1", [source_alert()])
    with pytest.raises(ValidationError):
        report.model_copy(update={"runtime_verified": True})
    with pytest.raises(ValidationError):
        AnalystDecision().model_copy(update={"verdict": "TRUE_POSITIVE"})


def test_unsafe_text_is_not_rendered_as_html_images_or_markdown_links():
    signature = '<script>alert("fixture")</script> ![image](https://example.invalid/pixel)'
    alert = source_alert(alert={"signature_id": 9010001, "signature": signature, "rev": 1})
    report = build_investigation_report("case-1", [alert], title="[link](https://example.invalid)")
    assert "<script>" not in report.to_markdown()
    assert "<script>" not in report.to_html_printable()
    assert "![image](" not in report.to_markdown()
    assert "[link](" not in report.to_markdown()
    assert "<img" not in report.to_html_printable()


def test_validation_failures_do_not_format_private_input_context():
    alert = source_alert()
    alert.src_port = "PRIVATE_VALIDATION_INPUT"
    with pytest.raises(InvestigationError) as caught:
        build_investigation_report("case-1", [alert])
    assert "PRIVATE_VALIDATION_INPUT" not in "".join(traceback.format_exception(caught.value))


def test_exports_preserve_the_synthetic_decision_to_evidence_to_alert_chain():
    first = source_alert("SYNTHETIC-alert-1", alert={
        "gid": 1, "signature_id": 9010001, "rev": 3, "signature": "Fixture",
        "metadata": {"attack_technique": ["T1190"]},
    })
    second = source_alert("SYNTHETIC-alert-2")
    links = [EvidenceLink(evidence_id="SYNTHETIC-pcap-1", kind="PCAP",
                          reference="opaque-fixture-pcap", sha256="a" * 64,
                          alert_ids=(first.id,)),
             EvidenceLink(evidence_id="SYNTHETIC-rule-2", kind="RULE",
                          reference="opaque-fixture-rule", alert_ids=(second.id,))]
    decision = AnalystDecision(verdict="BENIGN", analyst="SYNTHETIC-analyst",
                               reasoning="Authorized harmless fixture marker.",
                               alert_ids=(first.id,), evidence_ids=(links[0].evidence_id,))
    report = build_investigation_report("SYNTHETIC-case", [first, second],
                                        evidence_links=links, decision=decision)
    markdown = report.to_markdown()
    # Remove display escaping only when comparing the supplied identifiers.
    displayed = markdown.replace("\\", "")
    assert "SYNTHETIC-pcap-1 / PCAP: opaque-fixture-pcap; SHA-256: " + "a" * 64 + \
        "; NOT VERIFIED; Bound alert IDs: SYNTHETIC-alert-1" in displayed
    assert "SYNTHETIC-rule-2 / RULE: opaque-fixture-rule; SHA-256: NOT VERIFIED; " \
        "NOT VERIFIED; Bound alert IDs: SYNTHETIC-alert-2" in displayed
    assert "Analyst: SYNTHETIC-analyst" in displayed
    assert "Decision basis: ANALYST_SUPPLIED_NOT_INDEPENDENTLY_VERIFIED" in displayed
    assert "Bound evidence IDs: SYNTHETIC-pcap-1" in displayed
    assert "Source ATT&CK labels — NOT VERIFIED" in displayed
    assert "SYNTHETIC-alert-1: T1190" in displayed
    assert "SYNTHETIC-alert-2: NOT VERIFIED" in displayed
    assert "not independently verified behavior mappings" in displayed
    assert report.runtime_verified is False and report.data_provenance == "SYNTHETIC"
    from html import escape
    assert escape(markdown) in report.to_html_printable()
    for private in ("PRIVATE_ORIGINAL_DO_NOT_EXPORT", "/private/original-secret-path.json"):
        assert private not in markdown + report.to_html_printable()


def test_exports_do_not_fill_missing_attribution_bindings_or_attack_labels():
    report = build_investigation_report("SYNTHETIC-case", [source_alert()],
        evidence_links=[EvidenceLink(evidence_id="SYNTHETIC-unbound", kind="EVIDENCE",
                                     reference="opaque-fixture")])
    displayed = report.to_markdown().replace("\\", "")
    assert "Analyst: NOT VERIFIED" in displayed
    assert "Bound alert IDs: NOT VERIFIED" in displayed
    assert "Bound evidence IDs: NOT VERIFIED" in displayed
    assert "a-1: NOT VERIFIED" in displayed
    assert "Verdict: UNRESOLVED" in displayed
    assert "T1190" not in displayed


def test_exported_attribution_and_evidence_bindings_remain_inert_text():
    unsafe = '<script>fixture</script> ![image](https://example.invalid/pixel)'
    alert = source_alert(unsafe)
    link = EvidenceLink(evidence_id=unsafe, kind="EVIDENCE", reference=unsafe,
                        alert_ids=(alert.id,))
    decision = AnalystDecision(analyst=unsafe, alert_ids=(alert.id,),
                               evidence_ids=(link.evidence_id,))
    report = build_investigation_report("SYNTHETIC-case", [alert],
                                        evidence_links=[link], decision=decision)
    for output in (report.to_markdown(), report.to_html_printable()):
        assert "<script>" not in output
        assert "![image](" not in output
        assert "<img" not in output
        assert "fixture" in output
