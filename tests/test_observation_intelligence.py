"""Synthetic pure projections; source labels here are not runtime evidence."""
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import pytest

from dashboard.asset_kev import build_asset_kev
from dashboard.observation_intelligence import (
    MATCH_BASIS,
    ObservationIntelligenceUnavailable,
    build_observation_intelligence,
)

NOW = datetime(2026, 11, 28, 14, 30, tzinfo=UTC)
REF = "asset-ref-" + "a" * 24


def work():
    return {"work_id": "11111111-1111-4111-8111-111111111111", "revision": 1,
            "status": "NEW", "source_binding_status": "CURRENT", "actions_created": 0,
            "approval_requests": [], "verdict_changed": False, "case_verdict_changed": False,
            "knowledge_promoted": False,
            "context": {"subject_type": "observation", "subject_id": "obs-" + "a" * 64,
                        "origin": "unverified", "source_origin": "NOT_VERIFIED",
                        "title": "SYNTHETIC retained observation", "source_context_sha256": "b" * 64,
                        "evidence_refs": ["obs-" + "a" * 64], "signals": [],
                        "observed_at": "2026-11-28T14:05:20Z",
                        "native_facts": {"source_review": "NOT_VERIFIED", "counts_as_accepted_alert": False,
                                         "incident_verdict": "UNRESOLVED", "observed_at_utc": "2026-11-28T14:09:12Z",
                                         "observation": {"index": "synthetic-index", "document_id": "synthetic-document",
                                                         "manager_alert_id": "1795874721.97536", "agent_id": "001",
                                                         "agent_name": "SYNTHETIC sensor", "rule_id": "100100",
                                                         "native_level": 3, "signature": "SYNTHETIC HTTP banner",
                                                         "timestamp": "2026-11-28T14:05:20Z",
                                                         "manager_timestamp": "2026-11-28T14:05:21Z",
                                                         "src_ip": "10.77.30.20", "dst_ip": "10.77.20.20",
                                                         "src_port": "80", "dst_port": 54625,
                                                         "protocol": "TCP", "sid": "2034636", "rev": "2"}}}}


def asset(identity="soc-victim", *, producer="soc", address="10.77.30.20"):
    return {"asset": {"id": identity, "label": "SYNTHETIC registered victim"}, "origin_filter": "all",
            "origin": "HISTORICAL_MEASURED", "context_sha256": "c" * 64,
            "bindings": [{"producer": producer, "source_asset_id": address}],
            "soc_cases": [{"case_id": "old-web-one", "origin": "HISTORICAL_MEASURED"}],
            "vulnerability_findings": [], "response_cases": [], "product_assessments": [],
            "references": [{"id": REF, "producer": "soc", "kind": "SOC_CASE_CONTEXT", "sha256": "d" * 64,
                            "text": "SYNTHETIC retained source", "origin": "HISTORICAL_MEASURED"}]}


def case(identity="old-web-one", stamp="2026-11-26T10:53:43Z", *, verdict="BENIGN"):
    return {"id": identity, "title": "SYNTHETIC historical web case", "origin": "HISTORICAL_MEASURED",
            "observed_at": stamp, "verdict": verdict, "classification_verdict": None,
            "evidence_id": "EV-SYNTHETIC-999", "reasoning": "PRIVATE_CASE_NARRATIVE_NOT_PROJECTED"}


def build(selected=None, details=None, cases=None, now=NOW):
    return build_observation_intelligence(selected or work(), asset_details=[asset()] if details is None else details,
                                          related_cases=[case()] if cases is None else cases, now=now)


def test_explicit_soc_candidate_preserves_source_and_authority_boundaries_without_mutating_inputs():
    selected, details, cases = work(), [asset()], [case(verdict="TRUE_POSITIVE")]
    before = deepcopy((selected, details, cases))
    result = build(selected, details, cases)
    assert (selected, details, cases) == before
    assert result["status"] == "AVAILABLE" and result["assets"][0]["match_basis"] == MATCH_BASIS
    assert result["assets"][0]["matched_addresses"] == [{"address": "10.77.30.20", "observation_field": "src_ip"}]
    assert result["incident_verdict"] == result["observation"]["incident_verdict"] == "UNRESOLVED"
    assert result["related_cases"][0]["verdict"] == "TRUE_POSITIVE"
    assert result["source_review"] == "NOT_VERIFIED" and result["counts_as_accepted_alert"] is False
    assert result["model_calls"] == result["actions_created"] == 0 and result["approval_requests"] == []
    assert result["observation"]["src_port"] == 80
    assert "PRIVATE_CASE_NARRATIVE_NOT_PROJECTED" not in str(result)
    assert result["references"][0]["id"] == "O1"
    assert "100100" in result["references"][0]["text"] and "SYNTHETIC HTTP banner" in result["references"][0]["text"]
    reference_ids = {row["id"] for row in result["references"]}
    assert all(set(row["reference_ids"]) <= reference_ids for key in ("unknowns", "next_questions") for row in result[key])


@pytest.mark.parametrize("sid,rev", [(2034636, 2), ("2034636", "2"), (None, None)])
def test_received_numeric_rule_coordinates_are_preserved_as_strings_without_defaults(sid, rev):
    selected = work()
    selected["context"]["native_facts"]["observation"].update(sid=sid, rev=rev)
    observation = build(selected)["observation"]
    assert observation["sid"] == ("2034636" if sid is not None else None)
    assert observation["rev"] == ("2" if rev is not None else None)


@pytest.mark.parametrize("markers", [{}, {"synthetic_marker_present": True, "unknown_marker_present": False},
                                    {"synthetic_marker_present": False, "unknown_marker_present": True}])
def test_explicit_synthetic_and_unknown_markers_are_not_dropped_or_inferred(markers):
    selected = work()
    selected["context"]["native_facts"]["observation"].update(markers)
    result = build(selected)
    assert result["observation"]["synthetic_marker_present"] is markers.get("synthetic_marker_present")
    assert result["observation"]["unknown_marker_present"] is markers.get("unknown_marker_present")
    assert result["source_review"] == "NOT_VERIFIED" and result["counts_as_accepted_alert"] is False


def test_ip_only_other_producers_debian_and_patch_are_not_merged_or_linked():
    details = [asset(), asset("assessment-debian", producer="assessment"), asset("patch-image", producer="patch"),
               asset("soc-other", address="10.77.30.99")]
    result = build(details=details)
    assert [row["asset_id"] for row in result["assets"]] == ["soc-victim"]
    assert "assessment-debian" not in str(result) and "patch-image" not in str(result)
    without_soc = build(details=details[1:])
    assert without_soc["status"] == "PARTIAL" and without_soc["assets"] == [] and without_soc["related_cases"] == []
    assert {row["reason"] for row in without_soc["source_status"]} >= {"NO_EXPLICIT_SOC_ADDRESS_MATCH"}


def test_non_ip_soc_binding_cannot_hide_an_independent_registered_match():
    result = build(details=[asset("soc-label-only", address="a-name-not-an-address"), asset()])
    assert [row["asset_id"] for row in result["assets"]] == ["soc-victim"]


def test_timestamp_work_notes_binding_ttl_and_revision_do_not_invalidate_retained_context():
    selected = work()
    first = build(selected)
    selected.update(revision=2, status="WAITING", source_binding_status="UNAVAILABLE", next_action="SYNTHETIC note")
    later = build(selected, now=NOW + timedelta(minutes=4))
    assert first["context_sha256"] == later["context_sha256"]
    assert later["work_revision"] == 2 and later["generated_at_utc"] != first["generated_at_utc"]
    assert later["observation"] == first["observation"]
    selected["context"]["source_context_sha256"] = "f" * 64
    assert build(selected)["context_sha256"] != first["context_sha256"]


def test_related_cases_are_exact_registered_history_only_latest_three_and_never_current_attribution():
    detail = asset()
    detail["soc_cases"] = [{"case_id": f"old-web-{number}", "origin": "HISTORICAL_MEASURED"} for number in range(5)]
    cases = [case(f"old-web-{number}", f"2026-11-{20 + number}T10:00:00Z") for number in range(5)]
    cases += [case("unbound-attack", "2026-11-27T10:00:00Z", verdict="TRUE_POSITIVE")]
    result = build(details=[detail], cases=cases)
    assert [row["case_id"] for row in result["related_cases"]] == ["old-web-4", "old-web-3", "old-web-2"]
    assert all(row["scope"] == "HISTORICAL_REFERENCE_NOT_CURRENT_ATTRIBUTION" for row in result["related_cases"])
    assert "unbound-attack" not in str(result)
    cases[4]["origin"] = "SYNTHETIC"
    assert "old-web-4" not in str(build(details=[detail], cases=cases))


def test_no_cve_from_signature_and_no_source_is_never_a_safe_verdict():
    selected = work()
    selected["context"]["native_facts"]["observation"]["signature"] = "SYNTHETIC CVE-2014-0160 clue"
    result = build(selected)
    assert result["assets"][0]["cves"] == []
    assert result["assets"][0]["kev"] == {"status": "SOURCE_NOT_PROVIDED", "rows": [], "reference_ids": []}
    assert {row["source"] for row in result["source_status"] if row["status"] == "SOURCE_NOT_PROVIDED"} >= {"VULNERABILITY", "KEV"}
    assert any("안전 판정이 아닙니다" in row["text"] for row in result["unknowns"])


class Catalog:
    def metadata(self):
        return {"publisher": "CISA", "sha256": "e" * 64, "catalog_version": "SYNTHETIC pinned snapshot"}

    def lookup(self, cve):
        return {"cve_id": cve, "source": self.metadata(), "catalog_membership": "IN_CATALOG", "record": {"cveID": cve}}


def test_only_existing_asset_cve_and_kev_annotation_is_reused_without_influence_or_new_lookup():
    detail = asset()
    detail["vulnerability_findings"] = [{"finding_id": "83", "vulnerability_id": "CVE-2014-0160",
        "severity": "SYNTHETIC high", "vulnerability_verdict": "needs_confirmation", "manual_verdict": None,
        "origin": "NOT_VERIFIED", "reference_ids": [REF]}]
    detail["references"][0]["origin"] = "NOT_VERIFIED"
    kev = build_asset_kev(detail, Catalog())
    assert kev["status"] == "AVAILABLE"
    detail["external_intelligence"] = {"kev": kev}
    before = deepcopy(detail)
    result = build(details=[detail])
    assert detail == before
    assert result["assets"][0]["cves"] == ["CVE-2014-0160"]
    assert result["assets"][0]["kev"]["rows"] == [{"cve_id": "CVE-2014-0160", "catalog_membership": "IN_CATALOG"}]
    assert result["assets"][0]["vulnerability_findings"][0]["origin"] == "NOT_VERIFIED"
    assert result["incident_verdict"] == "UNRESOLVED"
    assert any(row["kind"] == "EXTERNAL_KEV_REFERENCE" and row["sha256"] == kev["reference_sha256"] for row in result["references"])
    detail["external_intelligence"]["kev"]["asset_id"] = "other-asset"
    assert build(details=[detail])["assets"][0]["kev"]["status"] == "UNAVAILABLE"


@pytest.mark.parametrize("mutation", ["case", "measured", "accepted", "confirmed", "actions", "approval", "verdict", "port", "naive_now"])
def test_invalid_authority_or_source_contract_fails_closed_without_content(mutation):
    selected, now = work(), NOW
    if mutation == "case":
        selected["context"].update(subject_type="case")
    elif mutation == "measured":
        selected["context"].update(origin="measured", source_origin="HISTORICAL_MEASURED")
    elif mutation == "accepted":
        selected["context"]["native_facts"]["counts_as_accepted_alert"] = True
    elif mutation == "confirmed":
        selected["context"]["signals"] = [{"kind": "CONFIRMED_INCIDENT", "refs": selected["context"]["evidence_refs"]}]
    elif mutation == "actions":
        selected["actions_created"] = 1
    elif mutation == "approval":
        selected["approval_requests"] = ["PRIVATE_APPROVAL_NEVER_ECHO"]
    elif mutation == "verdict":
        selected["case_verdict_changed"] = True
    elif mutation == "port":
        selected["context"]["native_facts"]["observation"]["src_port"] = True
    else:
        now = NOW.replace(tzinfo=None)
    with pytest.raises(ObservationIntelligenceUnavailable, match="^OBSERVATION_INTELLIGENCE_UNAVAILABLE$"):
        build(selected, now=now)


def test_secret_like_selected_labels_are_withheld_and_narrative_fields_never_exported():
    detail = asset()
    detail["asset"]["label"] = "password=PRIVATE_NEVER_SHOW"
    detail["report_markdown"] = "PRIVATE_RAW_REPORT_NEVER_SHOW"
    detail["ai_briefing"] = {"draft": "PRIVATE_OLD_AI_NEVER_SHOW"}
    result = build(details=[detail])
    assert "PRIVATE_" not in str(result)
    assert result["assets"][0]["label"] == "등록 자산"
