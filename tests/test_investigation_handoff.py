"""Synthetic planning projections; no live source, model or re-test proof."""
from copy import deepcopy

import pytest

from dashboard.investigation_handoff import build_handoff, handoff_markdown


@pytest.fixture
def work():
    return {"source_binding_status": "CURRENT", "manual_criticality": "UNKNOWN", "exposure": "UNKNOWN",
            "context": {"subject_type": "case", "subject_id": "web-sql-20261126-01", "origin": "measured",
                        "source_origin": "HISTORICAL_MEASURED", "title": "SYNTHETIC retained web source",
                        "source_context_sha256": "a" * 64, "evidence_refs": ["EV-SYNTHETIC-999", "fixture-pcap"]}}


def payload(case_id="web-sql-20261126-01"):
    return {"intelligence": {"case_id": case_id, "scope": "RETAINED_CASE_INTELLIGENCE_ONLY",
            "origin": "HISTORICAL_MEASURED", "generator": "REVIEWED_CASE_PROJECTION", "model_executed": False,
            "next_investigations": [{"text": "합성 근거의 요청과 응답을 구분합니다.", "evidence_refs": ["fixture-pcap"]}],
            "feedback": {"lesson": "합성 표식과 침해는 별도입니다.", "proposed_improvement": "향후 조사 절차를 검토합니다.",
                         "status": "PROPOSAL_ONLY", "applied": False, "evidence_refs": ["EV-SYNTHETIC-999"]}},
            "improvements": None}


def candidate_envelope(case_id):
    return {"case_id": case_id, "source_status": "AVAILABLE", "writable": True,
            "basis": {"draft_sha256": "b" * 64, "review_id": "11111111-1111-4111-8111-111111111111",
                      "review_decision": "ACCEPT", "reviewer_trust": "LOCAL_SELF_REPORTED",
                      "allowed_kinds": ["PLAYBOOK_UPDATE"]}, "candidates": []}


def test_new_web_uses_its_native_proposal_without_borrowing_old_case_accept(work):
    source = payload()
    source["improvements"] = candidate_envelope("web-sql-20261125")
    before = deepcopy((work, source))
    result = build_handoff(work, case_payload=source)
    assert result["status"] == "AVAILABLE" and result["proposal"]["status"] == "PROPOSAL_ONLY"
    assert result["candidate_review"] == {"status": "UNAVAILABLE", "writable": False,
                                           "candidate_count": None, "case_id": "web-sql-20261126-01"}
    assert result["retest"]["status"] == "PLANNING_ONLY" and result["retest"]["results_available"] is False
    assert len(result["retest"]["criteria"]) == 2
    assert (work, source) == before


def test_stale_binding_never_inherits_proposal_review_or_results(work):
    work["source_binding_status"] = "STALE"
    result = build_handoff(work, case_payload=payload())
    assert result["status"] == "SOURCE_REVIEW" and [row["id"] for row in result["steps"]] == ["source-review"]
    assert result["proposal"] is None and result["linked_cases"] == []
    assert result["candidate_review"]["writable"] is False and result["retest"]["criteria"] == []


def test_unrelated_card_and_outside_references_are_not_relabelled_as_this_work(work):
    assert build_handoff(work, case_payload=payload("another-case"))["status"] == "UNAVAILABLE"
    source = payload()
    source["intelligence"]["next_investigations"][0]["evidence_refs"].append("another-case-proof")
    source["intelligence"]["feedback"]["evidence_refs"] = ["another-case-proof"]
    result = build_handoff(work, case_payload=source)
    assert result["steps"] == [] and result["proposal"] is None
    assert "another-case-proof" not in handoff_markdown(result)


@pytest.mark.parametrize("case_id", ["web-sql-20261125", "web-sql-20261126-01"])
def test_supported_case_unavailable_is_unknown_and_exact_accept_is_ready(work, case_id):
    work["context"]["subject_id"] = case_id
    source = payload(case_id)
    missing = build_handoff(work, case_payload=source)["candidate_review"]
    assert missing == {"status": "UNAVAILABLE", "writable": False, "candidate_count": None, "case_id": case_id}
    source["improvements"] = candidate_envelope(case_id)
    ready = build_handoff(work, case_payload=source)["candidate_review"]
    assert ready == {"status": "AVAILABLE", "writable": True, "candidate_count": 0, "case_id": case_id}
    source["improvements"]["case_id"] = "diagnostic-20261124"
    assert build_handoff(work, case_payload=source)["candidate_review"] == missing


def test_only_exact_current_candidate_supplies_future_criteria_and_reject_keeps_it_stale(work):
    case_id = work["context"]["subject_id"] = "web-sql-20261125"
    source = payload(case_id)
    envelope = source["improvements"] = candidate_envelope(case_id)
    row = {"case_id": case_id, "scope": "REVIEWED_CASE_IMPROVEMENT_CANDIDATE", "origin": "HISTORICAL_MEASURED",
           "status": "PROPOSAL_ONLY", "applied": False, "actions_created": 0, "knowledge_promoted": False,
           "case_verdict_changed": False, "kind": "PLAYBOOK_UPDATE", "binding_status": "CURRENT",
           "evidence_refs": ["fixture-pcap"], "reviewer_trust": "LOCAL_SELF_REPORTED",
           "draft_sha256": envelope["basis"]["draft_sha256"], "review_id": envelope["basis"]["review_id"],
           "expected_result": "합성 fixture의 향후 대조 기준이며 새 실측 결과가 아닙니다."}
    envelope["candidates"] = [row]
    result = build_handoff(work, case_payload=source)
    assert result["retest"]["criteria"] == [{"title": "기존 후보의 향후 수용 기준", "text": row["expected_result"],
                                              "evidence_refs": ["fixture-pcap"]}]
    envelope["basis"]["review_decision"], envelope["writable"], row["binding_status"] = "REJECT", False, "STALE"
    rejected = build_handoff(work, case_payload=source)
    assert rejected["candidate_review"]["writable"] is False
    assert all(item["text"] != row["expected_result"] for item in rejected["retest"]["criteria"])
    assert rejected["retest"]["results_available"] is False


def test_asset_links_require_exact_registered_source_reference_and_never_borrow_review(work):
    work["context"].update(subject_type="asset", subject_id="fixture-asset")
    source = {"asset": {"id": "fixture-asset"}, "origin": "HISTORICAL_MEASURED", "context_sha256": "a" * 64,
              "soc_cases": [{"case_id": "linked-case", "title": "SYNTHETIC explicit link", "origin": "HISTORICAL_MEASURED",
                             "reference_ids": ["fixture-pcap"]},
                            {"case_id": "unrelated-case", "title": "SYNTHETIC unrelated", "origin": "HISTORICAL_MEASURED",
                             "reference_ids": ["outside-ref"]}]}
    result = build_handoff(work, asset_detail=source)
    assert result["status"] == "AVAILABLE" and len(result["linked_cases"]) == 1
    assert result["linked_cases"][0]["case_id"] == "linked-case" and result["proposal"] is None
    assert result["candidate_review"]["status"] == "NOT_SUPPORTED"
    source["context_sha256"] = "c" * 64
    assert build_handoff(work, asset_detail=source)["status"] == "UNAVAILABLE"


