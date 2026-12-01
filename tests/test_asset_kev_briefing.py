"""Fixture contracts for a public-reference annotation, never native inference."""
import hashlib
import json
from copy import deepcopy

import pytest

from dashboard.asset_briefing import AssetBriefingError, attach_asset_kev_briefing


def fixture():
    envelope = {"asset_id": "fixture-asset", "context_sha256": "a" * 64,
        "status": "draft", "generation_available": False, "review_writable": True,
        "briefing_draft": {"draft_sha256": "b" * 64, "input_sha256": "c" * 64,
            "briefing": {"summary": "보존된 원 모델 요약입니다."},
            "review": {"decision": "ACCEPT", "review_id": "original-review"}}}
    kev = {"schema_version": 1, "status": "AVAILABLE", "reason": "KEV_REFERENCE_READY",
        "asset_id": "fixture-asset", "source_context_sha256": "a" * 64,
        "origin": "EXTERNAL_PUBLISHED_REFERENCE", "runtime_verified": False,
        "source": {"publisher": "CISA", "catalog_version": "2026.11.25",
            "date_released": "2026-11-25T19:48:12Z", "retrieved_at_utc": "2026-11-27T00:00:00Z",
            "commit": "d" * 40, "sha256": "e" * 64,
            "source_url": "https://example.invalid/fixture-only"},
        "counts": {"cves": 1, "in_catalog": 1, "not_listed": 0, "source_links": 1,
            "non_cve_identifiers": 0},
        "source_origin_counts": {"HISTORICAL_MEASURED": 0, "SYNTHETIC": 1, "NOT_VERIFIED": 0},
        "rows": [{"cve_id": "CVE-2021-44228", "catalog_membership": "IN_CATALOG",
            "asset_sources": [{"group": "response_cases", "row_id": "fixture-row",
                "origin": "SYNTHETIC", "reference_ids": ["fixture-source"]}]}],
        "reference_sha256": "f" * 64, "asset_applicability": "NOT_EVALUATED",
        "incident_verdict": "NOT_EVALUATED", "actions_created": 0, "approval_requests": []}
    return envelope, kev


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def test_reference_annotation_preserves_exact_native_draft_review_and_input():
    envelope, kev = fixture()
    before, before_kev = deepcopy(envelope), deepcopy(kev)
    native_hash = digest(envelope["briefing_draft"])
    result = attach_asset_kev_briefing(envelope, kev)
    assert envelope == before and kev == before_kev
    assert result["briefing_draft"] == envelope["briefing_draft"]
    assert digest(result["briefing_draft"]) == native_hash
    assert result["context_sha256"] == envelope["context_sha256"]
    assert result["generation_available"] is False and result["review_writable"] is True
    annotation = result["reference_annotation"]
    assert annotation["model_coverage"] == "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT"
    assert annotation["ai_review_scope"] == "EXISTING_MODEL_DRAFT_ONLY"
    assert annotation["origin"] == "DETERMINISTIC_PUBLIC_REFERENCE_ANNOTATION"
    assert annotation["model_executed"] is False
    assert annotation["asset_applicability"] == annotation["incident_verdict"] == "NOT_EVALUATED"
    assert annotation["actions_created"] == 0 and annotation["approval_requests"] == []
    assert annotation["reference_sha256"] == kev["reference_sha256"]
    assert "CISA KEV" in annotation["summary_ko"]
    assert len(annotation["next_questions_ko"]) == 2


def test_annex_has_its_own_source_citation_and_does_not_promote_synthetic_origin():
    envelope, kev = fixture()
    result = attach_asset_kev_briefing(envelope, kev)
    assert result["external_intelligence"]["kev"] == kev
    assert result["external_intelligence"]["kev"]["source_origin_counts"]["HISTORICAL_MEASURED"] == 0
    assert result["external_intelligence"]["kev"]["rows"][0]["asset_sources"][0]["origin"] == "SYNTHETIC"
    citation = result["reference_annotation"]["source_citation"]
    assert citation["catalog_version"] == "2026.11.25"
    assert citation["sha256"] == "e" * 64 and citation["commit"] == "d" * 40
    result["external_intelligence"]["kev"]["rows"].clear()
    assert len(kev["rows"]) == 1


def test_empty_explicit_cve_set_and_unavailable_reference_are_different():
    envelope, kev = fixture()
    kev["counts"] = {"cves": 0, "in_catalog": 0, "not_listed": 0,
                     "source_links": 0, "non_cve_identifiers": 1}
    kev["rows"] = []
    empty = attach_asset_kev_briefing(envelope, kev)["reference_annotation"]
    assert empty["status"] == "AVAILABLE" and "명시적 CVE 식별자가 없습니다" in empty["summary_ko"]
    kev.update(status="UNAVAILABLE", reason="KEV_REFERENCE_UNAVAILABLE", counts=None, source=None)
    unavailable = attach_asset_kev_briefing(envelope, kev)["reference_annotation"]
    assert unavailable["status"] == "UNAVAILABLE" and unavailable["source_citation"] is None
    assert "건수를 산정하지 않습니다" in unavailable["summary_ko"]


@pytest.mark.parametrize("field,value", [
    ("asset_id", "other-asset"), ("source_context_sha256", "b" * 64),
    ("status", "PASS"), ("origin", "HISTORICAL_MEASURED"),
    ("runtime_verified", True), ("asset_applicability", "VULNERABLE"),
    ("incident_verdict", "TRUE_POSITIVE"), ("actions_created", 1),
    ("approval_requests", ["new-approval"]), ("reference_sha256", "invalid"),
])
def test_wrong_source_binding_or_authority_never_attaches(field, value):
    envelope, kev = fixture()
    kev[field] = value
    with pytest.raises(AssetBriefingError, match="ASSET_KEV_BRIEFING_INPUT_INVALID"):
        attach_asset_kev_briefing(envelope, kev)


def test_reference_change_is_separate_from_native_review_and_can_annotate_no_draft():
    envelope, kev = fixture()
    first = attach_asset_kev_briefing(envelope, kev)
    kev["reference_sha256"] = "1" * 64
    second = attach_asset_kev_briefing(envelope, kev)
    assert first["briefing_draft"] == second["briefing_draft"]
    assert first["reference_annotation"]["reference_sha256"] != second["reference_annotation"]["reference_sha256"]
    envelope.update(status="unavailable", briefing_draft=None, review_writable=False)
    annotated = attach_asset_kev_briefing(envelope, kev)
    assert annotated["status"] == "unavailable" and annotated["briefing_draft"] is None
    assert annotated["reference_annotation"]["status"] == "AVAILABLE"
