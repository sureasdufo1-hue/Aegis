"""Synthetic source comparison contracts, never proof of a current asset."""
import json
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard.asset_impact import (
    append_asset_impact_markdown,
    attach_asset_impact,
    build_asset_impact,
    load_impact_reference,
)


def fixture():
    detail = {"asset": {"id": "fixture-asset"}, "context_sha256": "a" * 64,
        "references": [{"id": "fixture-reference", "sha256": "b" * 64}],
        "vulnerability_findings": [{"finding_id": "83", "vulnerability_id": "CVE-2014-0160",
            "source_asset_id": "fixture-native", "origin": "NOT_VERIFIED",
            "reference_ids": ["fixture-reference"], "vulnerability_verdict": "package_patch_confirmed"}]}
    row = {"finding_id": "83", "source_asset_id": "fixture-native", "run_id": "fixture-run",
        "source_sha256": "b" * 64, "origin": "NOT_VERIFIED",
        "package": {"binary_name": "libssl3:amd64", "binary_version": "3.0.22-1~deb12u2",
            "source_name": "openssl", "source_version": "3.0.22-1~deb12u2",
            "architecture": "amd64", "distribution": "bookworm"},
        "observation": {"observation_id": "75", "record_locator": "/packages/74",
            "observed_at_raw": "2026-11-22T00:01:33.362219+00:00", "observed_at_utc": "2026-11-22T00:01:33.362219Z"},
        "ingestion": {"imported_at_utc": "2026-11-22T00:01:33.431495Z",
            "run_started_at_utc": None, "run_finished_at_utc": None},
        "producer_assessment": {"decision": "package_patch_confirmed", "decided_at_utc": "2026-11-22T00:01:33.775416Z",
            "reason": "합성 시험에서 보존한 원 생산자 의견입니다.", "rule_version": "fixture-rule", "comparator": "fixture-version"},
        "vendor_advisory": {"snapshot_id": "1", "as_of": "2026-11-21T23:53:43Z",
            "source_url": "https://example.invalid/fixture-only", "source_sha256": "d" * 64,
            "release": "bookworm", "source_package": "openssl", "cve_id": "CVE-2014-0160",
            "fixed_version": "1.0.1g-1", "tracker_status": "resolved"}}
    kev = {"reference_sha256": "c" * 64}
    public = load_impact_reference(Path(__file__).resolve().parents[1] / "data/intelligence/heartbleed-reference/source-manifest.json")
    assert public is not None
    return detail, kev, row, public


def test_recorded_fix_decision_and_time_remain_separate_from_current_unknown():
    detail, kev, row, public = fixture()
    before = deepcopy((detail, kev, row))
    review = build_asset_impact(detail, kev, lambda: [row], public)
    assert review["status"] == "AVAILABLE" and review["comparison"] == "RECORDED_SOURCE_FIX_CRITERION_MET"
    assert review["impact_assessment"] == "NOT_VERIFIED" and review["incident_verdict"] == "NOT_EVALUATED"
    assert review["published_range_comparison"] == "RECORDED_OPENSSL_3_OUTSIDE_PUBLISHED_UPSTREAM_BRANCHES"
    assert review["evidence"][0] == row and (detail, kev, row) == before
    assert review["evidence"][0]["observation"]["observed_at_utc"] != row["ingestion"]["imported_at_utc"]
    assert review["actions_created"] == 0 and review["approval_requests"] == []
    assert any("실측 출처" in item for item in review["evidence_gaps"])


def test_missing_observation_time_never_uses_import_time():
    detail, kev, row, public = fixture()
    row["observation"].update(observed_at_raw=None, observed_at_utc=None)
    review = build_asset_impact(detail, kev, lambda: [row], public)
    assert review["status"] == "AVAILABLE" and review["comparison"] == "SOURCE_EVIDENCE_AVAILABLE"
    assert review["evidence"][0]["observation"]["observed_at_utc"] is None
    assert review["impact_assessment"] == "NOT_VERIFIED"
    assert any("대체하지 않습니다" in text for text in review["evidence_gaps"])


@pytest.mark.parametrize("mutation", ["source_hash", "asset", "origin", "producer_verdict", "partial_fields"])
def test_binding_changes_cannot_become_a_different_asset_review(mutation):
    detail, kev, row, public = fixture()
    if mutation == "source_hash": row["source_sha256"] = "e" * 64
    elif mutation == "asset": row["source_asset_id"] = "different-native"
    elif mutation == "origin": row["origin"] = "HISTORICAL_MEASURED"
    elif mutation == "producer_verdict": row["producer_assessment"]["decision"] = "affected_confirmed"
    else: del row["observation"]["observed_at_raw"]
    review = build_asset_impact(detail, kev, lambda: [row], public)
    assert review["status"] == "UNAVAILABLE" and review["evidence"] == []
    assert review["impact_assessment"] == "NOT_VERIFIED"


def test_missing_public_reference_does_not_invent_range_or_change_producer():
    detail, kev, row, _ = fixture()
    review = build_asset_impact(detail, kev, lambda: [row], None)
    assert review["published_range_comparison"] == "NOT_COMPARED" and review["public_references"] is None
    assert review["evidence"][0]["producer_assessment"] == row["producer_assessment"]


def test_unrelated_asset_never_reads_supplemental_source():
    detail, kev, _, public = fixture()
    detail["vulnerability_findings"] = []
    def forbidden():
        raise AssertionError("No unrelated source read")
    assert build_asset_impact(detail, kev, forbidden, public) is None


def test_briefing_annotation_and_report_preserve_original_native_prefix():
    detail, kev, row, public = fixture()
    review = build_asset_impact(detail, kev, lambda: [row], public)
    envelope = {"asset_id": "fixture-asset", "context_sha256": "a" * 64,
        "briefing_draft": {"draft_sha256": "f" * 64, "input_sha256": "d" * 64,
            "briefing": {"summary": "보존된 모델 원문입니다."}, "review": {"decision": "ACCEPT"}}}
    original = deepcopy(envelope)
    result = attach_asset_impact(envelope, review)
    assert result["briefing_draft"] == original["briefing_draft"] and envelope == original
    assert result["impact_annotation"]["model_coverage"] == "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT"
    assert result["impact_annotation"]["ai_review_scope"] == "EXISTING_MODEL_DRAFT_ONLY"
    assert append_asset_impact_markdown("original\n", review).startswith("original\n")
    assert append_asset_impact_markdown("original\n", None) == "original\n"
    other = deepcopy(envelope); other["asset_id"] = "different"
    with pytest.raises(ValueError): attach_asset_impact(other, review)


def test_public_reference_requires_correct_cve_and_official_source(tmp_path):
    _, _, _, public = fixture()
    public.pop("manifest_sha256")
    path = tmp_path / "source-manifest.json"
    public["sources"][0]["source_url"] = "https://example.invalid/not-official"
    path.write_text(json.dumps(public), encoding="utf-8")
    assert load_impact_reference(path) is None
