"""Synthetic DOM contracts for source comparisons, not asset-impact acceptance."""
from copy import deepcopy

import pytest

from tests.test_asset_kev_shell import reference
from tests.test_integrated_assets_shell import NODE, content, nodes, run
from tests.test_integrated_assets_shell import sample as sample

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for DOM contract checks")


def impact(sample):
    detail = sample["detail"]
    cve = "CVE-2014-0160"
    detail["vulnerability_findings"][0]["vulnerability_id"] = cve
    detail["response_cases"][0]["vulnerability_ids"] = [cve]
    detail["product_assessments"][0]["vulnerability_id"] = cve
    kev = reference(sample)
    kev["rows"][0]["cve_id"] = kev["rows"][0]["record"]["cveID"] = cve
    source = detail["vulnerability_findings"][0]
    value = {"schema_version": 1, "status": "AVAILABLE", "cve_id": cve,
        "asset_id": detail["asset"]["id"], "source_context_sha256": detail["context_sha256"],
        "kev_reference_sha256": kev["reference_sha256"], "origin": "DETERMINISTIC_SOURCE_IMPACT_REVIEW",
        "impact_assessment": "NOT_VERIFIED", "incident_verdict": "NOT_EVALUATED",
        "comparison": "RECORDED_SOURCE_FIX_CRITERION_MET",
        "published_range_comparison": "RECORDED_OPENSSL_3_OUTSIDE_PUBLISHED_UPSTREAM_BRANCHES",
        "summary_ko": "합성 원천의 수정 기준 기록과 현재 자산 영향 미확인을 구분합니다.",
        "evidence_gaps": ["합성 사본은 현재 실행 자산의 버전과 연결되지 않았습니다."],
        "evidence": [{"finding_id": source["finding_id"], "source_asset_id": source["source_asset_id"],
            "run_id": "fixture-run", "source_sha256": detail["references"][1]["sha256"], "origin": source["origin"],
            "package": {"binary_name": "libssl3:amd64", "binary_version": "3.0.22-1~deb12u2",
                "source_name": "openssl", "source_version": "3.0.22-1~deb12u2", "architecture": "amd64", "distribution": "bookworm"},
            "observation": {"observation_id": "fixture-observation", "record_locator": "packages[fixture]",
                "observed_at_raw": "2026-11-22T00:01:33.362219Z", "observed_at_utc": "2026-11-22T00:01:33.362219Z"},
            "ingestion": {"imported_at_utc": "2026-11-22T00:01:33.431495Z", "run_started_at_utc": None, "run_finished_at_utc": None},
            "producer_assessment": {"decision": source["vulnerability_verdict"], "decided_at_utc": "2026-11-22T00:01:33.775416Z",
                "reason": "독립된 합성 생산자 판정 사유입니다.", "rule_version": "fixture-r1", "comparator": "fixture-comparator"},
            "vendor_advisory": {"snapshot_id": "fixture-advisory", "as_of": "2026-11-22T00:00:00Z",
                "source_url": "https://example.invalid/synthetic-reference", "source_sha256": "e" * 64,
                "release": "bookworm", "source_package": "openssl", "cve_id": cve,
                "fixed_version": "fixture-fixed-version", "tracker_status": "resolved"}}],
        "public_references": {"fixture_only": True}, "impact_sha256": "9" * 64,
        "model_executed": False, "actions_created": 0, "approval_requests": []}
    note = {"origin": "DETERMINISTIC_SOURCE_IMPACT_REVIEW_ANNOTATION", "impact_sha256": value["impact_sha256"],
        "impact_assessment": "NOT_VERIFIED", "summary_ko": "합성 원천 대조 주석이며 현재 자산 영향은 미확인입니다.",
        "next_questions_ko": ["현재 실행 제품의 버전과 관측 시각을 확인할 수 있나요?"],
        "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT", "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY"}
    detail["external_intelligence"]["impact_review"] = value
    detail["impact_annotation"] = note
    sample["envelope"].update(external_intelligence=deepcopy(detail["external_intelligence"]), impact_annotation=deepcopy(note))
    return value, note


def test_source_facts_and_original_ai_are_separate_from_current_impact(sample):
    review, note = impact(sample)
    original = deepcopy(sample["envelope"]["briefing_draft"])
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "libssl3:amd64" in text and "3.0.22-1~deb12u2" in text and "bookworm" in text
    assert "보존 원천의 수정 기준 충족 기록" in text and "현재 자산 영향 · 미확인" in text
    assert "needs_confirmation" in text and "침해 판정 NOT_EVALUATED" in text
    assert "공개된 영향 브랜치 밖의 기록" in text
    assert note["summary_ko"] in text and note["next_questions_ko"][0] in text
    assert "모델 입력·출력과 기존 AI 검토 범위에 포함되지 않습니다" in text
    assert result["briefing"]["data"]["draft"] == original
    assert review["impact_sha256"] in text and result["requests"] == []


def test_unverified_source_keeps_read_only_annotation_without_generation(sample):
    impact(sample)
    sample["filter"] = "unverified"
    sample.pop("envelope")
    for value in (sample["detail"], sample["overview"]):
        value.update(origin_filter="unverified", origin="NOT_VERIFIED")
        for row in value["source_status"]:
            row["origin"] = "NOT_VERIFIED"
    for group in ("references", "soc_cases", "vulnerability_findings", "response_cases", "product_assessments", "bindings"):
        for row in sample["detail"][group]:
            row["origin"] = "NOT_VERIFIED"
    sample["detail"]["external_intelligence"]["kev"]["source_origin_counts"].update(HISTORICAL_MEASURED=0, NOT_VERIFIED=3)
    for link in sample["detail"]["external_intelligence"]["kev"]["rows"][0]["asset_sources"]:
        link["origin"] = "NOT_VERIFIED"
    sample["detail"]["external_intelligence"]["impact_review"]["evidence"][0]["origin"] = "NOT_VERIFIED"
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "출처 미확인" in text and sample["detail"]["impact_annotation"]["summary_ko"] in text
    assert "합성·미확인 자료로 모델 생성이나 검토 저장을 요청하지 않습니다" in text
    assert not any(row["attributes"].get("data-action") == "asset-briefing-generate" for row in nodes(result["detail"]))
    assert result["requests"] == []


def test_missing_observation_is_not_replaced_by_ingestion_timestamp(sample):
    review, _ = impact(sample)
    evidence = review["evidence"][0]
    evidence["package"]["binary_version"] = None
    evidence["observation"].update(observed_at_raw=None, observed_at_utc=None)
    sample["envelope"]["external_intelligence"]["impact_review"] = deepcopy(review)
    result = run(sample)
    assert not result.get("rejected"), result
    facts = {row["children"][0]["textContent"]: row["children"][1]["textContent"] for row in nodes(result["detail"])
             if row["tag"] == "div" and row.get("className") == "case-fact"}
    assert facts["원천 관측 시각 · 원문"] == "원천에 없음 · 미확인"
    assert facts["관측 시각 · UTC 정규화"] == "원천에 없음 · 미확인"
    assert facts["바이너리 패키지 버전 · 원천 기록"] == "원천에 없음 · 미확인"
    assert facts["자료 반입 시각 · UTC"] == evidence["ingestion"]["imported_at_utc"]


def test_bad_impact_binding_does_not_hide_original_source_or_ai(sample):
    review, _ = impact(sample)
    review["source_context_sha256"] = "f" * 64
    review["summary_ko"] = "PRIVATE_WRONG_ASSET_IMPACT"
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "자산 영향 검토의 근거 연결을 확인하지 못했습니다" in text
    assert "PRIVATE_WRONG_ASSET_IMPACT" not in text
    assert sample["envelope"]["briefing_draft"]["briefing"]["summary"] in text
    assert "needs_confirmation" in text


def test_unavailable_source_does_not_become_confirmed_or_safe(sample):
    review, _ = impact(sample)
    review.update(status="UNAVAILABLE", comparison="SOURCE_EVIDENCE_UNAVAILABLE", evidence=[],
                  published_range_comparison="NOT_COMPARED", summary_ko="합성 원천 대조 자료를 확인하지 못했습니다.")
    sample["envelope"]["external_intelligence"]["impact_review"] = deepcopy(review)
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "원천 대조 자료 미확인" in text and "현재 자산 영향 · 미확인" in text
    assert "libssl3:amd64" not in text and "3.0.22-1~deb12u2" not in text


def test_report_requires_same_impact_review_hash(sample):
    impact(sample)
    report = {"asset_id": "fixture-asset", "origin": "measured", "context_sha256": "a" * 64,
        "report_markdown": "PRIVATE_STALE_IMPACT_REPORT", "ai_briefing": deepcopy(sample["envelope"]),
        "external_intelligence": deepcopy(sample["detail"]["external_intelligence"])}
    report["external_intelligence"]["impact_review"]["impact_sha256"] = "f" * 64
    sample.update(action="report", responses=[{"status": 200, "body": report}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["report"] is None and result["reportError"]
    assert "PRIVATE_STALE_IMPACT_REPORT" not in content(result["detail"])
    assert result["requests"][0]["method"] == "GET"
