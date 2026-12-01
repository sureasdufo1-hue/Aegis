"""Synthetic DOM contracts; these fixtures do not attest asset impact or native AI."""
from copy import deepcopy

import pytest

from tests.test_integrated_assets_shell import NODE, content, nodes, run
from tests.test_integrated_assets_shell import sample as sample

pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required for DOM contract checks")


def reference(sample, membership="IN_CATALOG"):
    detail = sample["detail"]
    source = {"publisher": "CISA", "repository": "https://github.com/cisagov/kev-data",
        "commit": "1" * 40, "sha256": "2" * 64,
        "source_url": "https://raw.githubusercontent.com/cisagov/kev-data/" + "1" * 40 + "/known_exploited_vulnerabilities.json",
        "catalog_version": "2099.01.01", "date_released": "2099-01-01T00:00:00Z",
        "retrieved_at_utc": "2099-01-02T00:00:00Z", "count": 1, "bytes": 1898186,
        "freshness": "PINNED_SNAPSHOT_NOT_LIVE", "integrity": "SHA256_MATCH", "license": "CC0-1.0"}
    row = {"cve_id": "CVE-2099-0001", "catalog_membership": membership,
        "record": {"cveID": "CVE-2099-0001", "vendorProject": "SYNTHETIC", "product": "fixture",
                   "vulnerabilityName": "SYNTHETIC catalog reference"} if membership == "IN_CATALOG" else None,
        "asset_sources": [{"group": group, "row_id": detail[group][0][key], "origin": "HISTORICAL_MEASURED",
                           "reference_ids": detail[group][0]["reference_ids"][:]}
                          for group, key in (("vulnerability_findings", "finding_id"), ("response_cases", "case_id"),
                                             ("product_assessments", "product_sha256"))],
        "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED"}
    value = {"schema_version": 1, "status": "AVAILABLE", "reason": "KEV_REFERENCE_READY",
        "asset_id": detail["asset"]["id"], "source_context_sha256": detail["context_sha256"],
        "origin": "EXTERNAL_PUBLISHED_REFERENCE", "source": source,
        "counts": {"cves": 1, "in_catalog": int(membership == "IN_CATALOG"), "not_listed": int(membership != "IN_CATALOG"),
                   "source_links": 3, "non_cve_identifiers": 0},
        "source_origin_counts": {"HISTORICAL_MEASURED": 3, "SYNTHETIC": 0, "NOT_VERIFIED": 0},
        "rows": [row], "reference_sha256": "3" * 64, "asset_applicability": "NOT_EVALUATED",
        "incident_verdict": "NOT_EVALUATED", "runtime_verified": False, "actions_created": 0, "approval_requests": []}
    detail["external_intelligence"] = {"kev": value}
    return value



def annotation(sample, kev):
    value = {"origin": "DETERMINISTIC_PUBLIC_REFERENCE_ANNOTATION", "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT",
        "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY", "reference_sha256": kev["reference_sha256"], "status": kev["status"],
        "summary_ko": "합성 공개 목록의 연결이며 자산 적용성 판정은 별도입니다.",
        "next_questions_ko": ["현재 제품 버전과 원천 판정의 관측 시각을 대조할 수 있나요?"],
        "source_citation": {key: kev["source"][key] for key in ("publisher", "catalog_version", "date_released", "retrieved_at_utc", "commit", "sha256")},
        "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED", "model_executed": False,
        "actions_created": 0, "approval_requests": []}
    sample["envelope"].update(external_intelligence=deepcopy(sample["detail"]["external_intelligence"]), reference_annotation=value)
    return value



@pytest.mark.parametrize("membership,label", [("IN_CATALOG", "공개 KEV 등재"), ("NOT_LISTED_IN_THIS_SNAPSHOT", "이 사본에 미등재")])
def test_public_membership_and_metadata_stay_separate_from_source_judgment(sample, membership, label):
    kev = reference(sample, membership)
    value = annotation(sample, kev)
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert label in text and "CVE-2099-0001" in text and "CISA 사본 2099.01.01" in text
    assert "공개 목록 등재는 이 자산의 영향·침해 판정이 아닙니다" in text
    assert "needs_confirmation" in text and "RECORDED_NOT_VALIDATED" in text
    assert "1" * 40 in text and "2" * 64 in text and "3" * 64 in text
    assert value["summary_ko"] in text and value["next_questions_ko"][0] in text
    assert "공개 참고자료 주석 · 애플리케이션 작성" in text and "모델 입력·출력에 포함되지 않았으며" in text
    assert result["briefing"]["data"]["draft"] == sample["envelope"]["briefing_draft"]
    assert result["requests"] == []



def test_unavailable_reference_is_not_rendered_as_zero_matches(sample):
    kev = reference(sample)
    kev["source_context_sha256"] = "f" * 64
    malformed = run(sample)
    assert not malformed.get("rejected"), malformed
    assert "KEV 참고자료 연결을 확인하지 못했습니다" in content(malformed["detail"])
    assert sample["envelope"]["briefing_draft"]["briefing"]["summary"] in content(malformed["detail"])
    kev["source_context_sha256"] = sample["detail"]["context_sha256"]
    kev.update(status="UNAVAILABLE", reason="KEV_REFERENCE_UNAVAILABLE", source=None, counts=None, source_origin_counts=None, rows=[])
    result = run(sample)
    assert not result.get("rejected"), result
    text = content(result["detail"])
    assert "KEV 참고자료 연결을 확인하지 못했습니다" in text
    assert "공개 목록 등재 0개" not in text and "선택 출처의 명시 CVE 0개" not in text



def test_mixed_origins_are_not_promoted_into_measured_source_connections(sample):
    sample.pop("envelope")
    sample["filter"] = "all"
    for value in (sample["detail"], sample["overview"]): value.update(origin_filter="all", origin="MIXED")
    sample["detail"]["references"][1]["origin"] = "SYNTHETIC"
    sample["detail"]["vulnerability_findings"][0]["origin"] = "SYNTHETIC"
    kev = reference(sample)
    kev["rows"][0]["asset_sources"][0]["origin"] = "SYNTHETIC"
    kev["source_origin_counts"].update(HISTORICAL_MEASURED=2, SYNTHETIC=1)
    result = run(sample)
    assert not result.get("rejected"), result
    assert "원천 연결: 보존 실측 2 / 합성 1 / 미확인 0" in content(result["detail"])
    assert not any(item["attributes"].get("data-action") == "asset-briefing-generate" for item in nodes(result["detail"]))



def test_report_requires_the_same_external_reference_hash(sample):
    kev = reference(sample)
    annotation(sample, kev)
    report = {"asset_id": "fixture-asset", "origin": "measured", "context_sha256": "a" * 64,
              "report_markdown": "PRIVATE_STALE_REFERENCE_REPORT", "ai_briefing": sample["envelope"],
              "external_intelligence": deepcopy(sample["detail"]["external_intelligence"])}
    report["external_intelligence"]["kev"]["reference_sha256"] = "e" * 64
    sample.update(action="report", responses=[{"status": 200, "body": report}])
    result = run(sample)
    assert not result.get("rejected"), result
    assert result["report"] is None and result["reportError"]
    assert "PRIVATE_STALE_REFERENCE_REPORT" not in content(result["detail"])
