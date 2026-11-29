"""Synthetic optional-annotation DOM boundaries; no runtime/model acceptance."""
import runpy
from copy import deepcopy
from pathlib import Path

import pytest

from dashboard.asset_evidence_comparison import build_asset_evidence_comparison
from dashboard.integrated_assets import canonical_sha256

ROOT = Path(__file__).resolve().parents[1]
ASSET = runpy.run_path(str(ROOT / "tests/test_integrated_assets_shell.py"))
RUNTIME = runpy.run_path(str(ROOT / "tests/test_asset_runtime_observation_shell.py"))
NODE, nodes, content = ASSET["NODE"], ASSET["nodes"], ASSET["content"]
pytestmark = pytest.mark.skipif(NODE is None, reason="Node.js required")


def kev_reference(value, membership="IN_CATALOG"):
    detail = value["detail"]
    catalog = {"publisher": "CISA", "repository": "https://github.com/cisagov/kev-data", "commit": "1" * 40,
        "sha256": "2" * 64, "source_url": "https://raw.githubusercontent.com/cisagov/kev-data/" + "1" * 40 + "/known_exploited_vulnerabilities.json",
        "catalog_version": "2099.01.01", "date_released": "2099-01-01T00:00:00Z", "retrieved_at_utc": "2099-01-02T00:00:00Z",
        "count": 1, "bytes": 100, "freshness": "PINNED_SNAPSHOT_NOT_LIVE", "integrity": "SHA256_MATCH", "license": "CC0-1.0"}
    links = [{"group": group, "row_id": detail[group][0][key], "origin": "HISTORICAL_MEASURED", "reference_ids": detail[group][0]["reference_ids"][:]}
        for group, key in (("vulnerability_findings", "finding_id"), ("response_cases", "case_id"), ("product_assessments", "product_sha256"))]
    return {"schema_version": 1, "status": "AVAILABLE", "reason": "KEV_REFERENCE_READY", "asset_id": detail["asset"]["id"],
        "source_context_sha256": detail["context_sha256"], "origin": "EXTERNAL_PUBLISHED_REFERENCE", "source": catalog,
        "counts": {"cves": 1, "in_catalog": int(membership == "IN_CATALOG"), "not_listed": int(membership != "IN_CATALOG"), "source_links": 3, "non_cve_identifiers": 0},
        "source_origin_counts": {"HISTORICAL_MEASURED": 3, "SYNTHETIC": 0, "NOT_VERIFIED": 0},
        "rows": [{"cve_id": "CVE-2099-0001", "catalog_membership": membership,
            "record": {"cveID": "CVE-2099-0001", "vendorProject": "SYNTHETIC", "product": "fixture", "vulnerabilityName": "SYNTHETIC catalog reference"} if membership == "IN_CATALOG" else None,
            "asset_sources": links, "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED"}],
        "reference_sha256": "3" * 64, "asset_applicability": "NOT_EVALUATED", "incident_verdict": "NOT_EVALUATED", "runtime_verified": False, "actions_created": 0, "approval_requests": []}


def source_record(detail):
    finding = detail["vulnerability_findings"][0]
    return {"finding_id": finding["finding_id"], "cve_id": finding["vulnerability_id"], "source_asset_id": finding["source_asset_id"],
        "run_id": "fixture-run", "source_sha256": detail["references"][1]["sha256"], "origin": finding["origin"],
        "package": {"binary_name": "fixture-package", "binary_version": "fixture-v1", "source_name": "fixture-package", "source_version": "fixture-v1", "architecture": "amd64", "distribution": "fixture12"},
        "observation": {"observation_id": "fixture-observation", "record_locator": "fixture-record-1", "observed_at_raw": "2099-01-01T01:00:00Z", "observed_at_utc": "2099-01-01T01:00:00Z"},
        "ingestion": {"imported_at_utc": "2099-01-02T01:00:00Z", "run_started_at_utc": "2099-01-01T00:00:00Z", "run_finished_at_utc": "2099-01-01T02:00:00Z"},
        "producer_assessment": {"decision": finding["vulnerability_verdict"], "decided_at_utc": "2099-01-01T02:00:00Z", "reason": finding["reason"], "rule_version": "fixture-r1", "comparator": "fixture-exact"},
        "vendor_advisory": {"snapshot_id": None, "as_of": None, "source_url": None, "source_sha256": None, "release": None, "source_package": None, "cve_id": None, "fixed_version": None, "tracker_status": None}}


def sample(*, with_runtime=False, records=None, membership="IN_CATALOG"):
    value = ASSET["sample"].__wrapped__()
    detail = value["detail"]
    detail["bindings"].append({"producer": "assessment", "source_asset_id": "fixture-assessment", "mapping_basis": "SYNTHETIC explicit binding",
        "evidence_sha256": detail["references"][1]["sha256"], "origin": "HISTORICAL_MEASURED"})
    next(row for row in detail["source_status"] if row["producer"] == "assessment")["run_id"] = "fixture-run"
    kev = kev_reference(value, membership)
    external = detail.setdefault("external_intelligence", {})
    external["kev"] = kev
    runtime = None
    if with_runtime:
        runtime = RUNTIME["annotation"](detail["asset"]["id"], detail["context_sha256"])
        runtime["packages"][0].update(name="fixture-package", full_version="fixture-v1")
        runtime["loaded_libraries"][0]["package_owner"].update(name="fixture-package", full_version="fixture-v1")
        runtime["context_sha256"] = canonical_sha256({key: item for key, item in runtime.items() if key != "context_sha256"})
        external["asset_runtime_observation"] = runtime
        external["asset_runtime_registry_context_sha256"] = detail["context_sha256"]
    rows = [source_record(detail)] if records is None else records
    comparison = build_asset_evidence_comparison(detail, kev, lambda _requests: deepcopy(rows), runtime,
        detail["context_sha256"] if runtime else None)
    external["evidence_comparison"] = comparison
    annotation = {"origin": "APPLICATION_SOURCE_COMPARISON_ANNOTATION", "comparison_sha256": comparison["comparison_sha256"],
        "model_coverage": "NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT", "ai_review_scope": "EXISTING_MODEL_DRAFT_ONLY"}
    detail["evidence_comparison_annotation"] = annotation
    value["envelope"].update(external_intelligence=deepcopy(external), evidence_comparison_annotation=deepcopy(annotation))
    return value


def panel(result):
    return next(item for item in nodes(result["detail"]) if "asset-evidence-comparison" in item.get("className", "").split())


def test_source_package_time_kev_and_runtime_strings_stay_separate_from_old_ai_and_report():
    value = sample(with_runtime=True)
    original = deepcopy(value["envelope"]["briefing_draft"])
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    text = content(panel(result))
    for label in ("자산 영향 근거 대조", "전체 취약점 결과", "명시 CVE 결과", "CVE-2099-0001", "needs_confirmation", "NOT VERIFIED",
                  "fixture-package", "fixture-v1", "2099-01-01T01:00:00", "2099-01-02T01:00:00", "등재 · 자산 영향과 별도",
                  "수집 시각", "보존 버전 문자열 일치", "수집 시점 매핑 관측", "CVE 영향 평가가 아닙니다", "이전 모델이 이 주석을 읽었다고 표시하지 않습니다"):
        assert label in text
    assert "이 대조 주석은 미확인" not in text
    assert result["briefing"]["data"]["draft"] == original and result["report"] == value["detail"]["report_markdown"]
    assert result["requests"] == []
    assert not any(item.get("tag") in {"input", "textarea", "select"} for item in nodes(panel(result)))
    reference_ids = {item["id"] for item in value["detail"]["references"]}
    buttons = [item for item in nodes(panel(result)) if item.get("tag") == "button"]
    assert buttons and all(item["attributes"].get("type") == "button" and
                           item["attributes"].get("data-asset-ref") in reference_ids
                           for item in buttons)


def test_absent_or_null_comparison_keeps_previous_asset_dom_and_briefing_exact():
    value = ASSET["sample"].__wrapped__()
    before = ASSET["run"](value)
    value["detail"].setdefault("external_intelligence", {})["evidence_comparison"] = None
    after = ASSET["run"](value)
    assert before["detail"] == after["detail"] and before["briefing"] == after["briefing"]
    assert "자산 영향 근거 대조" not in content(after["detail"])


@pytest.mark.parametrize("mutation", ["asset", "source", "counts", "finding", "origin", "reference", "action", "impact", "coverage", "package-path"])
def test_bad_optional_annotation_isolated_without_hiding_existing_asset_or_ai(mutation):
    value = sample()
    note = value["detail"]["external_intelligence"]["evidence_comparison"]
    row = note["rows"][0]
    if mutation == "asset": note["asset_id"] = "another-asset"
    elif mutation == "source": note["source_context_sha256"] = "f" * 64
    elif mutation == "counts": note["counts"]["omitted_findings"] = 1
    elif mutation == "finding": row["finding_id"] = "unrelated-result"
    elif mutation == "origin": row["origin"] = "SYNTHETIC"
    elif mutation == "reference": row["source_record"]["source_sha256"] = "f" * 64
    elif mutation == "action": note["actions_created"] = 1
    elif mutation == "impact": note["asset_impact"] = "VULNERABLE"
    elif mutation == "coverage": value["detail"]["evidence_comparison_annotation"]["model_coverage"] = "MODEL_READ_IT"
    else: row["source_record"]["package"]["binary_name"] = "/PRIVATE/path/package"
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    assert "이 대조 주석은 미확인" in content(panel(result))
    assert "/PRIVATE/path" not in content(panel(result))
    assert "SYNTHETIC UI fixture asset" in content(result["detail"])
    assert result["briefing"]["data"]["draft"] == value["envelope"]["briefing_draft"] and result["requests"] == []


def test_foreign_runtime_identity_is_not_combined_with_this_assets_source_versions():
    value = sample(with_runtime=True)
    value["detail"]["external_intelligence"]["evidence_comparison"]["rows"][0]["runtime_comparison"]["asset_id"] = "different-host"
    result = ASSET["run"](value)
    assert "이 대조 주석은 미확인" in content(panel(result))
    assert "보존 버전 문자열 일치" not in content(panel(result))
    assert result["requests"] == []


def test_canonical_all_registry_context_may_differ_from_selected_origin_context():
    value = sample(with_runtime=True)
    detail = value["detail"]
    external = detail["external_intelligence"]
    runtime = external["asset_runtime_observation"]
    runtime["registry_context_sha256"] = "b" * 64
    runtime["context_sha256"] = canonical_sha256({key: item for key, item in runtime.items() if key != "context_sha256"})
    external["asset_runtime_registry_context_sha256"] = "b" * 64
    note = build_asset_evidence_comparison(detail, external["kev"], lambda _requests: [source_record(detail)], runtime, "b" * 64)
    external["evidence_comparison"] = note
    detail["evidence_comparison_annotation"]["comparison_sha256"] = note["comparison_sha256"]
    value["envelope"].update(external_intelligence=deepcopy(external), evidence_comparison_annotation=deepcopy(detail["evidence_comparison_annotation"]))
    result = ASSET["run"](value)
    assert "이 대조 주석은 미확인" not in content(panel(result))
    assert "보존 버전 문자열 일치" in content(panel(result))
    assert detail["context_sha256"] == "a" * 64 and result["requests"] == []


def test_different_version_string_does_not_infer_version_order_or_cve_impact():
    value = sample(with_runtime=True)
    detail = value["detail"]
    external = detail["external_intelligence"]
    record = source_record(detail)
    record["package"]["binary_version"] = "fixture-v2"
    note = build_asset_evidence_comparison(detail, external["kev"], lambda _requests: [record],
        external["asset_runtime_observation"], detail["context_sha256"])
    external["evidence_comparison"] = note
    detail["evidence_comparison_annotation"]["comparison_sha256"] = note["comparison_sha256"]
    result = ASSET["run"](value)
    text = content(panel(result))
    assert "보존 버전 문자열 다름" in text and "CVE 영향 평가가 아닙니다" in text
    assert "needs_confirmation" in text and "fixture-v1" in text and "fixture-v2" in text
    assert result["requests"] == []


def test_unavailable_and_ambiguous_records_preserve_unknowns_instead_of_selecting_a_package():
    value = sample(records=[])
    result = ASSET["run"](value)
    assert "보존 패키지·버전·관측 시각을 확인하지 못했습니다" in content(panel(result))
    assert "버전 대조 불가" in content(panel(result)) and "이 대조 주석은 미확인" not in content(panel(result))
    record = source_record(value["detail"])
    ambiguous = sample(records=[record, deepcopy(record)])
    result = ASSET["run"](ambiguous)
    assert "원천 기록 2개" in content(panel(result))
    assert "fixture-v1" not in content(panel(result))


def test_invalid_single_source_record_is_unknown_without_discarding_the_whole_annotation():
    initial = sample()
    record = source_record(initial["detail"])
    record["package"]["unexpected_raw"] = "DO NOT DISPLAY"
    value = sample(records=[record])
    result = ASSET["run"](value)
    assert "이 대조 주석은 미확인" not in content(panel(result)) and "DO NOT DISPLAY" not in content(panel(result))
    assert "버전 대조 불가" in content(panel(result))


def test_missing_observation_time_is_not_replaced_by_import_time_or_current_time():
    initial = sample()
    record = source_record(initial["detail"])
    record["observation"].update(observed_at_raw=None, observed_at_utc=None)
    value = sample(records=[record])
    result = ASSET["run"](value)
    text = content(panel(result))
    assert "관측한 시각이 필요합니다" in text and "반입 시각으로 대신하지 않습니다" in text
    assert "원천 관측 시각 · UTC 정규화" in text and "미제공 · 미확인" in text


def test_non_listed_catalog_result_is_not_presented_as_safe_or_currently_fixed():
    value = sample(membership="NOT_LISTED_IN_THIS_SNAPSHOT")
    result = ASSET["run"](value)
    assert "이 사본에 미등재 · 안전 판정 아님" in content(panel(result))
    assert "현재 자산의 CVE 영향은 아직 평가하지 않았습니다" in content(panel(result))


def test_selection_limit_and_omission_counts_are_explicit():
    value = sample()
    detail = value["detail"]
    original = deepcopy(detail["vulnerability_findings"][0])
    for number in range(1, 18):
        detail["vulnerability_findings"].append({**deepcopy(original), "finding_id": f"fixture-finding-{number:02d}"})
    detail["counts"]["vulnerability_findings"] = len(detail["vulnerability_findings"])
    kev = detail["external_intelligence"]["kev"]
    record = source_record(detail)
    note = build_asset_evidence_comparison(detail, kev, lambda _requests: [record])
    detail["external_intelligence"]["evidence_comparison"] = note
    detail["evidence_comparison_annotation"]["comparison_sha256"] = note["comparison_sha256"]
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    assert "이 대조 주석은 미확인" not in content(panel(result))
    assert "최대 16개" in content(panel(result)) and "생략한 CVE 결과" in content(panel(result))
    assert len([item for item in nodes(panel(result)) if "asset-evidence-row" in item.get("className", "").split()]) == 16


def test_minimal_unavailable_projection_stays_local_to_the_optional_panel():
    value = ASSET["sample"].__wrapped__()
    detail = value["detail"]
    detail["external_intelligence"] = {"evidence_comparison": {"schema_version": 1,
        "scope": "ASSET_EVIDENCE_STRING_COMPARISON_ONLY", "status": "UNAVAILABLE", "asset_id": detail["asset"]["id"],
        "source_context_sha256": detail["context_sha256"], "error": "ASSET_EVIDENCE_COMPARISON_UNAVAILABLE"}}
    result = ASSET["run"](value)
    assert not result.get("rejected"), result
    assert "이 대조 주석은 미확인" in content(panel(result))
    assert result["briefing"]["data"]["draft"] == value["envelope"]["briefing_draft"] and result["requests"] == []
