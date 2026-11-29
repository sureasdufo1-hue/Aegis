"""Synthetic multi-finding evidence fixtures, never current vulnerability acceptance."""
from copy import deepcopy

import pytest

from dashboard.asset_evidence_comparison import (
    SCOPE,
    append_asset_evidence_comparison_markdown,
    build_asset_evidence_comparison,
)
from dashboard.integrated_assets import canonical_sha256


def fixture():
    """Public pure fixture factory: detail, KEV, source records, runtime annotation."""
    reference = "asset-ref-" + "a" * 24
    finding = {"finding_id": "83", "producer": "assessment", "source_asset_id": "fixture-native",
        "vulnerability_id": "CVE-2014-0160", "origin": "NOT_VERIFIED", "reference_ids": [reference],
        "vulnerability_verdict": "package_patch_confirmed", "manual_verdict": "NOT VERIFIED",
        "severity": "high", "reason": "Recorded synthetic producer judgment only"}
    detail = {"asset": {"id": "fixture-asset"}, "context_sha256": "a" * 64, "origin_filter": "unverified",
        "vulnerability_findings": [finding],
        "references": [{"id": reference, "producer": "assessment", "sha256": "b" * 64, "origin": "NOT_VERIFIED"}],
        "bindings": [{"producer": "assessment", "source_asset_id": "fixture-native", "evidence_sha256": "b" * 64}],
        "source_status": [{"producer": "assessment", "source_asset_id": "fixture-native", "status": "AVAILABLE", "run_id": "fixture-run"}]}
    kev = {"status": "AVAILABLE", "asset_id": "fixture-asset", "source_context_sha256": "a" * 64,
        "reference_sha256": "c" * 64, "rows": [{"cve_id": "CVE-2014-0160", "catalog_membership": "IN_CATALOG"}]}
    row = {"finding_id": "83", "cve_id": "CVE-2014-0160", "source_asset_id": "fixture-native", "run_id": "fixture-run",
        "source_sha256": "b" * 64, "origin": "NOT_VERIFIED",
        "package": {"binary_name": "libssl3:amd64", "binary_version": "3.0.22-1~deb12u2", "source_name": "openssl",
            "source_version": "3.0.22-1~deb12u2", "architecture": "amd64", "distribution": "bookworm"},
        "observation": {"observation_id": "75", "record_locator": "/packages/74", "observed_at_raw": None,
            "observed_at_utc": "2026-01-01T00:00:00Z"},
        "ingestion": {"imported_at_utc": "2026-01-03T00:00:00Z", "run_started_at_utc": None, "run_finished_at_utc": None},
        "producer_assessment": {"decision": "package_patch_confirmed", "decided_at_utc": "2026-01-04T00:00:00Z",
            "reason": "Recorded synthetic judgment", "rule_version": "fixture-rule", "comparator": "fixture-comparator"},
        "vendor_advisory": {"snapshot_id": "1", "as_of": "2025-12-31T00:00:00Z",
            "source_url": "https://security-tracker.debian.org/tracker/data/json", "source_sha256": "d" * 64,
            "release": "bookworm", "source_package": "openssl", "cve_id": "CVE-2014-0160", "fixed_version": "1.0.1g-1", "tracker_status": "resolved"}}
    package = {"name": "libssl3:amd64", "status": "install ok installed", "full_version": "3.0.22-1~deb12u2",
               "architecture": "amd64", "installed": True}
    receipt = "e" * 64
    runtime = {"schema_version": 1, "scope": "ASSET_RUNTIME_COLLECTION_ONLY", "status": "AVAILABLE",
        "asset_id": "fixture-asset", "registry_context_sha256": "a" * 64, "collected_at_utc": "2026-01-05T00:00:00Z",
        "binding": {"vmx_sha256": "f" * 64, "vmware_bios_uuid": "12345678-1234-4234-8234-123456789012",
            "guest_dmi_uuid": "12345678-1234-4234-8234-123456789012", "ssh_host_key_sha256": "1" * 64,
            "verified_at_collection": True}, "boot": {"boot_id": "22345678-1234-4234-8234-123456789012", "stable": True},
        "service": {"name": "ssh.service", "pid": 42, "start_ticks": 99, "exe_sha256": "2" * 64, "stable": True},
        "packages": [package], "loaded_libraries": [{"file_name": "libcrypto.so.3", "sha256": "3" * 64,
            "mapping_verified": True, "package_owner": deepcopy(package)}], "gaps": [], "limitations": [],
        "source_receipt_sha256": receipt, "reference": {"id": "host-runtime-" + receipt[:24], "sha256": receipt,
            "hash_scope": "PINNED_COLLECTION_RECEIPT", "origin": "measured"}, "current_identity_verified": False,
        "cve_impact": "NOT_EVALUATED", "patch_status": "NOT_EVALUATED", "incident_verdict": "UNRESOLVED",
        "counts_as_accepted_alert": False, "actions_created": 0, "model_calls": 0}
    runtime["context_sha256"] = canonical_sha256(runtime)
    return detail, kev, [row], runtime


def build(detail, kev, rows, runtime=None, registry_sha=None):
    return build_asset_evidence_comparison(detail, kev, lambda _: deepcopy(rows), runtime,
        runtime_registry_context_sha256=registry_sha)


def test_source_and_collection_strings_are_separate_without_affecting_original():
    detail, kev, records, runtime = fixture()
    before = deepcopy((detail, kev, records, runtime))
    result = build(detail, kev, records, runtime, "a" * 64)
    row = result["rows"][0]
    assert result["scope"] == SCOPE and result["asset_impact"] == result["incident_verdict"] == "NOT_EVALUATED"
    assert row["origin"] == "NOT_VERIFIED" and row["source_status"] == "AVAILABLE"
    assert row["producer_assessment"]["decision"] == "package_patch_confirmed"
    assert row["kev"]["catalog_membership"] == "IN_CATALOG"
    assert row["runtime_comparison"]["comparison"] == "SAME_STRING"
    assert row["runtime_comparison"]["source_receipt_sha256"] == runtime["source_receipt_sha256"]
    assert row["source_record"]["observation"]["observed_at_utc"] != row["runtime_comparison"]["collected_at_utc"]
    assert "CURRENT_IMPACT_NOT_EVALUATED" in row["gaps"] and (detail, kev, records, runtime) == before
    assert result["actions_created"] == result["model_calls"] == 0 and result["approval_requests"] == []


def test_selection_prioritizes_kev_and_caps_findings_with_one_loader_call():
    detail, kev, records, _ = fixture()
    base = detail["vulnerability_findings"][0]
    detail["vulnerability_findings"] = [{**base, "finding_id": f"{index:03}", "vulnerability_id": f"CVE-2026-{1000+index}"}
                                        for index in range(20)]
    kev["rows"] = [{"cve_id": "CVE-2026-1019", "catalog_membership": "IN_CATALOG"}]
    calls = []
    def loader(selection):
        calls.append(deepcopy(selection))
        return [{**records[0], "finding_id": row["finding_id"], "cve_id": row["cve_id"],
                 "vendor_advisory": {**records[0]["vendor_advisory"], "cve_id": row["cve_id"]}} for row in selection]
    result = build_asset_evidence_comparison(detail, kev, loader)
    assert len(calls) == 1 and len(calls[0]) == len(result["rows"]) == 16
    assert result["rows"][0]["finding_id"] == "019" and result["rows"][1]["finding_id"] == "000"
    assert result["counts"] == {"total_findings": 20, "eligible_cve_findings": 20, "selected_findings": 16, "omitted_findings": 4}
    assert result["status"] == "AVAILABLE" and "KEV_LISTED_REVIEW_PRIORITY" in result["rows"][0]["priority_reasons"]


def test_no_explicit_cve_preserves_unrelated_report_and_never_calls_loader():
    detail, kev, _, _ = fixture()
    detail["vulnerability_findings"][0]["vulnerability_id"] = "free text CVE-2014-0160 and CVE-2021-0001"
    def forbidden(_): pytest.fail("No source read for non-CVE identifier")
    assert build_asset_evidence_comparison(detail, kev, forbidden) is None
    assert append_asset_evidence_comparison_markdown("EXACT\r\noriginal  \n", None) == "EXACT\r\noriginal  \n"


@pytest.mark.parametrize("key,value", [("source_sha256", "f" * 64), ("run_id", "other-run"),
                                      ("source_asset_id", "other-asset"), ("cve_id", "CVE-2099-9999"),
                                      ("origin", "HISTORICAL_MEASURED")])
def test_other_source_run_asset_cve_or_origin_cannot_join(key, value):
    detail, kev, records, _ = fixture()
    records[0][key] = value
    result = build(detail, kev, records)
    assert result["rows"][0]["source_record"] is None and result["status"] == "UNAVAILABLE"
    assert result["rows"][0]["origin"] == "NOT_VERIFIED"


def test_multiple_package_versions_are_ambiguous_without_picking_newest():
    detail, kev, records, _ = fixture()
    duplicate = deepcopy(records[0]); duplicate["package"]["binary_version"] = "1.0.1f"
    duplicate["observation"]["observed_at_utc"] = "2026-02-01T00:00:00Z"
    result = build(detail, kev, [*records, duplicate])
    row = result["rows"][0]
    assert row["source_status"] == "AMBIGUOUS" and row["source_record_count"] == 2 and row["source_record"] is None
    assert "MULTIPLE_SOURCE_RECORDS" in row["gaps"]


def test_observation_time_missing_does_not_use_import_or_run_time():
    detail, kev, records, _ = fixture()
    records[0]["observation"]["observed_at_utc"] = None
    result = build(detail, kev, records)
    row = result["rows"][0]
    assert row["source_record"]["observation"]["observed_at_utc"] is None
    assert row["source_record"]["ingestion"]["imported_at_utc"] is not None
    assert "SOURCE_OBSERVATION_TIME_MISSING" in row["gaps"]


@pytest.mark.parametrize("mutation", ["other-asset", "wrong-registry", "missing-registry", "changed-digest"])
def test_runtime_never_crosses_asset_or_canonical_registry_binding(mutation):
    detail, kev, records, runtime = fixture()
    sha = "a" * 64
    if mutation == "other-asset": runtime["asset_id"] = "other-asset"
    elif mutation == "wrong-registry": sha = "f" * 64
    elif mutation == "missing-registry": sha = None
    else: runtime["collected_at_utc"] = "2026-02-01T00:00:00Z"
    result = build(detail, kev, records, runtime, sha)
    row = result["rows"][0]
    assert result["runtime_status"] == "UNAVAILABLE" and row["runtime_comparison"]["comparison"] == "NOT_COMPARABLE"
    assert row["runtime_comparison"]["package_matches"] == row["runtime_comparison"]["library_matches"] == []


def test_filtered_detail_and_all_registry_hashes_may_differ_explicitly():
    detail, kev, records, runtime = fixture()
    runtime["registry_context_sha256"] = "f" * 64
    runtime["context_sha256"] = canonical_sha256({key: value for key, value in runtime.items() if key != "context_sha256"})
    result = build(detail, kev, records, runtime, "f" * 64)
    assert result["source_context_sha256"] == "a" * 64 and result["runtime_status"] == "AVAILABLE"


@pytest.mark.parametrize("missing", ["source", "package-name", "architecture"])
def test_unperformed_runtime_search_is_not_labeled_package_not_found(missing):
    detail, kev, records, runtime = fixture()
    if missing == "source": records = []
    elif missing == "package-name": records[0]["package"]["binary_name"] = None
    else: records[0]["package"]["architecture"] = None
    row = build(detail, kev, records, runtime, "a" * 64)["rows"][0]
    assert "EXACT_RUNTIME_PACKAGE_NOT_FOUND" not in row["gaps"]
    assert ("SOURCE_RECORD_UNAVAILABLE" in row["gaps"] if missing == "source" else "PACKAGE_IDENTITY_INCOMPLETE" in row["gaps"])


@pytest.mark.parametrize("mutation,expected", [("near-name", "NOT_COMPARABLE"), ("wrong-arch", "NOT_COMPARABLE"),
    ("not-installed", "NOT_COMPARABLE"), ("different", "DIFFERENT_STRING"), ("not-mapped", "SAME_STRING")])
def test_runtime_requires_exact_package_arch_and_mapping_roles(mutation, expected):
    detail, kev, records, runtime = fixture()
    package, library = runtime["packages"][0], runtime["loaded_libraries"][0]
    if mutation == "near-name": package["name"] = library["package_owner"]["name"] = "libssl3t64:amd64"
    elif mutation == "wrong-arch": package["architecture"] = library["package_owner"]["architecture"] = "arm64"
    elif mutation == "not-installed": package["status"] = library["package_owner"]["status"] = "deinstall ok config-files"
    elif mutation == "different": package["full_version"] = library["package_owner"]["full_version"] = "3.0.13-0ubuntu3.16"
    else: library["mapping_verified"] = False
    runtime["context_sha256"] = canonical_sha256({key: value for key, value in runtime.items() if key != "context_sha256"})
    row = build(detail, kev, records, runtime, "a" * 64)["rows"][0]
    assert row["runtime_comparison"]["comparison"] == expected
    if mutation == "not-mapped": assert row["runtime_comparison"]["library_matches"] == []
    assert row["producer_assessment"]["decision"] == "package_patch_confirmed"


def test_changed_advisory_or_producer_verdict_is_not_an_exact_source_join():
    detail, kev, records, _ = fixture()
    records[0]["vendor_advisory"]["source_package"] = "other-package"
    assert build(detail, kev, records)["rows"][0]["source_record"] is None
    records = fixture()[2]; records[0]["producer_assessment"]["decision"] = "affected_confirmed"
    assert build(detail, kev, records)["rows"][0]["source_record"] is None


def test_append_preserves_entire_original_prefix_and_does_not_change_ai_authority():
    detail, kev, records, _ = fixture()
    result = build(detail, kev, records)
    original = "PRESERVED AI OUTPUT\r\n\n  original whitespace  \n"
    rendered = append_asset_evidence_comparison_markdown(original, result)
    assert rendered.encode().startswith(original.encode())
    assert result["comparison_sha256"] in rendered and "NOT_COMPARABLE" in rendered
    assert "현재 자산 영향" in rendered and "SAME_STRING" in rendered
