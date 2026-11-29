"""Constructed asset/catalog fixtures; no native model, network or Lab evidence."""
from copy import deepcopy

import pytest

from analyzer.kev_catalog import CatalogUnavailable
from dashboard.asset_kev import append_asset_kev_markdown, build_asset_kev
from dashboard.integrated_assets import canonical_sha256

_CVE = "CVE-2026-12345"
_REF = "asset-ref-" + "a" * 24
_HISTORY = "HISTORICAL_MEASURED"


class FixtureCatalog:
    def __init__(self):
        self.queries = []

    def metadata(self):
        return {"publisher": "CISA", "commit": "a" * 40, "sha256": "b" * 64,
                "catalog_version": "2026.11.25", "date_released": "2026-11-25T10:00:00Z",
                "retrieved_at_utc": "2026-11-27T10:00:00Z", "freshness": "PINNED_SNAPSHOT_NOT_LIVE"}

    def lookup(self, cve):
        self.queries.append(cve)
        return {"cve_id": cve, "source": self.metadata(),
                "catalog_membership": "IN_CATALOG" if cve == _CVE else "NOT_LISTED_IN_THIS_SNAPSHOT",
                "record": {"cveID": cve, "product": "Fixture product"} if cve == _CVE else None}


def source_detail(*, cve=_CVE, origin=_HISTORY, selection="measured"):
    return {"asset": {"id": "asset-one"}, "context_sha256": "c" * 64, "origin_filter": selection,
            "vulnerability_findings": [{"finding_id": "12", "vulnerability_id": cve,
                "vulnerability_verdict": "package_patch_confirmed", "manual_verdict": "confirmed",
                "origin": origin, "reference_ids": [_REF]}],
            "response_cases": [], "product_assessments": [],
            "references": [{"id": _REF, "origin": origin}]}


def test_explicit_cve_links_preserve_source_and_separate_authorities():
    detail, catalog = source_detail(), FixtureCatalog()
    before = deepcopy(detail)
    value = build_asset_kev(detail, catalog)
    assert detail == before
    assert value["status"] == "AVAILABLE" and value["rows"][0]["catalog_membership"] == "IN_CATALOG"
    assert value["source_context_sha256"] == detail["context_sha256"]
    assert value["reference_sha256"] != detail["context_sha256"]
    assert value["origin"] == "EXTERNAL_PUBLISHED_REFERENCE"
    assert value["asset_applicability"] == value["incident_verdict"] == "NOT_EVALUATED"
    assert value["runtime_verified"] is False and value["actions_created"] == 0 and value["approval_requests"] == []
    assert value["rows"][0]["asset_sources"] == [{"group": "vulnerability_findings", "row_id": "12",
                                                "origin": _HISTORY, "reference_ids": [_REF]}]
    assert "package_patch_confirmed" not in str(value)


def test_one_cve_keeps_distinct_case_and_product_links_without_triple_counting_cves():
    detail = source_detail()
    detail["vulnerability_findings"] = []
    detail["response_cases"] = [{"case_id": "GHSA-fixture", "vulnerability_ids": ["GHSA-fixture", _CVE, _CVE],
                                 "origin": _HISTORY, "reference_ids": [_REF]}]
    detail["product_assessments"] = [{"product_sha256": digest * 64, "vulnerability_id": _CVE,
                                     "origin": _HISTORY, "reference_ids": [_REF]} for digest in "de"]
    catalog = FixtureCatalog()
    value = build_asset_kev(detail, catalog)
    assert value["counts"] == {"cves": 1, "in_catalog": 1, "not_listed": 0,
                               "source_links": 3, "non_cve_identifiers": 1}
    assert catalog.queries == [_CVE]
    assert len(value["rows"][0]["asset_sources"]) == 3


def test_non_cve_ids_narratives_packages_and_soc_signatures_never_become_cves():
    detail = source_detail(cve="GHSA-fixture")
    detail["vulnerability_findings"][0].update(reason="Detected " + _CVE, location=_CVE)
    detail["soc_cases"] = [{"signature": _CVE}]
    detail["package"] = _CVE
    value = build_asset_kev(detail, FixtureCatalog())
    assert value["status"] == "AVAILABLE" and value["counts"]["cves"] == 0 and value["rows"] == []
    assert value["counts"]["non_cve_identifiers"] == 1


@pytest.mark.parametrize("identifier", ["cve-2026-12345", " " + _CVE, _CVE + " ",
                                        "https://example.invalid/" + _CVE, _CVE + ",CVE-2026-12346"])
def test_only_exact_explicit_cve_tokens_are_queried(identifier):
    catalog = FixtureCatalog()
    result = build_asset_kev(source_detail(cve=identifier), catalog)
    assert result["status"] == "AVAILABLE" and result["counts"]["cves"] == 0 and catalog.queries == []


def test_unlisted_is_never_a_safe_or_unaffected_judgment():
    result = build_asset_kev(source_detail(cve="CVE-2099-12345"), FixtureCatalog())
    assert result["rows"][0]["catalog_membership"] == "NOT_LISTED_IN_THIS_SNAPSHOT"
    assert result["counts"]["not_listed"] == 1 and result["rows"][0]["record"] is None
    assert result["rows"][0]["asset_applicability"] == "NOT_EVALUATED"
    assert result["rows"][0]["incident_verdict"] == "NOT_EVALUATED"


def test_unknown_and_synthetic_links_keep_their_original_provenance():
    detail = source_detail(selection="all")
    for index, origin in enumerate(("SYNTHETIC", "NOT_VERIFIED"), 2):
        ref = "asset-ref-" + str(index) * 24
        detail["references"].append({"id": ref, "origin": origin})
        detail["vulnerability_findings"].append({"finding_id": str(index), "vulnerability_id": _CVE,
                                                 "origin": origin, "reference_ids": [ref]})
    result = build_asset_kev(detail, FixtureCatalog())
    assert result["source_origin_counts"] == {_HISTORY: 1, "SYNTHETIC": 1, "NOT_VERIFIED": 1}
    assert {row["origin"] for row in result["rows"][0]["asset_sources"]} == {_HISTORY, "SYNTHETIC", "NOT_VERIFIED"}


@pytest.mark.parametrize("change", ["foreign_ref", "foreign_origin", "wrong_scope", "invalid_context"])
def test_broken_source_identity_or_scope_returns_unavailable_not_partial_success(change):
    detail = source_detail()
    if change == "foreign_ref":
        detail["vulnerability_findings"][0]["reference_ids"] = ["asset-ref-" + "f" * 24]
    elif change == "foreign_origin":
        detail["references"][0]["origin"] = "SYNTHETIC"
    elif change == "wrong_scope":
        detail["vulnerability_findings"][0]["origin"] = "NOT_VERIFIED"
    else:
        detail["context_sha256"] = "not-a-hash"
    result = build_asset_kev(detail, FixtureCatalog())
    assert result["status"] == "UNAVAILABLE" and result["reason"] == "ASSET_CVE_INPUT_INVALID"
    assert result["counts"] is None and result["source_origin_counts"] is None and result["rows"] == []


def test_missing_catalog_and_mid_lookup_failure_do_not_claim_empty_success():
    value = build_asset_kev(source_detail(), None)
    assert value["status"] == "UNAVAILABLE" and value["reason"] == "KEV_REFERENCE_UNAVAILABLE"
    assert value["counts"] is None

    class BrokenCatalog(FixtureCatalog):
        def lookup(self, cve):
            if cve != _CVE:
                raise CatalogUnavailable("KEV_CATALOG_UNAVAILABLE")
            return super().lookup(cve)

    detail = source_detail()
    detail["vulnerability_findings"].append({"finding_id": "13", "vulnerability_id": "CVE-2026-12346",
                                             "origin": _HISTORY, "reference_ids": [_REF]})
    result = build_asset_kev(detail, BrokenCatalog())
    assert result["status"] == "UNAVAILABLE" and result["rows"] == [] and result["counts"] is None


def test_conflicting_catalog_membership_cannot_become_an_unlisted_success():
    class ConflictingCatalog(FixtureCatalog):
        def lookup(self, cve):
            return {**super().lookup(cve), "catalog_membership": "UNKNOWN"}

    result = build_asset_kev(source_detail(), ConflictingCatalog())
    assert result["status"] == "UNAVAILABLE" and result["reason"] == "KEV_REFERENCE_UNAVAILABLE"
    assert result["rows"] == [] and result["counts"] is None


def test_actual_sized_unknown_source_projection_can_link_332_findings_without_promoting_them():
    detail = source_detail(origin="NOT_VERIFIED", selection="unverified")
    detail["vulnerability_findings"] = [{"finding_id": str(index), "vulnerability_id": "CVE-2026-" + str(10000 + index),
        "origin": "NOT_VERIFIED", "reference_ids": [_REF]} for index in range(332)]
    result = build_asset_kev(detail, FixtureCatalog())
    assert result["status"] == "AVAILABLE" and result["counts"]["cves"] == 332
    assert result["source_origin_counts"] == {_HISTORY: 0, "NOT_VERIFIED": 332, "SYNTHETIC": 0}


def test_excess_cves_fail_closed_instead_of_returning_truncated_coverage():
    detail = source_detail()
    detail["vulnerability_findings"] = [{"finding_id": str(index), "vulnerability_id": "CVE-2026-" + str(10000 + index),
        "origin": _HISTORY, "reference_ids": [_REF]} for index in range(512)]
    detail["response_cases"] = [{"case_id": "overflow-case", "vulnerability_ids": ["CVE-2026-99999"],
                                  "origin": _HISTORY, "reference_ids": [_REF]}]
    result = build_asset_kev(detail, FixtureCatalog())
    assert result["status"] == "UNAVAILABLE" and result["reason"] == "ASSET_CVE_REFERENCE_LIMIT_EXCEEDED"
    assert result["counts"] is None and result["rows"] == []


def test_reference_hash_is_deterministic_owned_and_changes_with_snapshot_or_links():
    detail, catalog = source_detail(), FixtureCatalog()
    first = build_asset_kev(detail, catalog)
    second = build_asset_kev(detail, catalog)
    assert first == second and first["reference_sha256"] == canonical_sha256({k: v for k, v in first.items()
                                                                            if k != "reference_sha256"})
    first["rows"][0]["record"]["product"] = "Changed returned copy"
    assert build_asset_kev(detail, catalog) == second
    detail["vulnerability_findings"][0]["finding_id"] = "13"
    assert build_asset_kev(detail, catalog)["reference_sha256"] != second["reference_sha256"]


def test_report_preserves_original_prefix_and_explains_public_reference_authority():
    original = "# 원 자산 보고서\n기존 생산자 판정과 AI 검토를 보존합니다.\n"
    result = append_asset_kev_markdown(original, build_asset_kev(source_detail(), FixtureCatalog()))
    assert result.startswith(original)
    assert "CISA KEV 공개 참고자료" in result and "NOT_EVALUATED" in result
    assert "공개 목록 등재" in result and "HISTORICAL" in result
    unavailable = append_asset_kev_markdown(original, build_asset_kev(source_detail(), None))
    assert "UNAVAILABLE" in unavailable and "명시적 CVE 식별자가 없습니다" not in unavailable
