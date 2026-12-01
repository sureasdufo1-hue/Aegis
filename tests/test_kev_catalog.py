"""Synthetic bounded KEV fixtures; no network or measured vulnerability verdict."""
import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from analyzer.kev_catalog import CatalogQueryError, CatalogUnavailable, KnownExploitedCatalog

COMMIT = "a" * 40
BASE = f"https://raw.githubusercontent.com/cisagov/kev-data/{COMMIT}/"


@pytest.fixture
def bundle(tmp_path):
    document = {"title": "Synthetic published fixture", "catalogVersion": "2026.11.25",
                "dateReleased": "2026-11-25T10:00:00Z", "count": 1, "vulnerabilities": [{
                    "cveID": "CVE-2026-12345", "vendorProject": "Fixture vendor", "product": "Fixture product",
                    "vulnerabilityName": "Synthetic issue", "dateAdded": "2026-11-25",
                    "shortDescription": "Fixture description; not a source asset observation.",
                    "requiredAction": "Review vendor guidance", "dueDate": "2026-12-01",
                    "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-79"]}]}
    raw = json.dumps(document).encode()
    license_raw = b"Synthetic fixture only: Creative Commons CC0 1.0"
    catalog_path = tmp_path / "known_exploited_vulnerabilities.json"
    license_path = tmp_path / "LICENSE"
    catalog_path.write_bytes(raw)
    license_path.write_bytes(license_raw)
    manifest = {"schema_version": 1, "publisher": "CISA", "origin": "EXTERNAL_PUBLISHED_REFERENCE",
                "repository": "https://github.com/cisagov/kev-data", "commit": COMMIT,
                "retrieved_at_utc": "2026-11-27T10:00:00Z",
                "catalog": {"path": catalog_path.name, "source_url": BASE + catalog_path.name,
                            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                            "catalog_version": document["catalogVersion"], "date_released": document["dateReleased"],
                            "count": 1},
                "license": {"path": license_path.name, "spdx": "CC0-1.0", "source_url": BASE + license_path.name,
                            "bytes": len(license_raw), "sha256": hashlib.sha256(license_raw).hexdigest()}}
    path = tmp_path / "source-manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path, manifest, document


def rewrite(bundle, *, document=None, manifest=None):
    path, original, _ = bundle
    value = deepcopy(original if manifest is None else manifest)
    if document is not None:
        raw = json.dumps(document).encode()
        (path.parent / "known_exploited_vulnerabilities.json").write_bytes(raw)
        value["catalog"]["bytes"] = len(raw)
        value["catalog"]["sha256"] = hashlib.sha256(raw).hexdigest()
    path.write_text(json.dumps(value), encoding="utf-8")


def test_membership_is_published_reference_not_asset_or_incident_verdict(bundle):
    path, _, _ = bundle
    result = KnownExploitedCatalog(path).lookup("CVE-2026-12345")
    assert result["catalog_membership"] == "IN_CATALOG"
    assert result["record"]["knownRansomwareCampaignUse"] == "Unknown"
    assert result["origin"] == "EXTERNAL_PUBLISHED_REFERENCE" and result["runtime_verified"] is False
    assert result["asset_applicability"] == result["incident_verdict"] == "NOT_EVALUATED"
    assert result["source"]["freshness"] == "PINNED_SNAPSHOT_NOT_LIVE"
    assert not {"confidence", "score", "expires_at"} & set(result)


def test_missing_cve_is_not_a_safe_verdict(bundle):
    result = KnownExploitedCatalog(bundle[0]).lookup("CVE-2099-99999")
    assert result["catalog_membership"] == "NOT_LISTED_IN_THIS_SNAPSHOT" and result["record"] is None
    assert result["asset_applicability"] == result["incident_verdict"] == "NOT_EVALUATED"


def test_loaded_queries_have_no_io_and_return_owned_copies(bundle, monkeypatch):
    catalog = KnownExploitedCatalog(bundle[0])
    before = catalog.lookup("CVE-2026-12345")
    before["record"]["cwes"].append("CWE-89")
    before["source"]["publisher"] = "Changed"
    monkeypatch.setattr(Path, "open", lambda *_args, **_kwargs: pytest.fail("Lookup must not reopen files"))
    current = catalog.lookup("CVE-2026-12345")
    assert current["record"]["cwes"] == ["CWE-79"] and current["source"]["publisher"] == "CISA"


def test_invalid_query_is_content_free_and_never_a_path(bundle):
    catalog = KnownExploitedCatalog(bundle[0])
    for value in ["cve-2026-12345", "../CVE-2026-12345", "CVE-2026-12345 ", True, None]:
        with pytest.raises(CatalogQueryError, match="^KEV_CVE_ID_INVALID$"):
            catalog.lookup(value)


def test_changed_catalog_bytes_or_license_reject_without_repair(bundle):
    path, _, _ = bundle
    source = path.parent / "known_exploited_vulnerabilities.json"
    source.write_bytes(source.read_bytes() + b" ")
    before = source.read_bytes()
    with pytest.raises(CatalogUnavailable, match="^KEV_CATALOG_UNAVAILABLE$"):
        KnownExploitedCatalog(path)
    assert source.read_bytes() == before


@pytest.mark.parametrize("kind", ["foreign_source", "unsafe_path", "license", "count", "duplicate"])
def test_manifest_or_catalog_conflicts_reject(bundle, kind):
    _, manifest, document = bundle
    value, rows = deepcopy(manifest), deepcopy(document)
    if kind == "foreign_source":
        value["catalog"]["source_url"] = "https://example.invalid/catalog.json"
    elif kind == "unsafe_path":
        value["catalog"]["path"] = "../catalog.json"
    elif kind == "license":
        value["license"]["spdx"] = "UNKNOWN"
    elif kind == "count":
        rows["count"] = 2
    else:
        rows["vulnerabilities"].append(deepcopy(rows["vulnerabilities"][0]))
        rows["count"] = value["catalog"]["count"] = 2
    rewrite(bundle, document=rows, manifest=value)
    with pytest.raises(CatalogUnavailable, match="^KEV_CATALOG_UNAVAILABLE$"):
        KnownExploitedCatalog(bundle[0])
