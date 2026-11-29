"""Synthetic SQLite general comparison, keeping the original Heartbleed DTO exact."""
import sqlite3
from hashlib import sha256

import pytest
from test_assessment_impact_source import registry, source

from dashboard import assessment_impact_source as module
from dashboard.assessment_impact_source import read_assessment_comparison, read_assessment_impact
from dashboard.integrated_assets import AssessmentSQLiteSource, IntegratedAssetError, SourcePin


def selection(native, finding="83", cve="CVE-2014-0160"):
    return {"finding_id": finding, "source_asset_id": native.source_asset_id, "run_id": native.run_id,
            "source_sha256": native.pin.sha256, "cve_id": cve}


def repin(native):
    raw = (native.root / native.pin.relative_path).read_bytes()
    return AssessmentSQLiteSource(native.root, SourcePin(native.pin.relative_path, len(raw), sha256(raw).hexdigest()),
        native.source_asset_id, native.run_id, native.origin, native.provenance_basis)


def test_generic_join_reads_once_and_original_heartbleed_dto_stays_exact(tmp_path, monkeypatch):
    native = source(tmp_path)
    original = read_assessment_impact(native, "CVE-2014-0160")
    raw_before = (tmp_path / native.pin.relative_path).read_bytes()
    reads, native_read = [], module._read
    def observe(*args, **kwargs):
        reads.append(1)
        return native_read(*args, **kwargs)
    monkeypatch.setattr(module, "_read", observe)
    rows = registry(native).comparison_evidence("asset-one", [selection(native)], "unverified")
    assert len(reads) == 1 and len(rows) == 1
    assert rows == [{**original[0], "cve_id": "CVE-2014-0160"}]
    assert read_assessment_impact(native, "CVE-2014-0160") == original
    assert (tmp_path / native.pin.relative_path).read_bytes() == raw_before


def test_sixteen_findings_use_one_pinned_read_and_keep_source_times(tmp_path, monkeypatch):
    native = source(tmp_path, observed=None)
    path = tmp_path / native.pin.relative_path
    db = sqlite3.connect(path)
    for identity in range(84, 99):
        cve = f"CVE-2026-{1000+identity}"
        db.execute("INSERT INTO finding SELECT ?,asset_id,location_key,? FROM finding WHERE finding_id=83", (identity, cve))
        db.execute("INSERT INTO assessment SELECT ?,?,asset_id,run_id,run_target_id,revision_no,decision,reason,rule_version,"
                   "severity_raw,comparator_version,decided_at_utc,NULL,NULL FROM assessment WHERE finding_id=83", (identity, identity))
    db.commit(); db.close()
    native = repin(native)
    calls, native_read = [], module._read
    def observe(*args, **kwargs): calls.append(1); return native_read(*args, **kwargs)
    monkeypatch.setattr(module, "_read", observe)
    selected = [selection(native)] + [selection(native, str(identity), f"CVE-2026-{1000+identity}") for identity in range(84, 99)]
    rows = registry(native).comparison_evidence("asset-one", selected, "unverified")
    assert len(rows) == 16 and len(calls) == 1
    assert all(row["observation"]["observed_at_utc"] is None for row in rows)
    assert all(row["ingestion"]["imported_at_utc"] is not None for row in rows)


@pytest.mark.parametrize("key,value", [("source_sha256", "f" * 64), ("run_id", "OTHER-RUN"),
                                      ("source_asset_id", "OTHER-ASSET"), ("cve_id", "CVE-2026-9999")])
def test_server_selection_must_match_exact_registered_source_and_cve(tmp_path, key, value):
    native = source(tmp_path)
    selected = selection(native); selected[key] = value
    before = (tmp_path / native.pin.relative_path).read_bytes()
    with pytest.raises(IntegratedAssetError):
        registry(native).comparison_evidence("asset-one", [selected], "unverified")
    assert (tmp_path / native.pin.relative_path).read_bytes() == before


def test_advisory_cve_package_release_join_cannot_be_substituted(tmp_path):
    native = source(tmp_path, advisory_release="other-release")
    with pytest.raises(IntegratedAssetError):
        read_assessment_comparison(native, [selection(native)])


def test_multiple_package_observations_are_returned_without_first_or_latest_choice(tmp_path):
    native = source(tmp_path, duplicate=True)
    rows = read_assessment_comparison(native, [selection(native)])
    assert len(rows) == 2 and {row["observation"]["observation_id"] for row in rows} == {"75", "76"}
    assert {row["package"]["binary_version"] for row in rows} == {"3.0.22-1~deb12u2", "1.0.1f"}


def test_synthetic_source_filter_is_preserved_and_not_promoted(tmp_path):
    native = source(tmp_path, origin="HISTORICAL_MEASURED", marker={"synthetic": True})
    view = registry(native)
    assert view.comparison_evidence("asset-one", [selection(native)], "measured") == []
    assert view.comparison_evidence("asset-one", [selection(native)], "synthetic")[0]["origin"] == "SYNTHETIC"
