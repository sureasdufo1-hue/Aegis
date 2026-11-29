"""Synthetic SQLite evidence fixtures; no runtime inventory or impact acceptance."""
import json
import sqlite3
from hashlib import sha256

import pytest
from test_integrated_assets import binding, registration

from dashboard.assessment_impact_source import TARGET_CVE, read_assessment_impact
from dashboard.integrated_assets import (
    AssessmentSQLiteSource,
    IntegratedAssetError,
    IntegratedAssetRegistry,
    SourcePin,
)


def source(root, *, origin="NOT_VERIFIED", observed="2026-01-01T00:00:00Z", marker=None,
           architecture="amd64", advisory_cve=TARGET_CVE, advisory_release="bookworm", duplicate=False):
    path = root / "source.sqlite3"
    db = sqlite3.connect(path)
    db.executescript("""
        PRAGMA user_version=8;
        CREATE TABLE asset(asset_id TEXT);
        CREATE TABLE run(run_id TEXT,started_at_utc TEXT,ended_at_utc TEXT);
        CREATE TABLE run_target(run_target_id INTEGER,run_id TEXT,asset_id TEXT);
        CREATE TABLE import_file(file_id INTEGER,input_kind TEXT,imported_at_utc TEXT);
        CREATE TABLE observation(observation_id INTEGER,file_id INTEGER,run_id TEXT,run_target_id INTEGER,
            asset_id TEXT,binding_state TEXT,kind TEXT,normalized_json TEXT,record_ref TEXT,
            observed_at_raw TEXT,observed_at_utc TEXT);
        CREATE TABLE finding(finding_id INTEGER,asset_id TEXT,location_key TEXT,vulnerability_key TEXT);
        CREATE TABLE assessment(finding_id INTEGER,assessment_id INTEGER,asset_id TEXT,run_id TEXT,
            run_target_id INTEGER,revision_no INTEGER,decision TEXT,reason TEXT,rule_version TEXT,
            severity_raw TEXT,comparator_version TEXT,decided_at_utc TEXT,snapshot_id INTEGER,entry_id INTEGER);
        CREATE TABLE advisory_snapshot(snapshot_id INTEGER,as_of_utc TEXT,source_ref TEXT,sha256 TEXT);
        CREATE TABLE advisory_entry(entry_id INTEGER,snapshot_id INTEGER,vulnerability_key TEXT,
            release TEXT,source_name TEXT,fixed_version TEXT,rule_json TEXT);
        INSERT INTO asset VALUES('DEBIAN-TEST');
        INSERT INTO run VALUES('RUN-ONE','2026-01-02T00:00:00Z','2026-01-02T00:05:00Z');
        INSERT INTO run_target VALUES(1,'RUN-ONE','DEBIAN-TEST');
        INSERT INTO import_file VALUES(1,'debian_inventory','2026-01-03T00:00:00Z');
        INSERT INTO finding VALUES(83,'DEBIAN-TEST','["libssl3:amd64","amd64"]','CVE-2014-0160');
        INSERT INTO assessment VALUES(83,83,'DEBIAN-TEST','RUN-ONE',1,1,'package_patch_confirmed',
            'Recorded producer decision only','deb-source-version-1','high','fixture-comparator',
            '2026-01-04T00:00:00Z',1,2);
    """)
    value = {"origin": "Debian", "binary_name": "libssl3:amd64", "binary_version": "3.0.22-1~deb12u2",
        "source_name": "openssl", "source_version": "3.0.22-1~deb12u2", "architecture": architecture,
        "release": "bookworm", "target": "PRIVATE_HOST_OMITTED", "raw": "PRIVATE_PAYLOAD_OMITTED"}
    value.update(marker or {})
    db.execute("""INSERT INTO observation VALUES(75,1,'RUN-ONE',1,'DEBIAN-TEST','matched','package',?,
               '/packages/74',?,?)""", (json.dumps(value), observed, observed))
    if duplicate:
        value["source_version"] = value["binary_version"] = "1.0.1f"
        db.execute("""INSERT INTO observation VALUES(76,1,'RUN-ONE',1,'DEBIAN-TEST','matched','package',?,
                   '/packages/75','2026-01-05T00:00:00Z','2026-01-05T00:00:00Z')""",
                   (json.dumps(value),))
    db.execute("INSERT INTO advisory_snapshot VALUES(1,'2025-12-31T00:00:00Z',?,?)",
               ("https://security-tracker.debian.org/tracker/data/json", "a" * 64))
    db.execute("INSERT INTO advisory_entry VALUES(2,1,?,?, 'openssl','1.0.1g-1',?)",
               (advisory_cve, advisory_release, '{"tracker_status":"resolved"}'))
    db.commit()
    db.close()
    raw = path.read_bytes()
    return AssessmentSQLiteSource(root, SourcePin(path.name, len(raw), sha256(raw).hexdigest()),
        "DEBIAN-TEST", "RUN-ONE", origin, "Explicit fixture registration only")


def registry(value):
    return IntegratedAssetRegistry(assets=[registration()], bindings=[binding(value)], sources=[value])


def test_exact_package_binding_distinct_timestamps_and_original_context_are_preserved(tmp_path):
    native = source(tmp_path)
    view = registry(native)
    before = view.detail("asset-one", "unverified")
    rows = view.impact_evidence("asset-one", TARGET_CVE, "unverified")
    assert len(rows) == 1
    row = rows[0]
    assert row["finding_id"] == "83" and row["source_sha256"] == native.pin.sha256
    assert row["origin"] == "NOT_VERIFIED"
    assert row["package"] == {"binary_name": "libssl3:amd64", "binary_version": "3.0.22-1~deb12u2",
        "source_name": "openssl", "source_version": "3.0.22-1~deb12u2", "architecture": "amd64", "distribution": "bookworm"}
    assert row["observation"]["observed_at_utc"] == "2026-01-01T00:00:00Z"
    assert row["ingestion"]["imported_at_utc"] == "2026-01-03T00:00:00Z"
    assert row["producer_assessment"]["decided_at_utc"] == "2026-01-04T00:00:00Z"
    assert row["vendor_advisory"]["as_of"] == "2025-12-31T00:00:00Z"
    assert row["vendor_advisory"]["fixed_version"] == "1.0.1g-1"
    assert row["producer_assessment"]["decision"] == "package_patch_confirmed"
    assert "PRIVATE_" not in json.dumps(row)
    assert view.detail("asset-one", "unverified") == before
    assert sha256((tmp_path / "source.sqlite3").read_bytes()).hexdigest() == native.pin.sha256


def test_default_measured_filter_does_not_promote_debian_vendor_origin(tmp_path):
    view = registry(source(tmp_path))
    assert view.impact_evidence("asset-one", TARGET_CVE) == []
    assert view.impact_evidence("asset-one", TARGET_CVE, "unverified")[0]["origin"] == "NOT_VERIFIED"


def test_synthetic_marker_keeps_rows_outside_measured_scope(tmp_path):
    view = registry(source(tmp_path, origin="HISTORICAL_MEASURED", marker={"synthetic": True}))
    assert view.impact_evidence("asset-one", TARGET_CVE) == []
    assert view.impact_evidence("asset-one", TARGET_CVE, "synthetic")[0]["origin"] == "SYNTHETIC"


def test_absent_observation_time_is_not_import_or_run_time(tmp_path):
    row = read_assessment_impact(source(tmp_path, observed=None), TARGET_CVE)[0]
    assert row["observation"]["observed_at_raw"] is row["observation"]["observed_at_utc"] is None
    assert row["ingestion"]["imported_at_utc"] == "2026-01-03T00:00:00Z"


def test_wrong_architecture_is_not_a_bound_package_observation(tmp_path):
    row = read_assessment_impact(source(tmp_path, architecture="arm64"), TARGET_CVE)[0]
    assert all(value is None for value in row["package"].values())
    assert row["observation"]["observation_id"] is None
    assert row["finding_id"] == "83"


def test_multiple_matching_observations_keep_both_versions_without_picking_a_winner(tmp_path):
    rows = read_assessment_impact(source(tmp_path, duplicate=True), TARGET_CVE)
    assert {row["observation"]["observation_id"] for row in rows} == {"75", "76"}
    assert {row["package"]["source_version"] for row in rows} == {"3.0.22-1~deb12u2", "1.0.1f"}


@pytest.mark.parametrize("change", [{"advisory_cve": "CVE-2099-0001"}, {"advisory_release": "other-release"}])
def test_advisory_must_match_selected_cve_distribution_and_source_package(tmp_path, change):
    with pytest.raises(IntegratedAssetError, match="^ASSET_IMPACT_SOURCE_UNAVAILABLE$"):
        read_assessment_impact(source(tmp_path, **change), TARGET_CVE)


def test_changed_source_pin_is_rejected_without_exporting_paths(tmp_path):
    native = source(tmp_path)
    with (tmp_path / native.pin.relative_path).open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(IntegratedAssetError, match="^ASSET_IMPACT_SOURCE_UNAVAILABLE$"):
        read_assessment_impact(native, TARGET_CVE)


def test_only_reviewed_target_cve_is_supported(tmp_path):
    view = registry(source(tmp_path))
    with pytest.raises(IntegratedAssetError, match="^ASSET_IMPACT_CVE_NOT_SUPPORTED$"):
        view.impact_evidence("asset-one", "CVE-2099-0001", "unverified")
