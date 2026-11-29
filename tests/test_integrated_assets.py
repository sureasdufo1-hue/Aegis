"""Constructed local fixtures; no collector, model, producer service, or network.

HISTORICAL_MEASURED in these fixtures tests explicit admission policy. It is not
measurement evidence and does not accept a runtime/IDS/SIEM/release gate.
"""
import json
import sqlite3
from dataclasses import asdict
from hashlib import sha256
from types import SimpleNamespace

import pytest

import dashboard.integrated_assets as assets


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def put(root, name, value):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = value if type(value) is bytes else encoded(value)
    path.write_bytes(raw)
    return assets.SourcePin(name, len(raw), sha256(raw).hexdigest())


def registration(identity="asset-one"):
    return {"id": identity, "label": "Registered test asset", "kind": "test-host",
            "registration_basis": "Explicit constructed fixture registration"}


def binding(source, identity="asset-one"):
    return {"asset_id": identity, "producer": source.producer, "source_asset_id": source.source_asset_id,
            "mapping_basis": "Explicit producer asset identity reviewed in fixture",
            "evidence_sha256": source.evidence_sha256}


def registry(source, *, identity="asset-one"):
    return assets.IntegratedAssetRegistry(assets=[registration(identity)], bindings=[binding(source, identity)], sources=[source])


def native_patch(root, *, marker=None, product="a" * 64, vulnerability="CVE-2021-44906"):
    state = {"schema": 1, "active": {"targetEngineId": "engine-one", "manifestDigest": "sha256:" + product,
              "image": "safe-image"}, "artifacts": {"safe-image": {"manifestDigest": "sha256:" + product,
              "packages": [{"name": "minimist", "version": "1.2.5"}]}},
        "cases": [{"id": "GHSA-xvch-5gv4-984h", "aliases": [vulnerability], "phase": "ready",
            "impact": "affected", "matches": [{"name": "minimist", "version": "1.2.5"}],
            "approval": {"id": "historical-decision", "usedBy": "old-attempt"},
            "summary": "PRIVATE_PRODUCER_AI_TEXT_NEVER_IMPORTED", "password": "PRIVATE_VALUE_NEVER_IMPORTED"}]}
    if marker:
        state.update(marker)
    vex = {"@context": "https://openvex.dev/ns/v0.2.0", "version": 1,
        "statements": [{"vulnerability": {"name": vulnerability}, "status": "fixed",
            "products": [{"@id": "ni:///sha-256;opaque-product", "hashes": {"sha-256": product}}],
            "status_notes": "PRIVATE_TEXT_NEVER_IMPORTED"}]}
    return put(root, "state.json", state), put(root, "image.openvex.json", vex)


def patch_source(root, *, origin="NOT_VERIFIED", marker=None):
    state, vex = native_patch(root, marker=marker)
    return assets.PatchAssetSource(root, state, "engine-one", vex,
        origin=origin, provenance_basis="Constructed fixture explicit origin review")


def soc_source(*, source_asset_id="soc-victim", origin=assets.HISTORY, case_origin=assets.HISTORY,
               returned_id="case-one", marker=None):
    detail = {"case": {"id": returned_id, "title": "Retained selected case", "origin": case_origin,
              "verdict": "BENIGN", "classification_verdict": "FALSE_POSITIVE", "observed_at": "2026-11-26T00:00:00Z",
              "summary": "PRIVATE_CASE_NARRATIVE"},
        "alerts": [{"src_ip": "10.77.20.20", "dst_ip": "10.77.30.20", "engine": "Suricata", "sid": 9000020}]}
    if marker:
        detail["alerts"][0].update(marker)
    return assets.SOCAssetSource(source_asset_id, ("case-one",), lambda _: detail, "a" * 64,
                                origin, "Explicit constructed fixture review")


def database_source(root, *, origin="NOT_VERIFIED", normalized=None):
    path = root / "assessment.sqlite3"
    db = sqlite3.connect(path)
    db.executescript("""
        PRAGMA user_version=8;
        CREATE TABLE asset(asset_id TEXT);
        CREATE TABLE run(run_id TEXT);
        CREATE TABLE run_target(run_id TEXT,asset_id TEXT);
        CREATE TABLE import_file(file_id INTEGER,input_kind TEXT);
        CREATE TABLE observation(file_id INTEGER,run_id TEXT,asset_id TEXT,binding_state TEXT,kind TEXT,normalized_json TEXT);
        CREATE TABLE finding(finding_id INTEGER,asset_id TEXT,location_key TEXT,vulnerability_key TEXT);
        CREATE TABLE assessment(finding_id INTEGER,assessment_id INTEGER,asset_id TEXT,run_id TEXT,revision_no INTEGER,
                                decision TEXT,reason TEXT,rule_version TEXT,severity_raw TEXT);
        CREATE TABLE manual_review(review_id INTEGER,assessment_id INTEGER,outcome TEXT);
        INSERT INTO asset VALUES('DEBIAN-TEST');
        INSERT INTO run VALUES('RUN-ONE');
        INSERT INTO run_target VALUES('RUN-ONE','DEBIAN-TEST');
        INSERT INTO import_file VALUES(1,'debian_inventory');
        INSERT INTO import_file VALUES(2,'nmap_xml');
        INSERT INTO import_file VALUES(3,'greenbone_xml');
        INSERT INTO finding VALUES(1,'DEBIAN-TEST','package:expat','CVE-2024-0001');
        INSERT INTO finding VALUES(2,'DEBIAN-TEST','tcp:443','CVE-2024-0002');
        INSERT INTO assessment VALUES(1,1,'DEBIAN-TEST','RUN-ONE',1,'affected_confirmed','Earlier revision','deb-test-1','high');
        INSERT INTO assessment VALUES(1,2,'DEBIAN-TEST','RUN-ONE',2,'package_patch_confirmed','Package evidence only','deb-test-1','high');
        INSERT INTO assessment VALUES(2,3,'DEBIAN-TEST','RUN-ONE',1,'needs_confirmation','Scanner candidate only','scan-test-1','7.5');
        INSERT INTO manual_review VALUES(1,2,'confirmed');
    """)
    for file_id, kind in [(1, "package"), (2, "service"), (3, "detection")]:
        db.execute("INSERT INTO observation VALUES(?,'RUN-ONE','DEBIAN-TEST','matched',?,?)",
                   (file_id, kind, json.dumps(normalized or {"source_name": "expat", "origin": "debian"})))
    db.commit()
    db.close()
    pin = assets.SourcePin(path.name, path.stat().st_size, sha256(path.read_bytes()).hexdigest())
    return assets.AssessmentSQLiteSource(root, pin, "DEBIAN-TEST", "RUN-ONE", origin,
                                        "Explicit constructed fixture origin review")


def test_default_measured_view_excludes_unattested_producers_and_keeps_assets(tmp_path):
    measured = soc_source()
    unknown = patch_source(tmp_path)
    view = assets.IntegratedAssetRegistry(assets=[registration("soc-one"), registration("patch-one"), registration("unlinked")],
        bindings=[binding(measured, "soc-one"), binding(unknown, "patch-one")], sources=[measured, unknown])
    overview = view.overview()
    assert overview["counts"]["assets"] == 3
    assert overview["counts"]["soc_cases"] == 1
    assert overview["counts"]["response_cases"] == 0
    assert view.detail("patch-one")["source_status"][0]["status"] == "FILTERED"
    assert view.detail("unlinked")["bindings"] == []
    assert view.detail("unlinked")["origin"] == "NOT_VERIFIED"
    assert view.detail("patch-one", "unverified")["counts"]["response_cases"] == 1


def test_explicit_source_bindings_never_merge_same_address_or_attach_unlinked_sources():
    one, two = soc_source(source_asset_id="producer-one"), soc_source(source_asset_id="producer-two")
    view = assets.IntegratedAssetRegistry(assets=[registration("one"), registration("two")],
        bindings=[binding(one, "one"), binding(two, "two")], sources=[one, two])
    assert view.detail("one")["bindings"][0]["source_asset_id"] == "producer-one"
    assert view.detail("two")["bindings"][0]["source_asset_id"] == "producer-two"
    assert view.detail("one")["soc_cases"][0]["destination_ips"] == ["10.77.30.20"]
    with pytest.raises(assets.IntegratedAssetError):
        assets.IntegratedAssetRegistry(assets=[registration()], bindings=[], sources=[one])
    with pytest.raises(assets.IntegratedAssetError):
        assets.IntegratedAssetRegistry(assets=[registration("one"), registration("two")],
            bindings=[binding(one, "one"), binding(one, "two")], sources=[one])


@pytest.mark.parametrize("source", [soc_source(returned_id="different-case"), soc_source(case_origin="UNKNOWN")])
def test_mismatched_or_unknown_soc_never_enters_measured_context(source):
    detail = registry(source).detail("asset-one")
    assert detail["soc_cases"] == []
    assert detail["references"] == []


def test_synthetic_marker_overrides_curated_measured_origin(tmp_path):
    for source in [soc_source(marker={"data_provenance": "SYNTHETIC"}),
                   patch_source(tmp_path, origin=assets.HISTORY, marker={"simulation": True})]:
        view = registry(source)
        assert sum(view.detail("asset-one")["counts"].values()) == 0
        synthetic = view.detail("asset-one", "synthetic")
        assert synthetic["origin"] == "SYNTHETIC"
        assert synthetic["references"] and all(r["origin"] == "SYNTHETIC" for r in synthetic["references"])


def test_untested_origin_label_requires_explicit_local_review(tmp_path):
    pin, _ = native_patch(tmp_path)
    with pytest.raises(assets.IntegratedAssetError):
        assets.PatchAssetSource(tmp_path, pin, "engine-one", origin=assets.HISTORY)
    with pytest.raises(assets.IntegratedAssetError):
        assets.PatchAssetSource(tmp_path, pin, "engine-one", origin="RUNTIME", provenance_basis="review")


def test_native_assessments_preserve_judgments_revision_and_import_kinds(tmp_path):
    source = database_source(tmp_path, origin=assets.HISTORY)
    before = (source.root / source.pin.relative_path).read_bytes()
    detail = registry(source).detail("asset-one")
    assert detail["source_status"][0]["status"] == "AVAILABLE"
    rows = detail["vulnerability_findings"]
    assert len(rows) == 2
    assert rows[0]["vulnerability_verdict"] == "package_patch_confirmed"
    assert rows[0]["manual_verdict"] == "confirmed"
    assert rows[1]["vulnerability_verdict"] == "needs_confirmation"
    assert detail["source_status"][0]["observation_counts"] == {
        "debian_inventory": 1, "nmap_xml": 1, "greenbone_xml": 1}
    assert detail["soc_cases"] == detail["response_cases"] == []
    assert (source.root / source.pin.relative_path).read_bytes() == before
    assert not list(tmp_path.glob("*-wal")) and not list(tmp_path.glob("*-journal"))


def test_database_markers_and_identity_mismatch_are_not_promoted(tmp_path):
    source = database_source(tmp_path, origin=assets.HISTORY, normalized={"data_provenance": "UNKNOWN"})
    assert registry(source).detail("asset-one")["vulnerability_findings"] == []
    mismatch = assets.AssessmentSQLiteSource(tmp_path, source.pin, "OTHER-ASSET", "RUN-ONE")
    detail = registry(mismatch).detail("asset-one", "all")
    assert detail["source_status"][0]["status"] == "UNAVAILABLE"
    assert detail["references"] == []


def test_live_database_wal_is_outside_retained_snapshot_contract(tmp_path):
    source = database_source(tmp_path)
    (tmp_path / "assessment.sqlite3-wal").write_bytes(b"not-admitted")
    assert registry(source).detail("asset-one", "all")["source_status"][0]["status"] == "UNAVAILABLE"


def test_patch_image_vulnerability_phase_and_approval_remain_separate(tmp_path):
    source = patch_source(tmp_path)
    detail = registry(source).detail("asset-one", "unverified")
    row = detail["response_cases"][0]
    assert row["response_phase"] == "ready"
    assert row["vulnerability_verdict"] == "affected"
    assert row["approval_status"] == "CONSUMED_RECORD_NOT_REUSABLE"
    assert row["package"] == "minimist" and row["installed_version"] == "1.2.5"
    assert row["recorded_active_product_sha256"] == "a" * 64
    assert detail["product_assessments"][0]["vulnerability_verdict"] == "fixed"
    assert detail["soc_cases"] == []
    assert detail["actions_created"] == 0 and detail["approval_requests"] == [] and detail["model_executed"] is False
    output = json.dumps(detail)
    assert "PRIVATE_" not in output and str(tmp_path) not in output and "historical-decision" not in output


def test_historical_affected_version_is_not_combined_with_recorded_active_version(tmp_path):
    source = patch_source(tmp_path)
    state = json.loads((tmp_path / "state.json").read_bytes())
    state["artifacts"]["safe-image"]["packages"][0]["version"] = "1.2.6"
    state_pin = put(tmp_path, "state.json", state)
    updated = assets.PatchAssetSource(tmp_path, state_pin, "engine-one", source.vex_pin)
    row = registry(updated).detail("asset-one", "all")["response_cases"][0]
    assert row["installed_version"] == "1.2.6"
    assert row["matched_versions"] == [{"package": "minimist", "version": "1.2.5"}]
    assert row["recorded_active_product_sha256"] == "a" * 64
    assert row["response_phase"] == "ready" and row["vulnerability_verdict"] == "affected"


@pytest.mark.parametrize("mutation", ["different-manifest", "missing-active-artifact", "unrelated-package",
                                      "conflicting-versions", "no-case-component"])
def test_installed_version_requires_exact_recorded_active_artifact_and_case_component(tmp_path, mutation):
    source = patch_source(tmp_path)
    state = json.loads((tmp_path / "state.json").read_bytes())
    if mutation == "different-manifest":
        state["artifacts"]["safe-image"]["manifestDigest"] = "sha256:" + "b" * 64
    elif mutation == "missing-active-artifact":
        state["active"]["image"] = "not-retained"
    elif mutation == "unrelated-package":
        state["artifacts"]["safe-image"]["packages"] = [{"name": "unrelated", "version": "9.9.9"}]
    elif mutation == "conflicting-versions":
        state["artifacts"]["safe-image"]["packages"].append({"name": "minimist", "version": "1.2.6"})
    else:
        state["cases"][0]["matches"] = []
    state_pin = put(tmp_path, "state.json", state)
    updated = assets.PatchAssetSource(tmp_path, state_pin, "engine-one", source.vex_pin)
    row = registry(updated).detail("asset-one", "all")["response_cases"][0]
    assert row["installed_version"] == "NOT VERIFIED"
    assert row["recorded_active_product_sha256"] is None
    assert row["matched_versions"] == ([] if mutation == "no-case-component" else
                                       [{"package": "minimist", "version": "1.2.5"}])


def test_resolved_case_native_record_ids_ground_components_without_old_matches(tmp_path):
    source = patch_source(tmp_path)
    state = json.loads((tmp_path / "state.json").read_bytes())
    state["cases"][0].update(matches=[], phase="resolved", impact="unaffected", recordIds=["GHSA-xvch-5gv4-984h"])
    state["records"] = {"GHSA-xvch-5gv4-984h": {"record": {"id": "GHSA-xvch-5gv4-984h",
        "affected": [{"package": {"ecosystem": "npm", "name": "minimist"}}]}}}
    state["artifacts"]["safe-image"]["packages"] = [
        {"name": "minimist", "version": "1.2.6"}, {"name": "unrelated", "version": "9.9.9"}]
    state_pin = put(tmp_path, "state.json", state)
    updated = assets.PatchAssetSource(tmp_path, state_pin, "engine-one", source.vex_pin)
    row = registry(updated).detail("asset-one", "all")["response_cases"][0]
    assert row["package"] == "minimist" and row["installed_version"] == "1.2.6"
    assert row["matched_versions"] == []
    assert row["recorded_active_product_sha256"] == "a" * 64


def test_patch_native_id_and_openvex_product_mismatch_fail_closed(tmp_path):
    source = patch_source(tmp_path)
    wrong = assets.PatchAssetSource(tmp_path, source.state_pin, "wrong-engine", source.vex_pin)
    assert registry(wrong).detail("asset-one", "all")["response_cases"] == []
    vex = json.loads((tmp_path / "image.openvex.json").read_bytes())
    vex["statements"][0]["products"][0]["hashes"]["sha-256"] = "b" * 64
    other = put(tmp_path, "other.openvex.json", vex)
    wrong = assets.PatchAssetSource(tmp_path, source.state_pin, "engine-one", other)
    detail = registry(wrong).detail("asset-one", "all")
    assert detail["source_status"][0]["status"] == "UNAVAILABLE"
    assert detail["response_cases"] == detail["references"] == []


def test_changed_pinned_source_is_unavailable_without_private_errors(tmp_path):
    source = patch_source(tmp_path)
    view = registry(source)
    assert view.detail("asset-one", "all")["response_cases"]
    (tmp_path / "state.json").write_bytes(b'{"private":"PRIVATE_SOURCE_ERROR"}')
    detail = view.detail("asset-one", "all")
    assert detail["source_status"][0]["reason"] == "SOURCE_UNAVAILABLE_OR_CHANGED"
    assert detail["response_cases"] == detail["product_assessments"] == detail["references"] == []
    assert "PRIVATE_SOURCE_ERROR" not in json.dumps(detail)


def test_context_hash_is_exact_safe_projection_and_changes_with_judgment():
    source = soc_source()
    detail = registry(source).detail("asset-one")
    committed = {k: v for k, v in detail.items() if k not in {"context_sha256", "report_markdown"}}
    assert detail["context_sha256"] == assets.canonical_sha256(committed)
    assert detail["context_sha256"] in detail["report_markdown"]
    committed["soc_cases"][0]["incident_verdict"] = "UNRESOLVED"
    assert assets.canonical_sha256(committed) != detail["context_sha256"]
    detail["asset"]["label"] = "caller-mutated"
    assert registry(source).detail("asset-one")["asset"]["label"] == "Registered test asset"


def test_failed_source_does_not_leave_partial_rows_or_erase_another_source(monkeypatch):
    good = soc_source(source_asset_id="good")
    bad = soc_source(source_asset_id="bad")
    original = assets.SOCAssetSource.read
    def malformed(source):
        result = original(source)
        if source.source_asset_id == "bad":
            result["references"].append({"origin": "ILLEGAL"})
        return result
    monkeypatch.setattr(assets.SOCAssetSource, "read", malformed)
    view = assets.IntegratedAssetRegistry(assets=[registration()],
        bindings=[binding(good), binding(bad)], sources=[good, bad])
    detail = view.detail("asset-one")
    assert len(detail["soc_cases"]) == 1
    assert len(detail["references"]) == 1
    assert detail["source_status"][1]["status"] == "UNAVAILABLE"


def test_read_only_projection_does_not_start_network_process_model_or_producer(monkeypatch, tmp_path):
    import socket
    import subprocess
    def forbidden(*args, **kwargs):
        pytest.fail("Read-only adapter attempted external execution or network")
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(subprocess, "run", forbidden)
    source = patch_source(tmp_path)
    before = sorted(p.name for p in tmp_path.iterdir())
    detail = registry(source).detail("asset-one", "all")
    assert detail["counts"]["response_cases"] == 1
    assert before == sorted(p.name for p in tmp_path.iterdir())
    assert detail["model_executed"] is False


def test_curated_manifest_has_fixed_roots_and_native_formats_only(tmp_path):
    source = patch_source(tmp_path)
    config = {"producer": "patch", "format": "patch_state", "source_asset_id": "engine-one",
        "origin": "NOT_VERIFIED", "provenance_basis": "UNATTESTED", "pin": asdict(source.state_pin),
        "vex_pin": asdict(source.vex_pin)}
    manifest = assets.export_curated_manifest(assets=[registration()], bindings=[binding(source)], source_configs=[config])
    path = tmp_path / "registry.json"
    path.write_bytes(encoded(manifest))
    view = assets.load_trusted_registry(path, roots={"patch": tmp_path})
    assert view.asset_ids == frozenset({"asset-one"})
    assert view.detail("asset-one", "all")["counts"]["response_cases"] == 1
    config["command"] = "PRIVATE_NEVER_EXECUTED"
    manifest["sources"] = [config]
    path.write_bytes(encoded(manifest))
    with pytest.raises(assets.IntegratedAssetError, match="^ASSET_TRUSTED_REGISTRY_REJECTED$"):
        assets.load_trusted_registry(path, roots={"patch": tmp_path})


@pytest.mark.parametrize("identity", ["../escape", "C:/private", "asset?origin=all", "", 7])
def test_ids_paths_and_unsupported_filters_rejected(identity):
    with pytest.raises(assets.IntegratedAssetError):
        assets.validate_asset_id(identity)
    with pytest.raises(assets.IntegratedAssetError):
        assets.SourcePin("../outside.json", 1, "a" * 64)
    with pytest.raises(assets.IntegratedAssetError):
        registry(soc_source()).detail("asset-one", "runtime")


def test_duplicate_json_keys_and_oversize_pins_are_not_admitted(tmp_path):
    pin = put(tmp_path, "duplicate.json", b'{"schema":1,"schema":1,"active":{},"cases":[]}')
    source = assets.PatchAssetSource(tmp_path, pin, "engine-one")
    assert registry(source).detail("asset-one", "all")["source_status"][0]["status"] == "UNAVAILABLE"
    with pytest.raises(assets.IntegratedAssetError):
        assets.SourcePin("oversize.json", assets.MAX_DATABASE_BYTES + 1, "a" * 64)
    with pytest.raises(assets.IntegratedAssetError):
        registry(soc_source()).detail("missing-asset")


def test_windows_cross_api_ctime_exception_preserves_identity_guards():
    values = {"st_dev": 1, "st_ino": 2, "st_size": 10, "st_mode": 0o100600,
              "st_mtime_ns": 20, "st_ctime_ns": 30, "st_nlink": 1,
              "st_birthtime_ns": 5, "st_file_attributes": 0}
    descriptor = SimpleNamespace(**values)
    named = SimpleNamespace(**{**values, "st_ctime_ns": 31})
    assert assets._file_identity(descriptor) != assets._file_identity(named)
    assert assets._same_named_fd(descriptor, named) is (assets.os.name == "nt")
    for key in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_nlink", "st_birthtime_ns"):
        replaced = SimpleNamespace(**{**values, key: values[key] + 1})
        assert assets._same_named_fd(descriptor, replaced) is False


def test_cross_api_identity_failure_is_still_unavailable(monkeypatch, tmp_path):
    source = patch_source(tmp_path)
    monkeypatch.setattr(assets, "_same_named_fd", lambda descriptor, named: False)
    detail = registry(source).detail("asset-one", "all")
    assert detail["source_status"][0]["status"] == "UNAVAILABLE"
    assert detail["references"] == detail["response_cases"] == []
