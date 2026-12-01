"""Deferred historical-console contracts; no live engine, API or TLS acceptance.

Tests read fixed, previously published evidence. Sandbox mutations never change
repository evidence. Synthetic helper values are tests, not admitted live data.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from dashboard import console_data


def nested_keys(value):
    if isinstance(value, dict):
        yield from value
        for item in value.values():
            yield from nested_keys(item)
    elif isinstance(value, list):
        for item in value:
            yield from nested_keys(item)


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    source_root = console_data.ROOT
    target_root = tmp_path / "repository-fixture"
    for key, (folder, _size, _sha) in console_data.MANIFESTS.items():
        destination = target_root / "evidence" / folder
        destination.mkdir(parents=True)
        for name in ("artifact-manifest.json", *console_data.MEMBERS[key]):
            shutil.copyfile(source_root / "evidence" / folder / name, destination / name)
    historical = target_root / console_data.HISTORICAL_GATE_PATH
    historical.parent.mkdir(parents=True)
    shutil.copyfile(source_root / console_data.HISTORICAL_GATE_PATH, historical)
    shutil.copyfile(source_root / "evidence/runtime-gates.json", target_root / "evidence/runtime-gates.json")
    monkeypatch.setattr(console_data, "ROOT", target_root)
    return target_root


def test_current_metrics_are_unknown_while_selected_historical_records_remain_separate():
    snapshot = console_data.get_console_snapshot()
    assert snapshot["meta"]["live_connected"] is False
    assert snapshot["meta"]["runtime_verified"] is False
    assert snapshot["collection"]["status"] == "NOT VERIFIED"
    assert snapshot["collection"]["last_observed_at"] is None
    assert all(value is None for value in snapshot["collection"]["metrics"].values())
    assert snapshot["historical"]["alert_count"] == 5
    assert snapshot["historical"]["case_count"] == 3
    assert "선별" in snapshot["historical"]["label"]
    assert "전체" in snapshot["historical"]["count_scope"]
    assert Counter(row["case_id"] for row in snapshot["alerts"]) == {
        "recon-20261124": 1, "diagnostic-20261124": 3, "web-sql-20261124": 1}
    assert sum(row["count"] for row in snapshot["trend"]) == 5
    assert all(row["status"] == "NOT VERIFIED" for row in snapshot["sources"])
    assert Counter(row["result"] for row in snapshot["gates"]) == {"PASS": 9, "BLOCKED": 5}


def test_default_snapshot_and_case_never_expand_originals_or_local_paths():
    values = [console_data.get_console_snapshot()]
    values.extend(console_data.get_console_case(case_id) for case_id in console_data.CASE_IDS)
    for value in values:
        keys = set(nested_keys(value))
        assert keys.isdisjoint({"full_log", "packet", "raw_data", "raw_evidence", "source_path", "payload_printable", "path"})
        encoded = json.dumps(value, ensure_ascii=False)
        assert str(console_data.ROOT) not in encoded
        assert "/var/lib/" not in encoded
        assert "SOC-Lab-WebValidation/1.0" not in encoded  # Raw HTTP telemetry is not expanded.


def test_canonical_gate_publication_does_not_change_retained_case_context(sandbox):
    before = console_data.get_console_case("recon-20261124")
    (sandbox / "evidence/runtime-gates.json").write_text('{"new_publication":true}', encoding="utf-8")
    assert console_data.get_console_case("recon-20261124") == before
    assert Counter(row["result"] for row in console_data.get_console_snapshot()["gates"]) == {"PASS": 9, "BLOCKED": 5}


def test_original_sql_failure_and_recorded_benign_verdict_are_not_promoted():
    case = console_data.get_console_case("web-sql-20261124")
    assert case["case"]["verdict"] == "BENIGN"
    assert case["case"]["raw_original_utf8_identity"] == "FAIL"
    assert case["steps"][6]["status"] == "FAIL"
    assert any("UTF-8" in value and "FAIL" in value for value in case["limitations"])
    assert len(case["alerts"]) == 1
    assert case["alerts"][0]["sid"] == 9010001
    diagnostic = console_data.get_console_case("diagnostic-20261124")
    assert diagnostic["case"]["verdict"] == "BENIGN"
    assert diagnostic["case"]["classification_verdict"] == "FALSE_POSITIVE"
    assert len(diagnostic["steps"]) == 14
    assert all(row["origin"] == "HISTORICAL_MEASURED" for row in diagnostic["alerts"])


@pytest.mark.parametrize("asset_id", tuple(console_data.ASSETS))
def test_asset_is_rehashed_immutable_original_bytes_without_a_second_path_open(asset_id):
    asset = console_data.get_console_asset(asset_id)
    assert type(asset["body"]) is bytes
    assert len(asset["body"]) == asset["bytes"] <= 2 * 1024 * 1024
    assert hashlib.sha256(asset["body"]).hexdigest() == asset["sha256"]
    assert asset["filename"].endswith(".pcap")
    assert asset["media_type"] == "application/vnd.tcpdump.pcap"
    assert "path" not in asset


@pytest.mark.parametrize("relative", [
    "evidence/EV-ANALYSIS-003/eve-selected.jsonl",
    "evidence/EV-E2E-005/sql-manager.ndjson",
    "evidence/EV-E2E-005/sql-sensor.pcap",
    "evidence/EV-ANALYSIS-003/artifact-manifest.json",
    console_data.HISTORICAL_GATE_PATH,
])
def test_corrupted_bundle_is_an_error_not_a_partial_or_zero_metric(sandbox, relative):
    path = sandbox / relative
    raw = path.read_bytes()
    path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
    with pytest.raises(console_data.ConsoleEvidenceError):
        console_data.get_console_snapshot()


def test_runtime_label_in_an_unapproved_file_does_not_admit_it(sandbox):
    outside = sandbox / "logs/suricata/eve.json"
    outside.parent.mkdir(parents=True)
    outside.write_text(json.dumps({"data_provenance": "RUNTIME", "signature": "UNAPPROVED_RECORD"}))
    snapshot = console_data.get_console_snapshot()
    assert snapshot["historical"]["alert_count"] == 5
    assert "UNAPPROVED_RECORD" not in json.dumps(snapshot)
    missing = sandbox / "evidence/EV-E2E-005/sql-eve.ndjson"
    missing.unlink()
    with pytest.raises(console_data.ConsoleEvidenceError):
        console_data.get_console_snapshot()


def test_explicit_unknown_ids_are_distinct_from_internal_bundle_failure(monkeypatch):
    def unavailable():
        raise KeyError("PRIVATE_INTERNAL_SOURCE_KEY")

    monkeypatch.setattr(console_data, "_load_material", unavailable)
    with pytest.raises(console_data.ConsoleCaseNotFound):
        console_data.get_console_case("../missing")
    with pytest.raises(console_data.ConsoleAssetNotFound):
        console_data.get_console_asset("sql-eve.ndjson")
    with pytest.raises(console_data.ConsoleEvidenceError) as caught:
        console_data.get_console_case("recon-20261124")
    assert "PRIVATE_INTERNAL_SOURCE_KEY" not in str(caught.value)


def test_reparse_parent_is_rejected_before_source_leaf_read(sandbox, monkeypatch):
    parent = sandbox / "evidence/EV-E2E-005"
    original = Path.lstat
    seen = []

    def inspect(path, *args, **kwargs):
        observed = original(path, *args, **kwargs)
        seen.append(path)
        if path == parent:
            return SimpleNamespace(st_mode=observed.st_mode, st_file_attributes=0x400)
        return observed

    monkeypatch.setattr(Path, "lstat", inspect)
    with pytest.raises(console_data.ConsoleEvidenceError, match="ARTIFACT_REPARSE_REFUSED"):
        console_data.get_console_snapshot()
    assert parent / "artifact-manifest.json" not in seen
