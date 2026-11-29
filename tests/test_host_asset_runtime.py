"""Synthetic host registration/overlay checks; no SSH, Docker or model calls."""
import hashlib
import json
from copy import deepcopy

import pytest
from test_asset_briefing import ASSET, source_detail
from test_asset_runtime_observation import REGISTRY, expected, source

from dashboard import bootstrap
from dashboard.host_asset_runtime import load_host_asset_runtime


def manifest(tmp_path, reader):
    row = {"root": str(reader.root), "receipt": vars(reader.pin),
           "expected_subject": reader.expected_subject,
           "observation_work_ids": ["2e236805-04ad-450c-94fb-2759323cb68b"]}
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({"schema_version": 1, "entries": [row]}), encoding="utf-8")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def test_trusted_manifest_binds_one_subject_and_explicit_work_only(tmp_path):
    reader = source(tmp_path)
    sources, bindings = load_host_asset_runtime(manifest(tmp_path, reader))
    assert set(sources) == {"soc-victim"}
    assert sources["soc-victim"].read(REGISTRY) == reader.read(REGISTRY)
    assert bindings == {"2e236805-04ad-450c-94fb-2759323cb68b": frozenset({"soc-victim"})}


@pytest.mark.parametrize("change", ["sha", "unknown_key", "duplicate", "bad_work", "source_path"])
def test_bad_manifest_cannot_add_unreviewed_sources_or_work(tmp_path, change):
    selected = manifest(tmp_path, source(tmp_path))
    if change == "sha":
        selected["sha256"] = "0" * 64
    else:
        path = tmp_path / "manifest.json"
        value = json.loads(path.read_bytes())
        if change == "unknown_key":
            value["command"] = "must never execute"
        elif change == "duplicate":
            value["entries"] *= 2
        elif change == "bad_work":
            value["entries"][0]["observation_work_ids"] = ["../../unregistered"]
        else:
            value["entries"][0]["receipt"]["relative_path"] = "../outside.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        selected["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    with pytest.raises(ValueError, match="HOST_ASSET_RUNTIME_CONFIGURATION_UNAVAILABLE"):
        load_host_asset_runtime(selected)


def test_optional_bootstrap_runtime_failure_keeps_core_read_configuration(tmp_path, monkeypatch):
    # Exercise the real bootstrap using its existing minimal test fixture contract.
    from test_console_bootstrap import host

    api, config, _, publish = host.__wrapped__(tmp_path, monkeypatch)
    api.configure_asset_runtime_observations = lambda *args: None
    config["asset_runtime_observations"] = {"path": str(tmp_path / "absent.json"), "sha256": "0" * 64}
    _, status = bootstrap.configure_host_console(publish())
    assert status["capabilities"]["asset_runtime_observations"] == "UNAVAILABLE"
    assert status["capabilities"]["collection_logs"] == "CONFIGURED"
    assert status["model_started"] is False and status["runtime_verified"] is False
    assert str(tmp_path) not in json.dumps(status)


@pytest.fixture
def overlay(tmp_path, monkeypatch):
    import dashboard.app as api

    class Registry:
        asset_ids = frozenset({ASSET})
        _bindings = ()

        def detail(self, asset_id, origin="measured"):
            assert asset_id == ASSET
            value = source_detail()
            value["origin_filter"] = origin
            value["context_sha256"] = REGISTRY if origin == "all" else "b" * 64
            return value

    registry = Registry()
    subject = {**expected(), "asset_id": ASSET}
    reader = source(tmp_path, subject=subject)
    for name, value in (("_INTEGRATED_ASSET_REGISTRY", registry), ("_ASSET_BRIEFINGS", None),
                        ("_ASSET_RUNTIME_SOURCES", {}), ("_ASSET_RUNTIME_WORK_BINDINGS", {})):
        monkeypatch.setattr(api, name, value)
    return api, registry, reader


def test_measured_and_all_views_use_separate_canonical_binding_without_changing_original_hash(overlay):
    api, registry, reader = overlay
    before = api._integrated_asset_with_briefing(ASSET, "measured")
    api.configure_asset_runtime_observations({ASSET: reader})
    for origin in ("measured", "all"):
        value = api._integrated_asset_with_briefing(ASSET, origin)
        assert value["context_sha256"] == registry.detail(ASSET, origin)["context_sha256"]
        assert value["external_intelligence"]["asset_runtime_registry_context_sha256"] == REGISTRY
        annotation = value["external_intelligence"]["asset_runtime_observation"]
        assert annotation["registry_context_sha256"] == REGISTRY and annotation["status"] == "AVAILABLE"
    after = api._integrated_asset_with_briefing(ASSET, "measured")
    assert after["report_markdown"].startswith(before["report_markdown"])
    assert after["ai_briefing"] == before["ai_briefing"]
    for origin in ("synthetic", "unverified"):
        assert "asset_runtime_observation" not in api._integrated_asset_with_briefing(ASSET, origin)["external_intelligence"]


def test_changed_receipt_isolated_from_original_asset_and_old_ai(overlay):
    api, _, reader = overlay
    api.configure_asset_runtime_observations({ASSET: reader})
    before = api._integrated_asset_with_briefing(ASSET, "measured")
    (reader.root / reader.pin.relative_path).write_text("changed", encoding="utf-8")
    after = api._integrated_asset_with_briefing(ASSET, "measured")
    assert after["external_intelligence"]["asset_runtime_observation"]["status"] == "UNAVAILABLE"
    assert after["context_sha256"] == before["context_sha256"] and after["soc_cases"] == before["soc_cases"]
    assert after["ai_briefing"] == before["ai_briefing"]


def test_missing_registered_asset_scope_fails_as_optional_configuration_error(overlay, monkeypatch):
    api, _, reader = overlay
    monkeypatch.setattr(api, "_INTEGRATED_ASSET_REGISTRY", None)
    with pytest.raises(ValueError, match="ASSET_RUNTIME_REGISTRATION_INVALID"):
        api.configure_asset_runtime_observations({ASSET: reader})


def test_only_explicit_observation_work_gets_annotation_and_base_intelligence_hash_stays(overlay, monkeypatch):
    from test_observation_intelligence import build, work

    api, _, reader = overlay
    selected = work()
    base = build()
    base["assets"][0]["asset_id"] = ASSET
    monkeypatch.setattr(api, "_observation_work", lambda _wid: selected)
    monkeypatch.setattr(api, "get_console_snapshot", lambda: {"cases": []})
    monkeypatch.setattr(api, "_console_with_retained_cases", lambda value: value)
    monkeypatch.setattr(api, "build_observation_intelligence", lambda *args, **kwargs: deepcopy(base))
    api.configure_asset_runtime_observations({ASSET: reader}, {selected["work_id"]: frozenset({ASSET})})
    value = api._observation_intelligence(selected["work_id"])
    assert value["runtime_observations"][0]["asset_id"] == ASSET
    assert {k: v for k, v in value.items() if k != "runtime_observations"} == base
    assert api._observation_intelligence("50b41d07-a8ae-4058-805e-4ccac64b38cb") == base
