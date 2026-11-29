"""Synthetic host bootstrap checks; no Docker command, model or service startup."""
import hashlib
import json
import os
import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from dashboard import bootstrap


@pytest.fixture
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "disabled")
    api = ModuleType("bootstrap_test_api")
    api.app = FastAPI()
    api.orchestrator = SimpleNamespace(provider="ENVIRONMENT_PROVIDER")
    api.initial_provider = "ENVIRONMENT_PROVIDER"
    api.BRIEFING_IMPROVEMENT_CASE = "web-sql-20261126-01"
    for name in ("incident_ai_analyses", "incident_ai_sources", "case_ai_drafts", "case_ai_bindings"):
        setattr(api, name, {"OLD": "PREVIOUS_CACHE"})
    for name in ("_CASE_BRIEFINGS", "_ASSET_BRIEFINGS", "_CONSOLE_RETAINED_CASES", "_INTEGRATED_ASSET_REGISTRY"):
        setattr(api, name, None)
    for method, target in (("configure_investigation_work", "work"),
                           ("configure_case_ai_reviews", "reviews"), ("configure_case_briefings", "_CASE_BRIEFINGS"),
                           ("configure_console_cases", "_CONSOLE_RETAINED_CASES"), ("configure_collection_logs", "logs")):
        setattr(api, method, lambda value, target=target: setattr(api, target, value))

    def live(reader, *, review_expires_at=None):
        api.reader, api.reader_expiry = reader, review_expires_at

    api.configure_console_live = live

    def inspection_audit(selected, *, required=False):
        api.inspection_audit, api.inspection_audit_required = selected, required

    api.configure_inspection_audit = inspection_audit

    def assets(registry, service=None):
        api._INTEGRATED_ASSET_REGISTRY, api._ASSET_BRIEFINGS = registry, service

    api.configure_integrated_assets = assets
    api.configure_case_improvements = lambda archive, store: setattr(api, "legacy_candidates", store)
    api.configure_briefing_improvements = lambda service, store: setattr(api, "candidates", store)
    monkeypatch.setitem(sys.modules, "dashboard.app", api)
    monkeypatch.setitem(sys.modules, "bootstrap_test_api", api)
    executable = tmp_path / "docker-fixture.exe"
    executable.write_bytes(b"SYNTHETIC executable path; never invoked")
    config = {"schema_version": 1, "port": 8878, "docker_executable": str(executable),
              "source_adapter": None, "private_data_directory": None, "work_journal": None,
              "feedback_candidates_directory": None}
    config_file = tmp_path / "console.private.json"

    def publish(adapter=None):
        if adapter is not None:
            path = tmp_path / "adapter.py"
            path.write_text(adapter, encoding="utf-8")
            config["source_adapter"] = {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        config_file.write_text(json.dumps(config), encoding="utf-8")
        return config_file

    def no_read(_self):
        raise AssertionError("Startup must not execute a Docker read")

    monkeypatch.setattr(bootstrap.FixedDockerWazuhLogReader, "read", no_read)
    return api, config, config_file, publish


def test_minimum_host_startup_disables_environment_model_without_optional_history(host, monkeypatch):
    api, _, _, publish = host
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    application, status = bootstrap.configure_host_console(publish())
    assert application is api.app and api.logs is not None
    assert api.orchestrator.provider is None and os.environ["LLM_PROVIDER"] == ""
    assert status["capabilities"] == {"registered_sources": "NOT_CONFIGURED", "investigation_work": "NOT_CONFIGURED",
                                      "improvement_candidates": "NOT_CONFIGURED", "collection_logs": "CONFIGURED",
                                      "indexer_reader": "NOT_CONFIGURED", "observation_briefings": "NOT_CONFIGURED",
                                      "observation_improvements": "NOT_CONFIGURED", "inspection_audit": "NOT_CONFIGURED"}
    assert status["runtime_verified"] is False and status["ai_generation_enabled"] is False
    assert status["indexer_reader_configured"] is False


def test_optional_adapter_failure_resets_partially_writable_state_and_keeps_logs(host):
    api, _, _, publish = host
    path = publish('''import bootstrap_test_api as api
def configure(provider_session=None):
    api._CONSOLE_RETAINED_CASES = object()
    api.case_ai_drafts["PARTIAL"] = {"unreviewed": True}
    api.orchestrator.provider = object()
    raise RuntimeError("PRIVATE SOURCE DETAILS")
''')
    _, status = bootstrap.configure_host_console(path)
    assert api.logs is not None and api._CONSOLE_RETAINED_CASES is None
    assert api.case_ai_drafts == {} and api.orchestrator.provider is None
    assert status["capabilities"]["registered_sources"] == "UNAVAILABLE"
    assert "PRIVATE SOURCE DETAILS" not in json.dumps(status)


def test_valid_explicit_pinned_adapter_receives_provider_none_and_preserves_registered_capabilities(host):
    api, _, _, publish = host
    path = publish('''import bootstrap_test_api as api
from types import SimpleNamespace
def configure(provider_session="NOT_EXPLICIT"):
    assert provider_session is None
    api._CONSOLE_RETAINED_CASES = object()
    api._INTEGRATED_ASSET_REGISTRY = object()
    api._CASE_BRIEFINGS = SimpleNamespace(_provider_session=None)
    return api, api._INTEGRATED_ASSET_REGISTRY, None
''')
    _, status = bootstrap.configure_host_console(path)
    assert status["capabilities"]["registered_sources"] == "CONFIGURED"
    assert status["registered_cases_configured"] is True and status["integrated_assets_configured"] is True
    assert api._CASE_BRIEFINGS._provider_session is None and api.logs is not None


def test_adapter_digest_drift_never_executes_the_changed_code(host):
    api, config, _, publish = host
    config_path = publish('raise RuntimeError("NEVER EXECUTE")\n')
    Path(config["source_adapter"]["path"]).write_text('import bootstrap_test_api as api\napi.executed = True\n', encoding="utf-8")
    _, status = bootstrap.configure_host_console(config_path)
    assert not hasattr(api, "executed") and api.logs is not None
    assert status["capabilities"]["registered_sources"] == "UNAVAILABLE"


def test_configuration_readback_is_local_read_only_and_contains_no_paths(host):
    _, config, _, publish = host
    application, status = bootstrap.configure_host_console(publish())
    client = TestClient(application, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 56000))
    response = client.get(bootstrap.BOOTSTRAP_ROUTE)
    assert response.json() == status and response.headers["cache-control"] == "no-store"
    assert config["docker_executable"] not in response.text
    assert client.get(bootstrap.BOOTSTRAP_ROUTE, headers={"Origin": "https://outside.invalid"}).status_code == 403
    assert client.get(bootstrap.BOOTSTRAP_ROUTE + "?path=private").status_code == 400
    assert client.post(bootstrap.BOOTSTRAP_ROUTE).status_code == 405


def test_private_state_outside_selected_directory_degrades_only_work(host, tmp_path):
    api, config, _, publish = host
    private = tmp_path / "operator-private"
    private.mkdir()
    config.update(private_data_directory=str(private), work_journal=str(tmp_path / "outside.json"))
    _, status = bootstrap.configure_host_console(publish())
    assert status["capabilities"]["investigation_work"] == "UNAVAILABLE"
    assert api.work is None and api.logs is not None


def test_explicit_indexer_reader_is_configured_with_review_expiry_without_probe(host, monkeypatch):
    from datetime import UTC, datetime

    from dashboard import host_reader

    api, config, _, publish = host
    selected = {"path": "EXPLICIT_SYNTHETIC_SELECTION", "sha256": "a" * 64}
    config["indexer_reader"] = selected
    adapter = SimpleNamespace(profile=SimpleNamespace(indices=("wazuh-alerts-4.x-2026.11.28",)))
    expiry = datetime(2026, 11, 29, tzinfo=UTC)
    calls = []

    def load(value):
        calls.append(value)
        return adapter, expiry

    monkeypatch.setattr(host_reader, "load_host_reader", load)
    _, status = bootstrap.configure_host_console(publish())
    assert calls == [selected] and api.reader is adapter and api.reader_expiry == expiry
    assert status["capabilities"]["indexer_reader"] == "CONFIGURED" and status["indexer_reader_configured"] is True
    assert status["indexer_reader_review_expires_at"] == "2026-11-29T00:00:00Z"
    assert status["indexer_reader_indices"] == list(adapter.profile.indices) and status["runtime_verified"] is False


def test_unavailable_indexer_keeps_collection_logs_and_registered_history(host, monkeypatch):
    from dashboard import host_reader

    api, config, _, publish = host
    config["indexer_reader"] = {"path": "EXPLICIT_SYNTHETIC_SELECTION", "sha256": "a" * 64}
    path = publish('''import bootstrap_test_api as api
def configure(provider_session=None):
    api._CONSOLE_RETAINED_CASES = object()
    return api
''')

    def unavailable(_selected):
        raise ValueError("SYNTHETIC PRIVATE CREDENTIAL")

    monkeypatch.setattr(host_reader, "load_host_reader", unavailable)
    _, status = bootstrap.configure_host_console(path)
    assert api.reader is None and api.logs is not None and api._CONSOLE_RETAINED_CASES is not None
    assert status["capabilities"]["registered_sources"] == "CONFIGURED"
    assert status["capabilities"]["indexer_reader"] == "UNAVAILABLE" and status["indexer_reader_configured"] is False
    assert status["indexer_reader_review_expires_at"] is None and status["indexer_reader_indices"] == []
    assert "SYNTHETIC PRIVATE CREDENTIAL" not in json.dumps(status)


def test_optional_inspection_audit_inside_explicit_private_root_configures_without_creating_log(host, tmp_path):
    from dashboard.audit import InspectionAuditLog

    api, config, _, publish = host
    private = tmp_path / "audit-private"
    private.mkdir()
    path = private / "inspection.jsonl"
    config.update(private_data_directory=str(private), inspection_audit_log=str(path))
    _, status = bootstrap.configure_host_console(publish())
    assert type(api.inspection_audit) is InspectionAuditLog and api.inspection_audit.path == path
    assert api.inspection_audit_required is True and status["capabilities"]["inspection_audit"] == "CONFIGURED"
    assert not path.exists() and list(private.iterdir()) == []
    assert api.logs is not None and status["ai_generation_enabled"] is False and status["model_started"] is False
    assert str(path) not in json.dumps(status) and status["runtime_verified"] is False


@pytest.mark.parametrize("selection", ["outside_root", "missing_parent"])
def test_unavailable_optional_audit_keeps_core_collection_and_model_disabled(host, tmp_path, selection):
    api, config, _, publish = host
    private = tmp_path / "audit-private"
    private.mkdir()
    path = tmp_path / "outside.jsonl" if selection == "outside_root" else private / "absent" / "audit.jsonl"
    config.update(private_data_directory=str(private), inspection_audit_log=str(path))
    _, status = bootstrap.configure_host_console(publish())
    assert api.inspection_audit is None and api.inspection_audit_required is True
    assert status["capabilities"]["inspection_audit"] == "UNAVAILABLE"
    assert status["errors"]["inspection_audit"] == "OPTIONAL_INSPECTION_AUDIT_UNAVAILABLE"
    assert api.logs is not None and status["ai_generation_enabled"] is False and status["model_started"] is False
    assert not path.exists() and str(path) not in json.dumps(status)


def test_optional_audit_default_off_resets_previous_configuration_and_preserves_old_relative_log(host, tmp_path):
    api, _, _, publish = host
    legacy = tmp_path / "legacy-audit.jsonl"
    legacy.write_bytes(b"SYNTHETIC previous audit bytes\n")
    api.inspection_audit, api.inspection_audit_required = object(), True
    _, status = bootstrap.configure_host_console(publish())
    assert api.inspection_audit is None and api.inspection_audit_required is False
    assert status["capabilities"]["inspection_audit"] == "NOT_CONFIGURED"
    assert api.logs is not None and legacy.read_bytes() == b"SYNTHETIC previous audit bytes\n"


def test_optional_observation_cache_configures_reading_without_provider_or_model_probe(host, tmp_path):
    api, config, _, publish = host
    selected = tmp_path / "private-ai-reviews"
    selected.mkdir()
    config["observation_briefing_directory"] = str(selected)
    calls = []
    api.configure_observation_briefings = lambda **kw: calls.append(kw)
    _, status = bootstrap.configure_host_console(publish())
    assert calls == [{"provider_session": None, "review_directory": selected}]
    assert status["capabilities"]["observation_briefings"] == "CONFIGURED"
    assert status["model_started"] is False and status["ai_generation_enabled"] is False


def test_missing_observation_cache_degrades_only_optional_briefing(host, tmp_path):
    api, config, _, publish = host
    config["observation_briefing_directory"] = str(tmp_path / "missing-cache")
    _, status = bootstrap.configure_host_console(publish())
    assert status["capabilities"]["observation_briefings"] == "UNAVAILABLE"
    assert status["capabilities"]["collection_logs"] == "CONFIGURED" and api.logs is not None
    assert status["model_started"] is False


def test_explicit_observation_feedback_directory_is_configured_without_model_or_source_probe(host, tmp_path):
    api, config, _, publish = host
    directory = tmp_path / "private-observation-proposals"
    directory.mkdir()
    config["observation_feedback_directory"] = str(directory)
    calls = []
    api.configure_observation_improvements = lambda **kw: calls.append(kw)
    _, status = bootstrap.configure_host_console(publish())
    assert calls == [{"candidate_directory": None}, {"candidate_directory": directory}]
    assert status["capabilities"]["observation_improvements"] == "CONFIGURED"
    assert status["model_started"] is False and api.logs is not None


def test_feedback_directory_failure_preserves_core_and_other_optional_configuration(host, tmp_path):
    api, config, _, publish = host
    config["observation_feedback_directory"] = str(tmp_path / "missing-proposals")
    _, status = bootstrap.configure_host_console(publish())
    assert status["capabilities"]["observation_improvements"] == "UNAVAILABLE"
    assert status["capabilities"]["collection_logs"] == "CONFIGURED" and api.logs is not None
