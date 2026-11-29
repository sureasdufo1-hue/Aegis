"""Explicit host console configuration; optional history never blocks log reads.

Only a trusted local JSON file can select paths. This module does not execute a
Docker read, activate a model, discover a source, create private directories, or
relabel configuration as runtime acceptance.
"""
from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import stat
import sys
from copy import deepcopy
from pathlib import Path
from types import ModuleType

from fastapi import Request
from fastapi.responses import JSONResponse

from dashboard.case_ai_review import _identity, _plain, _same_named_fd
from dashboard.collection_logs import FixedDockerWazuhLogReader
from dashboard.investigation_work_api import HEADERS, _read_guard

CONFIG_KEYS = {"schema_version", "port", "docker_executable", "source_adapter",
               "private_data_directory", "work_journal", "feedback_candidates_directory"}
BOOTSTRAP_ROUTE = "/api/console/bootstrap"


class ConsoleBootstrapError(ValueError):
    """Fixed errors only; never print private configuration or source exceptions."""


def _need(value):
    if not value:
        raise ConsoleBootstrapError("HOST_CONSOLE_CONFIGURATION_INVALID")


def _absolute_path(value):
    _need(type(value) is str and value and not value.startswith(("\\\\", "//")))
    path = Path(value)
    _need(path.is_absolute() and ".." not in path.parts)
    return path


def _local_path(value):
    path = _absolute_path(value)
    for parent in (*reversed(path.parents), path):
        if os.path.lexists(parent):
            _need(_plain(parent.lstat()))
    return path


def _read_file(path, maximum):
    path = _local_path(str(path))
    before = path.lstat()
    _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size <= maximum)
    with path.open("rb") as stream:
        opened = os.fstat(stream.fileno())
        _need(_same_named_fd(before, opened))
        raw = stream.read(maximum + 1)
        after = os.fstat(stream.fileno())
    named = path.lstat()
    _need(_identity(opened) == _identity(after) and _same_named_fd(named, after) and
          _plain(named) and len(raw) == after.st_size)
    return raw


def load_config(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            _need(key not in result)
            result[key] = value
        return result

    try:
        config = json.loads(_read_file(path, 65536).decode("utf-8-sig"), object_pairs_hook=unique)
        _need(type(config) is dict and CONFIG_KEYS <= set(config) <= CONFIG_KEYS | {"indexer_reader", "observation_briefing_directory", "observation_feedback_directory", "asset_runtime_observations", "inspection_audit_log", "elk_reader", "elk_runtime"} and
              type(config["schema_version"]) is int and config["schema_version"] == 1 and
              type(config["port"]) is int and 1024 <= config["port"] <= 65535)
        _absolute_path(config["docker_executable"])
        if config.get("observation_briefing_directory") is not None:
            _absolute_path(config["observation_briefing_directory"])
        if config.get("observation_feedback_directory") is not None:
            _absolute_path(config["observation_feedback_directory"])
        for key in ("private_data_directory", "work_journal", "feedback_candidates_directory"):
            if config[key] is not None:
                _absolute_path(config[key])
        if config.get("inspection_audit_log") is not None:
            _absolute_path(config["inspection_audit_log"])
            _need(config["private_data_directory"] is not None)
        adapter = config["source_adapter"]
        if adapter is not None:
            _need(type(adapter) is dict and set(adapter) == {"path", "sha256"} and
                  type(adapter["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", adapter["sha256"]))
            _need(_absolute_path(adapter["path"]).suffix == ".py")
        if config["work_journal"] is not None or config["feedback_candidates_directory"] is not None:
            _need(config["private_data_directory"] is not None)
        return config
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError):
        raise ConsoleBootstrapError("HOST_CONSOLE_CONFIGURATION_INVALID") from None


def _reset_optional(api):
    api.configure_inspection_audit(None)
    api.configure_console_live(None)
    api.configure_investigation_work(None)
    api.configure_briefing_improvements(None, None)
    api.configure_case_improvements(None, None)
    api.configure_case_ai_reviews(None)
    api.configure_case_briefings(None)
    api.configure_integrated_assets(None)
    api.configure_console_cases(None)
    for name in ("incident_ai_analyses", "incident_ai_sources", "case_ai_drafts", "case_ai_bindings"):
        getattr(api, name).clear()
    api.initial_provider = None
    api.orchestrator.provider = None
    reset = getattr(api, "reset_observation_briefings", None)
    if callable(reset):
        reset()
    reset_feedback = getattr(api, "configure_observation_improvements", None)
    if callable(reset_feedback):
        reset_feedback(candidate_directory=None)
    reset_runtime = getattr(api, "configure_asset_runtime_observations", None)
    if callable(reset_runtime):
        reset_runtime()


def _load_adapter(selected, api):
    path = _local_path(selected["path"])
    raw = _read_file(path, 256 * 1024)
    _need(hashlib.sha256(raw).hexdigest() == selected["sha256"])
    module = ModuleType("_aegis_host_source_adapter_" + selected["sha256"][:16])
    module.__file__ = str(path)
    previous = sys.path[:]
    try:
        sys.path.insert(0, str(path.parent))
        # Explicit operator-selected local code; execute the bytes whose SHA was checked.
        exec(compile(raw, str(path), "exec"), module.__dict__)  # noqa: S102
        result = module.configure(provider_session=None)
        _need(result is api or type(result) is tuple and result and result[0] is api)
        _need(api._CONSOLE_RETAINED_CASES is not None or api._INTEGRATED_ASSET_REGISTRY is not None)
        for service in (api._CASE_BRIEFINGS, api._ASSET_BRIEFINGS):
            _need(service is None or service._provider_session is None)
        _need(api.orchestrator.provider is None)
        # This host profile does not silently configure an Indexer reader.
        api.configure_console_live(None)
    finally:
        sys.path[:] = previous


def _private_path(config, key, *, directory):
    root = _local_path(config["private_data_directory"])
    _need(root.is_dir())
    path = _local_path(config[key])
    _need(path != root and path.is_relative_to(root))
    _need(path.is_dir() if directory else path.parent.is_dir())
    return path


def configure_host_console(config_path):
    """Configure the existing app without any service probe or model session."""
    config = load_config(config_path)
    os.environ["LLM_PROVIDER"] = ""
    from dashboard.elk_client import configure_elk_reader
    from dashboard.elk_runtime import build_elk_runtime, configure_elk_runtime

    configure_elk_reader(None)
    configure_elk_runtime(None)
    api = importlib.import_module("dashboard.app")
    _reset_optional(api)
    api.configure_collection_logs(None)
    states = {name: "NOT_CONFIGURED" for name in
              ("registered_sources", "investigation_work", "improvement_candidates", "collection_logs", "indexer_reader",
               "observation_briefings", "observation_improvements", "inspection_audit")}
    failures = {}
    if config["source_adapter"] is not None:
        try:
            _load_adapter(config["source_adapter"], api)
            states["registered_sources"] = "CONFIGURED"
        except Exception:  # noqa: BLE001 - A failed trusted adapter may have partially mutated globals.
            _reset_optional(api)
            states["registered_sources"] = "UNAVAILABLE"
            failures["registered_sources"] = "OPTIONAL_REGISTERED_SOURCE_UNAVAILABLE"
    if config["work_journal"] is not None:
        try:
            from dashboard.investigation_work import WorkStore

            store = WorkStore(_private_path(config, "work_journal", directory=False))
            store.list()
            api.configure_investigation_work(store)
            states["investigation_work"] = "CONFIGURED"
        except Exception:  # noqa: BLE001 - Preserve Core reads and avoid leaking a private journal error.
            api.configure_investigation_work(None)
            states["investigation_work"] = "UNAVAILABLE"
            failures["investigation_work"] = "OPTIONAL_WORK_JOURNAL_UNAVAILABLE"
    if config["feedback_candidates_directory"] is not None:
        try:
            from dashboard.case_feedback import CaseFeedbackStore

            _need(api._CASE_BRIEFINGS is not None)
            store = CaseFeedbackStore(_private_path(config, "feedback_candidates_directory", directory=True),
                                      allowed_case_ids={api.BRIEFING_IMPROVEMENT_CASE})
            store.list()
            api.configure_briefing_improvements(api._CASE_BRIEFINGS, store)
            states["improvement_candidates"] = "CONFIGURED"
        except Exception:  # noqa: BLE001 - Candidate storage is optional and never a Core startup gate.
            api.configure_briefing_improvements(None, None)
            states["improvement_candidates"] = "UNAVAILABLE"
            failures["improvement_candidates"] = "OPTIONAL_CANDIDATES_UNAVAILABLE"
    try:
        api.configure_collection_logs(FixedDockerWazuhLogReader(_local_path(config["docker_executable"])))
        states["collection_logs"] = "CONFIGURED"
    except (OSError, ValueError, TypeError):
        api.configure_collection_logs(None)
        states["collection_logs"] = "UNAVAILABLE"
        failures["collection_logs"] = "EXPLICIT_DOCKER_EXECUTABLE_UNAVAILABLE"
    reader_expiry, reader_indices = None, []
    if config.get("indexer_reader") is not None:
        try:
            from dashboard.host_reader import load_host_reader

            adapter, expiry = load_host_reader(config["indexer_reader"])
            api.configure_console_live(adapter, review_expires_at=expiry)
            states["indexer_reader"] = "CONFIGURED"
            reader_expiry = expiry.isoformat().replace("+00:00", "Z")
            reader_indices = list(adapter.profile.indices)
        except (OSError, ValueError, TypeError):
            api.configure_console_live(None)
            states["indexer_reader"] = "UNAVAILABLE"
            failures["indexer_reader"] = "OPTIONAL_INDEXER_READER_UNAVAILABLE"
    if config.get("observation_briefing_directory") is not None:
        try:
            directory = _local_path(config["observation_briefing_directory"])
            _need(directory.is_dir())
            api.configure_observation_briefings(provider_session=None, review_directory=directory)
            states["observation_briefings"] = "CONFIGURED"
        except (OSError, ValueError, TypeError, AttributeError):
            states["observation_briefings"] = "UNAVAILABLE"
            failures["observation_briefings"] = "OPTIONAL_OBSERVATION_BRIEFINGS_UNAVAILABLE"
    if config.get("observation_feedback_directory") is not None:
        try:
            directory = _local_path(config["observation_feedback_directory"])
            _need(directory.is_dir())
            api.configure_observation_improvements(candidate_directory=directory)
            states["observation_improvements"] = "CONFIGURED"
        except (OSError, ValueError, TypeError, AttributeError):
            states["observation_improvements"] = "UNAVAILABLE"
            failures["observation_improvements"] = "OPTIONAL_OBSERVATION_FEEDBACK_UNAVAILABLE"
    if config.get("asset_runtime_observations") is not None:
        states["asset_runtime_observations"] = "UNAVAILABLE"
        try:
            from dashboard.host_asset_runtime import load_host_asset_runtime

            sources, work_bindings = load_host_asset_runtime(config["asset_runtime_observations"])
            api.configure_asset_runtime_observations(sources, work_bindings)
            states["asset_runtime_observations"] = "CONFIGURED"
        except (OSError, ValueError, TypeError, AttributeError):
            api.configure_asset_runtime_observations()
            failures["asset_runtime_observations"] = "OPTIONAL_ASSET_RUNTIME_UNAVAILABLE"
    if config.get("inspection_audit_log") is not None:
        try:
            from dashboard.audit import InspectionAuditLog

            audit = InspectionAuditLog(_private_path(config, "inspection_audit_log", directory=False))
            api.configure_inspection_audit(audit, required=True)
            states["inspection_audit"] = "CONFIGURED"
        except (OSError, ValueError, TypeError):
            api.configure_inspection_audit(None, required=True)
            states["inspection_audit"] = "UNAVAILABLE"
            failures["inspection_audit"] = "OPTIONAL_INSPECTION_AUDIT_UNAVAILABLE"
    if config.get("elk_reader") is not None:
        states["elk_reader"] = "UNAVAILABLE"
        try:
            from dashboard.host_elk import load_host_elk

            configure_elk_reader(load_host_elk(config["elk_reader"]))
            states["elk_reader"] = "CONFIGURED"
        except (OSError, ValueError, TypeError):
            configure_elk_reader(None)
            failures["elk_reader"] = "OPTIONAL_ELK_READER_UNAVAILABLE"
    if config.get("elk_runtime") is not None:
        states["elk_runtime"] = "UNAVAILABLE"
        try:
            configure_elk_runtime(build_elk_runtime(config["elk_runtime"], _local_path(config["docker_executable"])))
            states["elk_runtime"] = "CONFIGURED"
        except (OSError, ValueError, TypeError, KeyError, OverflowError):
            configure_elk_runtime(None)
            failures["elk_runtime"] = "OPTIONAL_ELK_RUNTIME_UNAVAILABLE"
    status = {"schema_version": 1, "scope": "HOST_CONSOLE_CONFIGURATION_ONLY", "host": "127.0.0.1",
              "port": config["port"], "capabilities": states, "errors": failures,
              "registered_cases_configured": api._CONSOLE_RETAINED_CASES is not None,
              "integrated_assets_configured": api._INTEGRATED_ASSET_REGISTRY is not None,
              "indexer_reader_configured": states["indexer_reader"] == "CONFIGURED",
              "indexer_reader_review_expires_at": reader_expiry, "indexer_reader_indices": reader_indices,
              "elk_reader_configured": states.get("elk_reader") == "CONFIGURED",
              "ai_generation_enabled": False,
              "model_started": False, "runtime_verified": False,
              "private_directory_scope": "OPERATOR_SELECTED_NOT_AN_ACL_ATTESTATION"}
    api.app.state.host_console_bootstrap = status
    if not any(getattr(route, "path", None) == BOOTSTRAP_ROUTE for route in api.app.routes):
        def configuration_status(request: Request):
            _read_guard(request)
            return JSONResponse(deepcopy(api.app.state.host_console_bootstrap), headers=HEADERS)

        api.app.add_api_route(BOOTSTRAP_ROUTE, configuration_status, methods=["GET"])
    return api.app, deepcopy(status)
