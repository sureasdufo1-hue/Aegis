"""Synthetic CLI lifetime checks; never start a native model or contact a service."""
import json
import runpy
import sys
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

from analyzer.ai.providers.owned_runtime import _GenerateBudget
from dashboard import bootstrap, host_model


@pytest.mark.parametrize("memory,drive,allowed", [(8 * 1024**3, 8 * 1024**3, True),
    (8 * 1024**3 - 1, 8 * 1024**3, False), (8 * 1024**3, 8 * 1024**3 - 1, False),
    (True, 8 * 1024**3, False), (None, 8 * 1024**3, False)])
def test_direct_resource_observation_preserves_eight_gib_bounds_without_cim(tmp_path, monkeypatch,
                                                                         memory, drive, allowed):
    from analyzer.ai.providers import owned_runtime
    monkeypatch.setattr(owned_runtime, "_resource_values", lambda: {
        "free_memory_bytes": memory, "free_drive_bytes": drive})
    monkeypatch.setattr(owned_runtime, "_powershell", lambda *_: pytest.fail("CIM_MUST_NOT_BE_CALLED"))
    if allowed:
        assert owned_runtime._resources(tmp_path, "resources.json")["free_memory_bytes"] == memory
    else:
        with pytest.raises(RuntimeError, match="RESOURCE_HEADROOM_BELOW_BOUND"):
            owned_runtime._resources(tmp_path, "resources.json")


def test_failed_direct_resource_read_is_never_a_zero_or_cached_success(tmp_path, monkeypatch):
    from analyzer.ai.providers import owned_runtime
    def fail():
        raise OSError("SYNTHETIC_OBSERVATION_FAILURE")
    monkeypatch.setattr(owned_runtime, "_resource_values", fail)
    with pytest.raises(OSError):
        owned_runtime._resources(tmp_path, "resources.json")
    assert not (tmp_path / "resources.json").exists()


@pytest.fixture
def host(tmp_path, monkeypatch):
    application = SimpleNamespace(state=SimpleNamespace(host_console_bootstrap={
        "port": 8878, "ai_generation_enabled": False, "model_started": False, "runtime_verified": False}))
    api = ModuleType("dashboard.app")
    api.app, api.callback, api.drafts = application, None, {"OLD": "PRESERVE RETAINED DRAFT"}
    events = []

    def configure(*, provider_session=None, review_directory=None):
        api.callback = provider_session
        events.append("ATTACH" if provider_session is not None else "DISABLE")

    api.configure_observation_briefings = configure
    monkeypatch.setitem(sys.modules, "dashboard.app", api)
    output, review = tmp_path / "private-output", tmp_path / "private-reviews"
    output.mkdir()
    review.mkdir()
    config = {"schema_version": 1, "output_directory": str(output), "review_directory": str(review), "max_generate_requests": 1}
    path = tmp_path / "model.private.json"

    def publish(value=None):
        path.write_text(json.dumps(config if value is None else value), encoding="utf-8")
        return path

    provider = SimpleNamespace(remaining_generate_requests=lambda: 1)

    @contextmanager
    def lifetime():
        events.append("START")
        try:
            yield provider
        finally:
            events.append("STOP")

    def factory(directory, *, max_generate_requests):
        assert directory == output and max_generate_requests == 1
        events.append("FACTORY")
        return lifetime

    monkeypatch.setattr(host_model, "make_provider_session", factory)
    return api, application, events, provider, config, publish


def test_default_cli_context_never_enters_a_model_factory_and_keeps_history(host):
    api, app, events, _, _, _ = host
    with host_model.optional_host_model(app, None) as provider:
        assert provider is None and api.callback is None
    assert events == ["DISABLE"] and api.drafts == {"OLD": "PRESERVE RETAINED DRAFT"}
    assert app.state.host_console_bootstrap["model_status"] == "NOT_REQUESTED"
    assert app.state.host_console_bootstrap["model_started"] is False


def test_explicit_model_is_owned_before_http_callback_and_stopped_after_serving(host):
    api, app, events, provider, _, publish = host
    with host_model.optional_host_model(app, publish()) as active:
        assert active is provider and events == ["DISABLE", "FACTORY", "START", "ATTACH"]
        for _ in range(2):
            with api.callback() as from_http:
                assert from_http is provider
        assert events.count("START") == 1
        assert app.state.host_console_bootstrap["ai_generation_enabled"] is True
    assert events[-2:] == ["DISABLE", "STOP"] and api.callback is None
    assert app.state.host_console_bootstrap["model_status"] == "STOPPED"
    assert app.state.host_console_bootstrap["model_started"] is False


@pytest.mark.parametrize("changed", ["cache", "budget", "directory", "schema"])
def test_model_configuration_cannot_select_runtime_locations_or_invalid_budget(host, changed):
    _, app, events, _, config, publish = host
    if changed == "cache":
        config["cache_root"] = "SYNTHETIC_OVERRIDE_FORBIDDEN"
    elif changed == "budget":
        config["max_generate_requests"] = 33
    elif changed == "directory":
        config["review_directory"] = "relative-private"
    else:
        config["schema_version"] = True
    with host_model.optional_host_model(app, publish()) as provider:
        assert provider is None
        assert app.state.host_console_bootstrap["model_status"] == "UNAVAILABLE"
    assert "FACTORY" not in events and app.state.host_console_bootstrap["model_started"] is False


def test_optional_native_start_failure_keeps_core_context_and_hides_private_details(host, monkeypatch):
    _, app, _, _, _, publish = host

    @contextmanager
    def unavailable():
        raise RuntimeError("PRIVATE NATIVE PATH OR OUTPUT")
        yield  # pragma: no cover

    monkeypatch.setattr(host_model, "make_provider_session", lambda *_args, **_kwargs: unavailable)
    with host_model.optional_host_model(app, publish()) as provider:
        assert provider is None
        assert app.state.host_console_bootstrap["model_status"] == "UNAVAILABLE"
    assert "PRIVATE NATIVE PATH" not in json.dumps(app.state.host_console_bootstrap)
    assert app.state.host_console_bootstrap["model_started"] is None


def test_callback_attachment_failure_cleans_owned_lifetime_before_core_continues(host):
    api, app, events, _, _, publish = host

    def configure(*, provider_session=None, review_directory=None):
        if provider_session is not None:
            raise RuntimeError("PRIVATE REVIEW CONFIGURATION")
        api.callback = None
        events.append("DISABLE")

    api.configure_observation_briefings = configure
    with host_model.optional_host_model(app, publish()) as provider:
        assert provider is None and events[-2:] == ["DISABLE", "STOP"]
    assert app.state.host_console_bootstrap["ai_generation_enabled"] is False


def test_cleanup_uncertainty_is_not_reported_as_stopped(host, monkeypatch):
    _, app, _, provider, _, publish = host

    @contextmanager
    def uncertain():
        try:
            yield provider
        finally:
            raise RuntimeError("PRIVATE CLEANUP OUTPUT")

    monkeypatch.setattr(host_model, "make_provider_session", lambda *_args, **_kwargs: uncertain)
    with host_model.optional_host_model(app, publish()):
        pass
    state = app.state.host_console_bootstrap
    assert state["model_status"] == "CLEANUP_UNVERIFIED" and state["model_started"] is None
    assert state["ai_generation_enabled"] is False and "PRIVATE CLEANUP" not in json.dumps(state)


def test_generate_budget_is_finite_query_only_and_closed_with_cli_lifetime():
    budget = _GenerateBudget(2)
    assert budget.remaining() == 2 and budget.reserve() == 1 and budget.remaining() == 1
    assert budget.remaining() == 1  # Reading availability cannot consume an inference.
    assert budget.reserve() == 2 and budget.remaining() == 0
    with pytest.raises(RuntimeError, match="EXPLICIT_NATIVE_REQUEST_LIMIT_REACHED"):
        budget.reserve()
    another = _GenerateBudget(2)
    another.close()
    assert another.remaining() == 0
    with pytest.raises(RuntimeError):
        another.reserve()


@pytest.mark.parametrize("model_requested", [False, True])
def test_standard_cli_keeps_loopback_lifespan_off_and_passes_only_explicit_model_option(host, monkeypatch, model_requested):
    import uvicorn

    _, app, events, _, _, publish = host
    monkeypatch.setattr(bootstrap, "configure_host_console", lambda _path: (app, {"port": 8878}))
    served = []
    monkeypatch.setattr(uvicorn, "run", lambda application, **kwargs: served.append((application, kwargs)))
    script = Path(__file__).resolve().parents[1] / "scripts/run_soc_console.py"
    entrypoint = runpy.run_path(str(script))["main"]
    arguments = ["--config", str(script.parent / "SYNTHETIC.private.json")]
    if model_requested:
        arguments += ["--model-config", str(publish())]
    assert entrypoint(arguments) == 0 and len(served) == 1 and served[0][0] is app
    assert served[0][1]["host"] == "127.0.0.1" and served[0][1]["port"] == 8878
    assert served[0][1]["lifespan"] == "off"
    assert ("START" in events) is model_requested


def test_standard_cli_sigint_leaves_owned_context_normally_for_cleanup(host, monkeypatch):
    import uvicorn

    _, app, events, _, _, publish = host
    monkeypatch.setattr(bootstrap, "configure_host_console", lambda _path: (app, {"port": 8878}))
    def interrupted(*_args, **_kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(uvicorn, "run", interrupted)
    entrypoint = runpy.run_path(str(Path(__file__).resolve().parents[1] / "scripts/run_soc_console.py"))["main"]
    assert entrypoint(["--config", "SYNTHETIC", "--model-config", str(publish())]) == 0
    assert events[-2:] == ["DISABLE", "STOP"] and app.state.host_console_bootstrap["model_status"] == "STOPPED"
