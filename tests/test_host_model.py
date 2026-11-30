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


@pytest.mark.parametrize("value", [None, 0, 1, "false"])
def test_repack_selection_requires_explicit_boolean_without_startup(tmp_path, value):
    from analyzer.ai.providers.owned_runtime import make_provider_session
    with pytest.raises(ValueError, match="EXPLICIT_BOUNDED_CLI_SESSION_REQUIRED"):
        make_provider_session(tmp_path, cpu_repack=value)
    assert list(tmp_path.iterdir()) == []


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


def test_lifetime_listener_reader_preserves_both_address_families_without_shell(monkeypatch):
    from analyzer.ai.providers import activation, owned_runtime
    rows = ((2, b"\x7f\x00\x00\x01", 11434, 123), (23, b"\x00" * 15 + b"\x01", 11434, 456))
    monkeypatch.setattr(activation, "_Win32OwnerAPI", lambda: SimpleNamespace(listeners=lambda: rows))
    monkeypatch.setattr(owned_runtime, "_powershell", lambda *_: pytest.fail("SHELL_MUST_NOT_BE_CALLED"))
    assert owned_runtime._listeners() == [
        {"LocalAddress": "127.0.0.1", "LocalPort": 11434, "OwningProcess": 123},
        {"LocalAddress": "::1", "LocalPort": 11434, "OwningProcess": 456}]


def test_failed_native_listener_read_never_becomes_empty_success(monkeypatch):
    from analyzer.ai.providers import activation, owned_runtime
    def fail():
        raise RuntimeError("NATIVE_TABLE_QUERY_FAILED")
    monkeypatch.setattr(activation, "_Win32OwnerAPI", lambda: SimpleNamespace(listeners=fail))
    with pytest.raises(RuntimeError, match="NATIVE_TABLE_QUERY_FAILED"):
        owned_runtime._listeners()


@pytest.mark.parametrize("repack", [True, False])
def test_owned_server_scopes_repack_to_child_and_preserves_host_environment(tmp_path, monkeypatch, repack):
    from analyzer.ai.providers import activation
    monkeypatch.setattr(activation, "_approved_sources", list)
    monkeypatch.setattr(activation, "_OWNED_SERVER", None)
    monkeypatch.setattr(activation.os, "name", "nt")
    monkeypatch.setattr(activation, "_read_pinned", lambda *_args, **_kwargs: (b"", ()))
    monkeypatch.setenv("LLAMA_ARG_NO_REPACK", "HOST_FIXTURE")
    monkeypatch.setenv("LLAMA_ARG_REPACK", "HOST_FIXTURE")
    exe, cache = tmp_path / "ollama.exe", tmp_path / "models"
    exe.write_bytes(b"SYNTHETIC_NOT_EXECUTABLE")
    cache.mkdir()
    captured = []
    process = SimpleNamespace(pid=1234)
    def popen(argv, **kwargs):
        assert argv == [str(exe), "serve"]
        captured.append(kwargs["env"])
        return process
    monkeypatch.setattr(activation.subprocess, "Popen", popen)
    active = activation.start_locked_server(executable=exe, cache_root=cache,
        stdout_path=tmp_path / "out", stderr_path=tmp_path / "err", cpu_repack=repack)
    assert active.process is process
    assert captured[0]["LLAMA_ARG_REPACK"] == ("1" if repack else "0")
    assert "LLAMA_ARG_NO_REPACK" not in captured[0]
    assert activation.os.environ["LLAMA_ARG_REPACK"] == "HOST_FIXTURE"
    assert activation.os.environ["LLAMA_ARG_NO_REPACK"] == "HOST_FIXTURE"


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


@pytest.mark.parametrize("foreign", [True, False])
def test_owned_children_require_observed_ancestry_and_installation_path(tmp_path, monkeypatch, foreign):
    import psutil

    from analyzer.ai.providers import activation
    exe = tmp_path / "ollama.exe"
    child = SimpleNamespace(pid=222, create_time=lambda: 20,
        exe=lambda: str(tmp_path / ("unrelated.exe" if foreign else "lib/ollama/llama-server.exe")))
    parent = SimpleNamespace(exe=lambda: str(exe), create_time=lambda: 10,
                             children=lambda recursive: [child])
    monkeypatch.setattr(psutil, "Process", lambda pid: parent)
    session = SimpleNamespace(process=SimpleNamespace(pid=111), executable=exe)
    if foreign:
        with pytest.raises(activation.RuntimeActivationUnavailable, match="OWNED_CHILD_IDENTITY_NOT_VERIFIED"):
            activation._owned_child_processes(session)
    else:
        assert activation._owned_child_processes(session) == ([child], 10)


def test_owned_cleanup_includes_captured_children_before_success(tmp_path, monkeypatch):
    from analyzer.ai.providers import activation
    events = []
    class Parent:
        pid = 111
        done = False
        def poll(self): return 0 if self.done else None
        def terminate(self):
            events.append("parent_stop")
            self.done = True
        def wait(self, timeout): return 0
    session = activation.OwnedServerSession(activation._ISSUER, Parent(), tmp_path, tmp_path / "ollama.exe")
    monkeypatch.setattr(activation, "_OWNED_SERVER", session)
    monkeypatch.setattr(activation, "_owned_child_processes", lambda s: (["identity-bearing child"], 10))
    def stop(children, pid, created):
        assert events == ["parent_stop"] and children == ["identity-bearing child"]
        assert (pid, created) == (111, 10)
        return [{"pid": 222, "created": 20}]
    monkeypatch.setattr(activation, "_stop_owned_children", stop)
    result = activation.stop_owned_server()
    assert result["remaining_owned_children"] == 0
    assert result["owned_children_stopped"] == [{"pid": 222, "created": 20}]
    assert activation._OWNED_SERVER is None


def test_unobserved_parent_exit_cannot_be_a_child_cleanup_pass(tmp_path, monkeypatch):
    from analyzer.ai.providers import activation
    parent = SimpleNamespace(pid=111, poll=lambda: 1)
    session = activation.OwnedServerSession(activation._ISSUER, parent, tmp_path, tmp_path / "ollama.exe")
    monkeypatch.setattr(activation, "_OWNED_SERVER", session)
    with pytest.raises(activation.RuntimeActivationUnavailable, match="OWNED_CHILD_ANCESTRY_NOT_OBSERVED"):
        activation.stop_owned_server()
    assert activation._OWNED_SERVER is session


def test_late_owned_child_discovery_is_not_silent_cleanup_success(monkeypatch):
    import psutil

    from analyzer.ai.providers import activation
    monkeypatch.setattr(psutil, "wait_procs", lambda processes, timeout: (processes, []))
    monkeypatch.setattr(psutil, "process_iter", lambda attrs: [SimpleNamespace(info={"ppid": 111, "create_time": 20})])
    with pytest.raises(activation.RuntimeActivationUnavailable, match="OWNED_CHILD_SNAPSHOT_RACE_NOT_VERIFIED"):
        activation._stop_owned_children([], 111, 10)
