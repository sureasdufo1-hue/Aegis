"""Synthetic collector/host/API contracts; no Docker, source, model or service IO."""
import io
import json
import runpy
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from dashboard import elk_runtime as module

NOW = datetime(2030, 1, 1, tzinfo=UTC)
IDS = dict(zip(module.IMAGES, ("a" * 64, "b" * 64, "c" * 64), strict=True))


def stats():
    events = {key: 13 for key in module.EVENT_KEYS}
    return {"version": "8.19.20", "name": "soc-logstash-81920", "http_address": "PRIVATE_PATH",
        "pipelines": {
            module.PIPELINES[0]: {"events": events, "queue": {"type": "memory", "events_count": 0,
                "queue_size_in_bytes": 0, "max_queue_size_in_bytes": 0}},
            module.PIPELINES[1]: {"events": events, "queue": {"type": "persisted", "events_count": 0,
                "queue_size_in_bytes": 0, "max_queue_size_in_bytes": 536870912, "data": {"path": "PRIVATE_PATH"}},
                "plugins": {"outputs": [
                    {"id": module.OUTPUTS[0], "name": "elasticsearch", "events": {"in": 0}},
                    {"id": module.OUTPUTS[1], "name": "elasticsearch", "events": {"in": 13, "out": 13},
                        "documents": {"successes": 13}, "bulk_requests": {"successes": 2, "responses": {"200": 2}},
                        "flow": {"worker_utilization": {"current": "Infinity"}}, "password": "PRIVATE_VALUE"}]}}}}


class Runner:
    def __init__(self):
        self.calls = []
        self.value = stats()
        self.mutation = None
        self.inspect_count = 0

    def __call__(self, args, **kwargs):
        self.calls.append((args, kwargs))
        if self.mutation == "exception":
            raise RuntimeError("PRIVATE_NATIVE_EXCEPTION")
        if "inspect" in args:
            self.inspect_count += 1
            lines = []
            for name, identity in IDS.items():
                row = [identity, "/" + name, module.IMAGES[name], True, "running", "2030-01-01T00:00:00.000000000Z"]
                if self.mutation == "id": row[0] = "d" * 64
                if self.mutation == "image": row[2] = "image:latest"
                if self.mutation == "restart" and self.inspect_count > 1: row[5] = "2030-01-01T00:00:01Z"
                if self.mutation == "stopped" and name == "soc-logstash-81920": row[3:5] = [False, "exited"]
                lines.append("|".join(json.dumps(value) for value in row))
            raw = "\n".join(lines).encode()
        else:
            raw = json.dumps(self.value).encode()
            if self.mutation == "oversize": raw = b"x" * (module.MAX_STDOUT_BYTES + 1)
        return SimpleNamespace(returncode=0, stdout=raw)


@pytest.fixture(autouse=True)
def disabled():
    module.configure_elk_runtime(None)
    yield
    module.configure_elk_runtime(None)


@pytest.fixture
def reader(tmp_path):
    executable = tmp_path / "docker-fixture.exe"
    executable.write_bytes(b"SYNTHETIC executable placeholder; never executed")
    runner = Runner()
    clock = [NOW]
    selected = module.FixedDockerElkRuntimeReader(executable, dict(IDS), NOW + timedelta(minutes=30),
        runner=runner, clock=lambda: clock[0])
    return selected, runner, clock, executable


def test_default_off_and_constructor_do_not_dispatch(reader, monkeypatch):
    _, runner, _, _ = reader
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_k: pytest.fail("Default off cannot spawn"))
    value = module.get_elk_runtime()
    assert value["status"] == "NOT_CONFIGURED" and value["components"] == [] and runner.calls == []
    assert value["observed_at_utc"] is value["expires_at_utc"] is None


def test_fixed_native_commands_project_sparse_counter_roles_without_healthy_or_raw_claim(reader):
    selected, runner, _, _ = reader
    value = selected.read()
    assert value["status"] == "AVAILABLE" and len(runner.calls) == 3
    assert value["expires_at_utc"] == "2030-01-01T00:01:00Z"
    logstash = value["logstash"]
    assert logstash["pipelines"][0]["queue"] == {"type": "memory", "measurement_status": "NOT_MEASURED",
        "events_count": None, "queue_size_in_bytes": None, "max_queue_size_in_bytes": None}
    assert logstash["pipelines"][1]["queue"]["events_count"] == 0
    assert logstash["outputs"][0]["documents"]["successes"] is None
    assert logstash["outputs"][1]["documents"]["successes"] == 13
    assert logstash["outputs"][1]["documents"]["non_retryable_failures"] is None
    assert logstash["outputs"][1]["bulk_requests"]["responses"] == {"200": 2}
    assert logstash["error_counts_status"] == "NOT_COLLECTED"
    rendered = json.dumps(value)
    assert "PRIVATE_" not in rendered and '"Infinity"' not in rendered and "http_address" not in rendered
    assert "healthy" not in value and value["actions_created"] == value["model_calls"] == 0
    command, options = runner.calls[1]
    assert command[1:5] == ["--context", "desktop-linux", "exec", "--user"]
    assert command[5:8] == ["1000:0", IDS["soc-logstash-81920"], "/usr/bin/curl"]
    assert command[-1] == "http://127.0.0.1:9600/_node/stats/pipelines"
    assert options["shell"] is False and options["timeout"] == 4
    assert all("start" not in args and "stop" not in args for args, _ in runner.calls)


@pytest.mark.parametrize("mutation", ["id", "image", "exception"])
def test_unverified_identity_or_failure_stops_before_stats_and_does_not_reflect_errors(reader, mutation):
    selected, runner, _, _ = reader
    runner.mutation = mutation
    value = selected.read()
    assert value["status"] == "UNAVAILABLE" and len(runner.calls) == 1
    assert not any("exec" in args for args, _ in runner.calls)
    assert "PRIVATE" not in json.dumps(value)


@pytest.mark.parametrize("mutation", ["restart", "oversize"])
def test_changed_lifetime_or_oversize_stats_cannot_become_current(reader, mutation):
    selected, runner, _, _ = reader
    runner.mutation = mutation
    value = selected.read()
    assert value["status"] == "UNAVAILABLE" and value["components"] == []


def test_stopped_process_is_observed_without_executing_or_calling_it_healthy(reader):
    selected, runner, _, _ = reader
    runner.mutation = "stopped"
    value = selected.read()
    assert value["status"] == "PARTIAL" and len(runner.calls) == 1
    assert value["components"][2]["running"] is False and value["logstash"]["status"] == "UNAVAILABLE"


def test_expiry_clock_regression_and_review_cap_do_not_reuse_old_data(reader):
    selected, runner, clock, _ = reader
    clock[0] = NOW + timedelta(minutes=29, seconds=50)
    assert selected.read()["expires_at_utc"] == "2030-01-01T00:30:00Z"
    clock[0] = NOW + timedelta(minutes=30)
    assert selected.read()["status"] == "UNAVAILABLE" and len(runner.calls) == 3
    clock[0] = NOW
    assert selected.read()["status"] == "UNAVAILABLE" and len(runner.calls) == 3


@pytest.mark.parametrize("change", ["missing_pipeline", "wrong_version", "bool_counter", "nonfinite", "wrong_output"])
def test_bad_stats_remain_unavailable_instead_of_zero(reader, change):
    selected, runner, _, _ = reader
    if change == "missing_pipeline": del runner.value["pipelines"][module.PIPELINES[0]]
    elif change == "wrong_version": runner.value["version"] = "8.17.3"
    elif change == "bool_counter": runner.value["pipelines"][module.PIPELINES[0]]["events"]["in"] = False
    elif change == "nonfinite": runner.value["pipelines"][module.PIPELINES[0]]["events"]["in"] = float("inf")
    else: runner.value["pipelines"][module.PIPELINES[1]]["plugins"]["outputs"][0]["name"] = "unknown"
    assert selected.read()["status"] == "UNAVAILABLE"


def test_real_pipe_capture_stops_at_cap_without_spooling_uninspected_response(reader, monkeypatch):
    _, _, _, executable = reader
    class Pipe(io.BytesIO):
        consumed = 0
        def read(self, size=-1):
            value = super().read(size); self.consumed += len(value); return value
    class Child:
        def __init__(self): self.stdout = Pipe(b"x" * (module.MAX_STDOUT_BYTES * 2)); self.returncode = None; self.killed = False
        def poll(self): return self.returncode
        def kill(self): self.killed = True; self.returncode = -9
        def wait(self, timeout): return self.returncode
    child = Child()
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_k: child)
    selected = module.FixedDockerElkRuntimeReader(executable, IDS, NOW + timedelta(minutes=1), clock=lambda: NOW)
    assert selected.read()["status"] == "UNAVAILABLE" and child.killed is True
    assert child.stdout.consumed == module.MAX_STDOUT_BYTES + 1


def test_host_selection_is_exact_and_disabled_or_bad_optional_config_keeps_core(tmp_path, monkeypatch):
    baseline = runpy.run_path(str(Path(__file__).with_name("test_console_bootstrap.py")))
    api, config, _, publish = baseline["host"].__wrapped__(tmp_path, monkeypatch)
    from dashboard import bootstrap
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_k: pytest.fail("Host configuration cannot probe"))
    config["elk_runtime"] = {"container_ids": IDS, "review_expires_at": "2030-01-01T00:30:00Z", "command": "UNTRUSTED"}
    application, status = bootstrap.configure_host_console(publish())
    assert application is api.app and status["capabilities"]["elk_runtime"] == "UNAVAILABLE"
    assert status["capabilities"]["collection_logs"] == "CONFIGURED" and status["model_started"] is False
    config["elk_runtime"] = None
    _, status = bootstrap.configure_host_console(publish())
    assert "elk_runtime" not in status["capabilities"] and module.get_elk_runtime()["status"] == "NOT_CONFIGURED"


def test_host_valid_optional_selection_is_pure_and_cannot_choose_commands(reader, tmp_path, monkeypatch):
    selected, runner, _, _ = reader
    baseline = runpy.run_path(str(Path(__file__).with_name("test_console_bootstrap.py")))
    api, config, _, publish = baseline["host"].__wrapped__(tmp_path, monkeypatch)
    from dashboard import bootstrap
    calls = []
    def build(selection, executable):
        calls.append(deepcopy(selection)); return selected
    monkeypatch.setattr(module, "build_elk_runtime", build)
    config["elk_runtime"] = {"container_ids": IDS, "review_expires_at": "2030-01-01T00:30:00Z"}
    app, status = bootstrap.configure_host_console(publish())
    assert app is api.app and status["capabilities"]["elk_runtime"] == "CONFIGURED"
    assert calls == [config["elk_runtime"]] and runner.calls == []


@pytest.mark.parametrize("status", ["AVAILABLE", "PARTIAL", "UNAVAILABLE", "NOT_CONFIGURED"])
def test_independent_collector_guard_never_calls_es_or_event_reader(monkeypatch, status):
    monkeypatch.setenv("LLM_PROVIDER", "")
    from fastapi.testclient import TestClient

    import dashboard.app as api
    calls = []
    def forbidden(*_a, **_kw): pytest.fail("Collector request cannot authenticate/query/invalidate the ES event reader")
    for name in ("get_elk_cluster_health", "get_elk_events", "get_elk_timeline", "get_elk_stats"):
        monkeypatch.setattr(api, name, forbidden)
    def runtime(): calls.append(True); return {"status": status, "scope": module.SCOPE}
    monkeypatch.setattr(api, "get_elk_runtime", runtime)
    client = TestClient(api.app, base_url="http://127.0.0.1:8878", client=("127.0.0.1", 50000))
    assert client.get("/api/elk/collector-runtime?container=other").status_code == 400
    assert client.get("/api/elk/collector-runtime", headers={"Origin": "https://example.invalid"}).status_code == 403
    assert calls == []
    response = client.get("/api/elk/collector-runtime")
    assert response.status_code == (200 if status in {"AVAILABLE", "PARTIAL"} else 503)
    assert response.headers["cache-control"] == "no-store" and response.json() == {"status": status, "scope": module.SCOPE}
    assert len(calls) == 1
