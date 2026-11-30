"""Mock-only finite-session lifecycle. Never calls Docker, TLS or host resources."""
import io
import json
import ssl
import urllib.error
from contextlib import nullcontext
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import run_elk_session as module

NOW = datetime(2030, 1, 1, tzinfo=UTC)


def write_pin(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return {"path": str(path), "sha256": module.hashlib.sha256(raw).hexdigest()}


def native(name, index):
    data = "/usr/share/" + ("elasticsearch", "kibana", "logstash")[index] + "/data"
    mounts = []
    for target in sorted(module.TARGETS[name]):
        volume = module.VOLUMES[name] if target == data else "docker_wazuh-manager-logs" if target == "/var/ossec/logs" else None
        mounts.append({"Type": "volume" if volume else "bind", "Name": volume, "Source": "/synthetic/" + str(len(mounts)), "Destination": target, "RW": target == data})
    ports = {} if index == 2 else {("9200/tcp", "5601/tcp")[index]: [{"HostIp": "127.0.0.1", "HostPort": ("9201", "5602")[index]}]}
    return {"id": f"{index + 1:064x}", "name": "/" + name, "image": module.IMAGES[name], "user": "1000:0", "privileged": False,
        "memory": (6, 2, 3)[index] * module.GIB, "restart": "no", "ports": ports, "mounts": mounts,
        "networks": {"soc-elk81920-published-net": {}}, "labels": {"com.docker.compose.project": "soc-elk81920", "com.docker.compose.service": name}, "running": False, "state": "exited"}


@pytest.fixture
def prepared(tmp_path, monkeypatch):
    monkeypatch.setattr(module, "ROOT", tmp_path / "repo")
    sources = {name: write_pin(module.ROOT / name, b"SYNTHETIC CONFIG")['sha256'] for name in module.SOURCE_FILES}
    private = {name: write_pin(tmp_path / "private" / name, b"SYNTHETIC PRIVATE PREPARATION; NEVER EXECUTED") for name in module.PRIVATE_FILES}
    states = {name: native(name, index) for index, name in enumerate(module.NAMES)}
    receipt = {"configuration_ok": True, "commands": [{"step": "native_logstash_config_test", "exit_code": 0}]}
    manifest = {"schema_version": 1, "scope": "EXPLICIT_ELK_STARTUP_PREPARATION_ONLY", "prepared_at_utc": NOW.isoformat(),
        "valid_until_utc": (NOW + timedelta(hours=1)).isoformat(), "source_pins": sources, "private_pins": private,
        "containers": {name: {"container_id": state["id"], "contract_sha256": module.digest(module.contract(state, name, state["id"]))} for name, state in states.items()},
        "native_logstash_config_receipt": write_pin(tmp_path / "private" / "native-test.json", json.dumps(receipt).encode())}
    directory = tmp_path / "receipts"
    directory.mkdir()
    config = {"schema_version": 1, "scope": module.SCOPE, "deadline_utc": (NOW + timedelta(seconds=90)).isoformat(),
        "docker_executable": write_pin(tmp_path / "docker.exe", b"SYNTHETIC EXECUTABLE; NEVER EXECUTED"),
        "compose_env_file": write_pin(tmp_path / "private" / "prepared.env", b"SYNTHETIC_ENV_FILE=1"),
        "preparation": write_pin(tmp_path / "private" / "preparation.json", json.dumps(manifest).encode()), "receipt_directory": str(directory)}
    selected = write_pin(tmp_path / "private" / "session.json", json.dumps(config).encode())
    return config, manifest, selected, states


class Clock:
    def __init__(self):
        self.now, self.tick, self.frozen = NOW, 0, False

    def sleep(self, seconds):
        self.tick += seconds
        if not self.frozen:
            self.now += timedelta(seconds=seconds)


class Runner:
    def __init__(self, states):
        self.states, self.calls, self.starts, self.stops = deepcopy(states), [], [], []
        self.du_failures = 0
        self.data_bytes = 0
        self.fail_stop = None
        self.on_start = None
        self.es_started_at = NOW.isoformat()
        self.es_health = "healthy"

    def __call__(self, command, **options):
        assert options["shell"] is False and options["stderr"] == module.subprocess.DEVNULL
        assert command[1:3] == ["--context", "desktop-linux"]
        args = command[3:]
        self.calls.append(args)
        by_id = {value["id"]: name for name, value in self.states.items()}
        if args[0] == "inspect":
            if args[2] == module.ES_START_INSPECT:
                body = json.dumps({"id": args[-1], "running": self.states[by_id[args[-1]]]["running"],
                    "started_at_utc": self.es_started_at() if callable(self.es_started_at) else self.es_started_at,
                    "health": self.es_health() if callable(self.es_health) else self.es_health}).encode()
            else:
                body = json.dumps(self.states[by_id[args[-1]]]).encode()
        elif args[0] == "start":
            name = by_id[args[1]]
            self.starts.append(name)
            self.states[name].update(running=True, state="running")
            if self.on_start:
                self.on_start(name)
            body = b"SYNTHETIC STARTED"
        elif args[0] == "stop":
            name = by_id[args[-1]]
            self.stops.append(name)
            if name == self.fail_stop:
                return SimpleNamespace(returncode=1, stdout=b"PRIVATE NATIVE ERROR")
            self.states[name].update(running=False, state="exited")
            body = b"SYNTHETIC STOPPED"
        elif args[0] == "exec":
            assert args[1:3] == ["--user", "1000:0"] and args[4:] == ["du", "-sb", "/usr/share/elasticsearch/data"]
            if self.du_failures:
                self.du_failures -= 1
                return SimpleNamespace(returncode=1, stdout=b"PRIVATE OBSERVATION ERROR")
            body = f"{self.data_bytes}\t/usr/share/elasticsearch/data\n".encode()
        else:
            assert args[0] == "compose" and args[-2:] == ["config", "--quiet"]
            assert "up" not in args and "pull" not in args
            body = b""
        return SimpleNamespace(returncode=0, stdout=body)


def session(prepared, **options):
    config, manifest, _, states = prepared
    runner, clock = Runner(states), Clock()
    kwargs = {"runner": runner, "clock": lambda: clock.now, "monotonic": lambda: clock.tick, "sleeper": clock.sleep,
        "resources": lambda: {"free_ram": 20 * module.GIB, "c_free": 40 * module.GIB, "i_free": 20 * module.GIB},
        "readiness": lambda *_args: True, "lease": nullcontext()}
    kwargs.update(options)
    return module.Session(config, manifest, **kwargs), runner, clock


def test_local_check_validates_pins_without_docker_tls_or_host_calls(prepared, monkeypatch, capsys):
    _, _, selected, _ = prepared
    monkeypatch.setattr(module.subprocess, "run", lambda *_a, **_k: pytest.fail("No process in local check"))
    monkeypatch.setattr(module, "load_config", lambda *_a, **_k: (prepared[0], prepared[1]))
    assert module.main(["check", "--config", selected["path"], "--expected-sha256", selected["sha256"]]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["docker_calls"] == 0 and output["runtime_verified"] is False
    assert "SYNTHETIC PRIVATE" not in json.dumps(output)


def test_actual_local_loader_requires_all_preparation_files_and_native_config_receipt(prepared):
    config, _, selected, _ = prepared
    loaded, _ = module.load_config(Path(selected["path"]), selected["sha256"], now=NOW)
    assert loaded == config
    Path(config["preparation"]["path"]).write_text("{}")
    with pytest.raises(module.SessionUnavailable, match="INPUT_PIN_CHANGED"):
        module.load_config(Path(selected["path"]), selected["sha256"], now=NOW)


def test_public_placeholder_example_is_blocked_without_any_native_call(monkeypatch, capsys):
    path = Path(__file__).resolve().parents[1] / "config/elk-session.example.json"
    monkeypatch.setattr(module.subprocess, "run", lambda *_a, **_k: pytest.fail("No process for placeholders"))
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_k: pytest.fail("No process for placeholders"))
    assert module.main(["check", "--config", str(path), "--expected-sha256", module.hashlib.sha256(path.read_bytes()).hexdigest()]) == 2
    assert json.loads(capsys.readouterr().out)["status"] == "BLOCKED"


def test_same_three_start_once_in_order_and_deadline_stops_reverse_without_deleting(prepared):
    owned, runner, _ = session(prepared)
    result = owned.run()
    assert runner.starts == list(module.NAMES) and runner.stops == list(module.STOP_ORDER)
    assert result["status"] == "STOPPED" and result["reason"] == "DEADLINE_REACHED"
    assert all(row["observed_stopped"] for row in result["stops"])
    assert not any(args[0] in {"run", "rm", "pull", "kill", "volume", "network"} for args in runner.calls)
    log = (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text()
    assert "PRIVATE" not in log and "password" not in log and "SYNTHETIC" not in log


def test_running_old_session_is_not_adopted_or_stopped(prepared):
    owned, runner, _ = session(prepared)
    runner.states[module.NAMES[0]].update(running=True, state="running")
    result = owned.run()
    assert result["status"] == "BLOCKED" and result["owned"] is False
    assert runner.starts == runner.stops == []


@pytest.mark.parametrize("field", ["image", "ports", "mounts", "network", "project"])
def test_changed_contract_aborts_before_any_control(prepared, field):
    owned, runner, _ = session(prepared)
    target = runner.states[module.NAMES[0]]
    if field == "image": target["image"] = "untrusted:latest"
    elif field == "ports": target["ports"]["9200/tcp"][0]["HostIp"] = "0.0.0.0"
    elif field == "mounts": target["mounts"][0]["RW"] = not target["mounts"][0]["RW"]
    elif field == "network": target["networks"]["unreviewed"] = {}
    else: target["labels"]["com.docker.compose.project"] = "old-stack"
    result = owned.run()
    assert result["status"] == "BLOCKED" and not result["owned"]
    assert runner.starts == runner.stops == []


def test_cold_connection_not_ready_then_success_is_bounded_and_supervised(prepared):
    attempts = []
    def ready(name, _deadline):
        attempts.append(name)
        if len(attempts) == 1:
            raise OSError("PRIVATE COLD CONNECTION")
        return True
    owned, runner, clock = session(prepared, readiness=ready)
    result = owned.run()
    assert result["status"] == "STOPPED" and attempts[:2] == [module.NAMES[0]] * 2
    assert runner.starts == list(module.NAMES) and clock.tick >= 90


@pytest.mark.parametrize("reason", ["STARTUP_AUTHORIZATION_REJECTED", "STARTUP_TLS_REJECTED", "VERSION_CHANGED", "LICENSE_PREPARATION_UNAVAILABLE"])
def test_auth_tls_version_license_rejection_is_immediate_and_never_starts_kibana(prepared, reason):
    def reject(*_args):
        raise module.SessionUnavailable(reason)
    owned, runner, _ = session(prepared, readiness=reject)
    result = owned.run()
    assert result["reason"] == reason and runner.starts == [module.NAMES[0]]
    assert runner.stops == [module.NAMES[0]]


def test_startup_resource_failure_stops_es_before_kibana_or_logstash(prepared):
    owned, runner, _ = session(prepared)
    owned.resources = lambda: {"free_ram": (4 if runner.starts else 20) * module.GIB, "c_free": 40 * module.GIB, "i_free": 20 * module.GIB}
    result = owned.run()
    assert result["reason"] == "RESOURCE_LIMIT" and runner.starts == [module.NAMES[0]]
    assert runner.stops == [module.NAMES[0]]


def test_three_failed_data_observations_stop_instead_of_assuming_zero(prepared):
    owned, runner, _ = session(prepared)
    runner.du_failures = 3
    result = owned.run()
    assert result["reason"] == "OBSERVATION_FAILED_THREE_TIMES" and runner.starts == [module.NAMES[0]]
    assert runner.stops == [module.NAMES[0]]
    rows = [json.loads(row) for row in (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text().splitlines()]
    errors = [row for row in rows if row["step"] == "OBSERVATION_UNAVAILABLE"]
    assert len(errors) == 3 and all(row["failure_code"] == "NATIVE_COMMAND_UNAVAILABLE" for row in errors)
    assert "PRIVATE OBSERVATION ERROR" not in json.dumps(rows)


def test_absolute_one_gib_is_not_growth_from_start(prepared):
    owned, runner, _ = session(prepared)
    runner.data_bytes = module.GIB + 1
    result = owned.run()
    assert result["reason"] == "ES_ABSOLUTE_ONE_GIB_LIMIT" and runner.starts == [module.NAMES[0]]


def test_exact_resource_and_data_boundaries_remain_observations_not_missing(prepared):
    owned, runner, _ = session(prepared, resources=lambda: {"free_ram": 16 * module.GIB, "c_free": 30 * module.GIB, "i_free": 15 * module.GIB})
    runner.data_bytes = module.GIB
    result = owned.run()
    assert result["reason"] == "DEADLINE_REACHED" and runner.starts == list(module.NAMES)


def test_monotonic_deadline_stops_even_when_wall_clock_does_not_advance(prepared):
    owned, runner, clock = session(prepared)
    clock.frozen = True
    result = owned.run()
    assert result["reason"] == "DEADLINE_REACHED" and runner.stops == list(module.STOP_ORDER)


def test_clock_rollback_is_not_used_to_extend_the_session(prepared):
    owned, runner, clock = session(prepared)
    def ready(name, _deadline):
        if name == module.NAMES[2]:
            clock.now -= timedelta(seconds=1)
        return True
    owned.readiness = ready
    result = owned.run()
    assert result["reason"] == "CLOCK_ROLLBACK" and runner.stops == list(module.STOP_ORDER)


def test_ctrl_c_and_receipt_failure_still_attempt_owned_cleanup(prepared, monkeypatch):
    owned, runner, _ = session(prepared)
    original = owned.emit
    def fail_receipt(step, **values):
        if step == "STARTED":
            raise OSError("PRIVATE RECEIPT FAILURE")
        return original(step, **values)
    monkeypatch.setattr(owned, "emit", fail_receipt)
    result = owned.run()
    assert result["reason"] == "SESSION_UNAVAILABLE" and runner.stops == [module.NAMES[0]]
    assert "PRIVATE" not in json.dumps(result)


def test_keyboard_interrupt_after_all_three_starts_preserves_stop_order(prepared):
    def interrupt(name, _deadline):
        if name == module.NAMES[2]:
            raise KeyboardInterrupt
        return True
    owned, runner, _ = session(prepared, readiness=interrupt)
    result = owned.run()
    assert result["reason"] == "INTERRUPTED" and runner.stops == list(module.STOP_ORDER)


def test_an_existing_lease_prevents_all_process_calls(prepared):
    class ExistingLease:
        def __enter__(self):
            raise module.SessionUnavailable("SESSION_ALREADY_OWNED")
        def __exit__(self, *_args):
            pass
    owned, runner, _ = session(prepared, lease=ExistingLease())
    with pytest.raises(module.SessionUnavailable, match="SESSION_ALREADY_OWNED"):
        owned.run()
    assert runner.calls == []


def test_mutex_identity_is_stable_for_same_ids_and_release_precedes_close(prepared):
    containers = prepared[1]["containers"]
    revised = deepcopy(containers)
    revised[module.NAMES[0]]["contract_sha256"] = "e" * 64
    lease = module.WindowsLease(containers)
    assert lease.name == module.WindowsLease(revised).name
    calls = []
    lease.handle = 7
    lease.kernel = SimpleNamespace(ReleaseMutex=lambda h: calls.append(("release", h)), CloseHandle=lambda h: calls.append(("close", h)))
    lease.__exit__()
    assert calls == [("release", 7), ("close", 7)] and lease.handle is None


def test_pin_change_before_start_prevents_all_docker_calls(prepared):
    owned, runner, _ = session(prepared)
    Path(prepared[0]["compose_env_file"]["path"]).write_bytes(b"CHANGED AFTER LOCAL VALIDATION")
    result = owned.run()
    assert result["reason"] == "INPUT_PIN_CHANGED" and result["owned"] is False
    assert runner.calls == []


def test_cold_start_readiness_is_bounded_at_120_seconds(prepared):
    prepared[0]["deadline_utc"] = (NOW + timedelta(minutes=5)).isoformat()
    owned, runner, clock = session(prepared, readiness=lambda *_args: False)
    result = owned.run()
    assert result["reason"] == "STARTUP_READINESS_UNAVAILABLE" and runner.starts == [module.NAMES[0]]
    assert clock.tick == 120 and runner.stops == [module.NAMES[0]]


def test_cold_kibana_can_finish_after_120_seconds_without_extending_session(prepared):
    prepared[0]["deadline_utc"] = (NOW + timedelta(minutes=5)).isoformat()
    owned, runner, clock = session(prepared)
    owned.readiness = lambda name, _deadline: name != module.NAMES[1] or clock.tick >= 210
    result = owned.run()
    assert result["reason"] == "DEADLINE_REACHED"
    assert runner.starts == list(module.NAMES) and clock.tick == 300


def test_cold_kibana_has_finite_240_second_limit_and_still_stops_owners(prepared):
    prepared[0]["deadline_utc"] = (NOW + timedelta(minutes=10)).isoformat()
    owned, runner, clock = session(prepared)
    owned.readiness = lambda name, _deadline: name != module.NAMES[1]
    result = owned.run()
    assert result["reason"] == "STARTUP_READINESS_UNAVAILABLE"
    assert clock.tick == 300  # ES barrier 60s, then Kibana at most 240s.
    assert runner.starts == list(module.NAMES[:2])
    assert runner.stops == list(reversed(module.NAMES[:2]))


def test_es_authentication_starts_only_after_sixty_seconds_and_same_healthy_lifetime(prepared):
    owned, runner, clock = session(prepared)
    calls = []
    owned.readiness = lambda name, _deadline: calls.append((name, clock.tick)) or True
    result = owned.run()
    assert result["reason"] == "DEADLINE_REACHED"
    assert calls[0] == (module.NAMES[0], 60) and all(tick >= 60 for _name, tick in calls)
    assert runner.starts == list(module.NAMES)
    assert "started_at_utc" not in module.contract(native(module.NAMES[0], 0), module.NAMES[0], f"{1:064x}")
    events = [json.loads(row) for row in (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text().splitlines()]
    barrier = next(row for row in events if row["step"] == "ES_START_BARRIER_READY")
    assert barrier["elapsed_seconds"] == 60 and barrier["scope"] == "CANONICAL_TLS_401_CHECK_NOT_AUTHENTICATED_READINESS"


def test_es_health_starting_after_sixty_seconds_still_prevents_authentication(prepared):
    owned, runner, clock = session(prepared)
    calls = []
    runner.es_health = lambda: "starting" if clock.tick < 70 else "healthy"
    owned.readiness = lambda name, _deadline: calls.append((name, clock.tick)) or True
    result = owned.run()
    assert result["reason"] == "DEADLINE_REACHED" and calls[0] == (module.NAMES[0], 70)


def test_es_started_at_change_during_barrier_stops_without_authentication(prepared):
    owned, runner, clock = session(prepared)
    calls = []
    runner.es_started_at = lambda: (NOW + timedelta(seconds=1 if clock.tick else 0)).isoformat()
    owned.readiness = lambda *_args: calls.append(True) or True
    result = owned.run()
    assert result["reason"] == "ES_START_LIFETIME_CHANGED" and calls == []
    assert runner.starts == [module.NAMES[0]] and runner.stops == [module.NAMES[0]]


def test_resource_limit_during_barrier_stops_before_first_authenticated_call(prepared):
    owned, runner, clock = session(prepared)
    calls = []
    owned.resources = lambda: {"free_ram": (4 if clock.tick >= 30 else 20) * module.GIB, "c_free": 40 * module.GIB, "i_free": 20 * module.GIB}
    owned.readiness = lambda *_args: calls.append(True) or True
    result = owned.run()
    assert result["reason"] == "RESOURCE_LIMIT" and clock.tick == 30 and calls == []
    assert runner.starts == [module.NAMES[0]]


def test_session_deadline_during_barrier_does_not_authenticate_or_extend_it(prepared):
    prepared[0]["deadline_utc"] = (NOW + timedelta(seconds=30)).isoformat()
    owned, runner, clock = session(prepared)
    calls = []
    owned.readiness = lambda *_args: calls.append(True) or True
    result = owned.run()
    assert result["reason"] == "STARTUP_READINESS_UNAVAILABLE" and clock.tick == 30 and calls == []
    assert runner.starts == [module.NAMES[0]] and runner.stops == [module.NAMES[0]]


def test_missing_es_health_never_becomes_healthy_or_authenticated(prepared):
    prepared[0]["deadline_utc"] = (NOW + timedelta(minutes=5)).isoformat()
    owned, runner, clock = session(prepared)
    calls = []
    runner.es_health = None
    owned.readiness = lambda *_args: calls.append(True) or True
    result = owned.run()
    assert result["reason"] == "STARTUP_READINESS_UNAVAILABLE" and clock.tick == 120 and calls == []


def test_input_change_during_start_aborts_before_further_startup(prepared):
    owned, runner, _ = session(prepared)
    runner.on_start = lambda _name: Path(prepared[0]["compose_env_file"]["path"]).write_bytes(b"CHANGED")
    result = owned.run()
    assert result["reason"] == "INPUT_PIN_CHANGED" and runner.starts == [module.NAMES[0]]


def test_failed_stop_remains_unverified_and_is_not_automatically_retried(prepared):
    owned, runner, _ = session(prepared)
    runner.fail_stop = module.NAMES[1]
    result = owned.run()
    assert result["status"] == "BLOCKED" and runner.stops == list(module.STOP_ORDER)
    assert result["stops"][1]["observed_stopped"] is False
    assert result["stops"][1]["failure_code"] == "STOP_OR_POSTCHECK_UNAVAILABLE"


@pytest.mark.parametrize("failure,expected", [(urllib.error.URLError(ConnectionRefusedError()), OSError),
    (urllib.error.URLError(ssl.SSLCertVerificationError()), module.SessionUnavailable),
    (ssl.SSLError(), module.SessionUnavailable),
    (urllib.error.HTTPError("https://localhost", 401, "PRIVATE", {}, io.BytesIO()), module.SessionUnavailable),
    (urllib.error.HTTPError("https://localhost", 403, "PRIVATE", {}, io.BytesIO()), module.SessionUnavailable),
    (urllib.error.HTTPError("https://localhost", 502, "PRIVATE", {}, io.BytesIO()), OSError),
    (urllib.error.HTTPError("https://localhost", 503, "PRIVATE", {}, io.BytesIO()), OSError)])
def test_tls_transport_distinguishes_transient_connection_from_auth_and_certificate_failure(failure, expected):
    class Opener:
        def open(self, *_args, **_kwargs):
            raise failure
    readiness = object.__new__(module.StartupReadiness)
    readiness.targets = {module.NAMES[0]: ("https://localhost:9201", "Basic SYNTHETIC", Opener())}
    with pytest.raises(expected) as captured:
        readiness._get(module.NAMES[0], "/")
    assert "PRIVATE" not in str(captured.value)


@pytest.mark.parametrize("tls_error", [ssl.SSLEOFError, ssl.SSLZeroReturnError])
@pytest.mark.parametrize("wrapped", [False, True])
def test_only_typed_tls_connection_ending_can_be_preparation_pending(tls_error, wrapped):
    actual = tls_error("SYNTHETIC_PRIVATE_MESSAGE")
    failure = urllib.error.URLError(actual) if wrapped else actual
    class Opener:
        def open(self, *_args, **_kwargs):
            raise failure
    readiness = object.__new__(module.StartupReadiness)
    readiness.targets = {module.NAMES[0]: ("https://localhost:9201", "Basic SYNTHETIC", Opener())}
    with pytest.raises(module.StartupPending) as captured:
        readiness._get(module.NAMES[0], "/")
    assert captured.value.code == "STARTUP_TLS_CONNECTION_ENDED"
    assert captured.value.exception_class == tls_error.__name__
    assert "SYNTHETIC_PRIVATE_MESSAGE" not in str(captured.value)


@pytest.mark.parametrize("tls_error", [ssl.SSLEOFError, ssl.SSLZeroReturnError])
def test_typed_tls_pending_is_logged_without_raw_details_and_then_can_be_ready(prepared, tls_error):
    attempts = []
    def readiness(name, _deadline):
        attempts.append(name)
        if len(attempts) == 1:
            module.tls_outcome(tls_error("SYNTHETIC_PRIVATE_MESSAGE"))
        return True
    owned, runner, _ = session(prepared, readiness=readiness)
    result = owned.run()
    assert runner.starts == list(module.NAMES) and result["reason"] == "DEADLINE_REACHED"
    raw = (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text()
    pending = [json.loads(row) for row in raw.splitlines() if json.loads(row)["step"] == "STARTUP_PENDING"]
    assert len(pending) == 1 and pending[0]["failure_code"] == "STARTUP_TLS_CONNECTION_ENDED"
    assert pending[0]["exception_class"] == tls_error.__name__ and "SYNTHETIC_PRIVATE_MESSAGE" not in raw


def test_certificate_rejection_records_only_fixed_class_and_still_stops_immediately(prepared):
    def reject(*_args):
        module.tls_outcome(ssl.SSLCertVerificationError("SYNTHETIC_PRIVATE_CERTIFICATE_DETAIL"))
    owned, runner, _ = session(prepared, readiness=reject)
    result = owned.run()
    assert result["reason"] == "STARTUP_TLS_REJECTED" and runner.starts == [module.NAMES[0]]
    raw = (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text()
    rejected = [json.loads(row) for row in raw.splitlines() if json.loads(row)["step"] == "STARTUP_REJECTED"]
    assert len(rejected) == 1 and rejected[0]["exception_class"] == "SSLCertVerificationError"
    assert "SYNTHETIC_PRIVATE_CERTIFICATE_DETAIL" not in raw


def test_diagnostic_fields_cannot_reflect_an_arbitrary_code_or_class():
    for constructor in (module.StartupPending, module.StartupRejected):
        with pytest.raises(module.SessionUnavailable, match="STARTUP_DIAGNOSTIC_INVALID") as captured:
            constructor("SYNTHETIC_PRIVATE_CODE", "SYNTHETIC_PRIVATE_CLASS")
        assert "SYNTHETIC_PRIVATE" not in str(captured.value)


def test_readiness_uses_separate_explicit_basic_credentials_without_api_key_fallback(prepared, monkeypatch):
    private = deepcopy(prepared[1]["private_pins"])
    for key, username in (("es_readiness_credentials", "synthetic_es_observer"), ("kibana_readiness_credentials", "synthetic_kibana_viewer")):
        private[key] = write_pin(Path(private[key]["path"]), json.dumps({"username": username, "password": "synthetic-local-fixture"}).encode())

    class Context:
        def __init__(self, *_args):
            self.check_hostname = None
        def load_verify_locations(self, **_kwargs):
            assert self.check_hostname is True and self.verify_mode == module.ssl.CERT_REQUIRED

    monkeypatch.setattr(module.ssl, "SSLContext", Context)
    monkeypatch.setattr(module.urllib.request, "build_opener", lambda *_args: SimpleNamespace(open=lambda *_a, **_k: pytest.fail("No network in credential preparation")))
    readiness = module.StartupReadiness(private)
    for name, username in ((module.NAMES[0], "synthetic_es_observer"), (module.NAMES[1], "synthetic_kibana_viewer")):
        header = readiness.targets[name][1]
        assert header.startswith("Basic ")
        assert module.base64.b64decode(header[6:]).decode() == username + ":synthetic-local-fixture"
    legacy = deepcopy(private)
    legacy["kibana_status_api_key"] = legacy.pop("kibana_readiness_credentials")
    with pytest.raises(module.SessionUnavailable, match="READINESS_CREDENTIALS_REQUIRED"):
        module.StartupReadiness(legacy)


def test_duplicate_receipt_does_not_overwrite_or_control_another_session(prepared):
    owned, runner, _ = session(prepared)
    path = Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl"
    path.write_bytes(b"KEEP OLD FAILURE")
    with pytest.raises(FileExistsError):
        owned.run()
    assert path.read_bytes() == b"KEEP OLD FAILURE" and runner.calls == []


def test_stop_signal_after_start_stops_same_three_in_reverse_and_records_reason(prepared, tmp_path):
    signal = tmp_path / "operator.stop"
    owned, runner, _ = session(prepared, stop_file=signal)
    runner.on_start = lambda name: signal.write_text("stop") if name == module.NAMES[-1] else None
    result = owned.run()
    assert result["reason"] == "STOP_REQUESTED" and result["status"] == "STOPPED"
    assert runner.starts == list(module.NAMES) and runner.stops == list(module.STOP_ORDER)
    assert signal.read_text() == "stop"
    rows = [json.loads(line) for line in (Path(prepared[0]["receipt_directory"]) / "session-events.private.jsonl").read_text().splitlines()]
    assert rows[-1]["step"] == "ENDED" and rows[-1]["reason"] == "STOP_REQUESTED"


def test_stop_during_es_warmup_does_not_start_other_services(prepared, tmp_path):
    signal = tmp_path / "operator.stop"
    owned, runner, _ = session(prepared, stop_file=signal)
    runner.on_start = lambda _name: signal.write_text("stop")
    result = owned.run()
    assert result["reason"] == "STOP_REQUESTED"
    assert runner.starts == [module.NAMES[0]] and runner.stops == [module.NAMES[0]]
    assert all(row["observed_stopped"] for row in result["stops"])


@pytest.mark.parametrize("kind", ["relative", "existing", "missing_parent"])
def test_stop_path_rejected_before_native_calls(prepared, tmp_path, kind):
    signal = tmp_path / "operator.stop"
    if kind == "existing":
        signal.write_text("keep")
    elif kind == "relative":
        signal = Path("operator.stop")
    else:
        signal = tmp_path / "absent-parent" / "operator.stop"
    with pytest.raises(module.SessionUnavailable, match="STOP_SIGNAL_PATH_INVALID"):
        session(prepared, stop_file=signal)
