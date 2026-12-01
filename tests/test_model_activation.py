"""SYNTHETIC locked activation boundaries, never native/model proof."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from analyzer.ai.providers import activation as module
from analyzer.ai.providers.ollama_provider import OllamaProvider


class FakeProcess:
    def __init__(self, pid=1234):
        self.pid, self.code, self.signals = pid, None, []

    def poll(self):
        return self.code

    def terminate(self):
        self.signals.append("terminate")
        self.code = 1

    def kill(self):
        self.signals.append("kill")
        self.code = -9

    def wait(self, timeout):
        return self.code


def test_unapproved_lock_blocks_before_any_file_native_or_http_io(monkeypatch):
    monkeypatch.setattr(module, "APPROVED_LOCK_SHA256", None)
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Approval must be checked before I/O")
    monkeypatch.setattr(module, "_safe_stat", forbidden)
    monkeypatch.setattr(module, "_native_owner", forbidden)
    monkeypatch.setattr(OllamaProvider, "_request_json", forbidden)
    with pytest.raises(module.RuntimeActivationUnavailable, match="APPROVED_MODEL_LOCK_NOT_PINNED"):
        module.activate_locked_provider(module.MODEL)


@pytest.fixture
def factory(monkeypatch, tmp_path):
    """Fake I/O descriptors and server: no large model files or native calls."""
    root = tmp_path / "repository"
    cache = tmp_path / "explicit-models"
    adr_relative = "docs/02-architecture/ADR-019-LOCAL-MODEL-RUNTIME.md"
    adr_raw = b"# ADR-019\nStatus: **APPROVED**\n"
    lock = {"schema_version": 1, "status": "APPROVED",
            "adr": {"id": "ADR-019", "path": adr_relative, "sha256": hashlib.sha256(adr_raw).hexdigest()},
            "runtime": {"version": module.VERSION, "executable_sha256": module.EXE_SHA256},
            "model": {"name": module.MODEL, "manifest_sha256": module.MANIFEST_SHA256,
                      "manifest_bytes": 858, "config": module.CONFIG, "layers": module.LAYERS}}
    manifest = {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "config": module.CONFIG, "layers": module.LAYERS}
    native = {"pid": 1234, "name": "ollama.exe", "path": str(tmp_path / "ollama.exe"),
              "start_utc": "2026-11-26T04:00:00.0000000Z", "binding": "127.0.0.1:11434"}
    state = {"lock": lock, "manifest": manifest, "native": native, "version": module.VERSION,
             "digest": module.MANIFEST_SHA256, "remote": False, "changed_file": False,
             "reads": [], "http": [], "native_calls": 0}
    lock_path = root / "docs/ai/approved-model-runtime-lock.json"
    monkeypatch.setattr(module, "REPO_ROOT", root)
    monkeypatch.setattr(module, "LOCK_PATH", lock_path)
    monkeypatch.setattr(module, "APPROVED_LOCK_SHA256", "f" * 64)
    monkeypatch.setenv("AEGIS_MODEL_CACHE_ROOT", str(cache))
    monkeypatch.setattr(module, "_canonical_cache", lambda value: Path(value))
    session = module.OwnedServerSession(module._ISSUER, FakeProcess(), cache, Path(native["path"]))
    monkeypatch.setattr(module, "_OWNED_SERVER", session)
    state["session"] = session
    def info(_path):
        return SimpleNamespace(st_dev=1, st_ino=2, st_mode=0o100600, st_nlink=1,
                               st_size=100, st_mtime_ns=4, st_ctime_ns=6 if state["changed_file"] else 5)
    monkeypatch.setattr(module, "_safe_stat", info)
    def read(path, size, sha, *, retain=False):
        state["reads"].append((path, size, sha))
        if path == lock_path:
            raw = json.dumps(state["lock"]).encode()
        elif path == root / adr_relative:
            raw = adr_raw
        elif path.name == "7b-instruct-q4_K_M":
            raw = json.dumps(state["manifest"]).encode()
        elif sha == module.CONFIG["digest"][7:]:
            raw = b'{"model_family":"qwen2"}'
        else:
            raw = b""
        return raw, module._identity(info(path))
    monkeypatch.setattr(module, "_read_pinned", read)
    def owner():
        state["native_calls"] += 1
        return state["native"].copy()
    monkeypatch.setattr(module, "_native_owner", owner)
    def http(_provider, path, **kwargs):
        state["http"].append(path)
        assert path != "/api/generate", "Activation must never infer"
        if path == "/api/version":
            return {"version": state["version"]}
        row = {"name": module.MODEL, "digest": state["digest"]}
        if state["remote"]:
            row["remote_host"] = "cloud.invalid"
        return {"models": [row]}
    monkeypatch.setattr(OllamaProvider, "_request_json", http)
    return state


def test_factory_hashes_exact_model_inventory_once_and_rechecks_cheaply(factory):
    provider = module.activate_locked_provider(module.MODEL)
    assert provider.runtime_identity is not None
    blob_reads = [row for row in factory["reads"] if row[0].parent.name == "blobs"]
    assert len(blob_reads) == 5
    assert sorted(row[1] for row in blob_reads) == [68, 487, 1482, 11343, 4683073952]
    reads_before = len(factory["reads"])
    proof = provider.verified_identity_metadata()
    second = provider.verified_identity_metadata()
    assert len(factory["reads"]) == reads_before  # No repeated 4.7GB hashes.
    assert proof["proof_sha256"] == second["proof_sha256"] == provider.runtime_identity.proof_sha256
    assert proof["model_name"] == "qwen2.5:7b-instruct-q4_K_M"
    assert proof["server_version"] == "0.33.3" and proof["adr_id"] == "ADR-019"
    assert "path" not in json.dumps(proof)
    assert "/api/generate" not in factory["http"]
    assert proof["cache_launch_binding"] == "OWNED_SERVER_EXPLICIT_OLLAMA_MODELS"


@pytest.mark.parametrize("change", ["status", "adr", "runtime", "model", "layers", "manifest", "version", "digest", "remote"])
def test_factory_rejects_wrong_authority_artifacts_or_remote_identity(factory, change):
    if change == "status":
        factory["lock"]["status"] = "PROPOSED"
    elif change == "adr":
        factory["lock"]["adr"]["id"] = "ADR-018"
    elif change == "runtime":
        factory["lock"]["runtime"] = {"version": "0.5.13", "executable_sha256": module.EXE_SHA256}
    elif change == "model":
        factory["lock"]["model"] = {**factory["lock"]["model"], "name": "qwen3.5:9b"}
    elif change == "layers":
        factory["lock"]["model"] = {**factory["lock"]["model"], "layers": []}
    elif change == "manifest":
        factory["manifest"] = {**factory["manifest"], "remote_host": "cloud.invalid"}
    else:
        factory[change] = "0" * 64 if change == "digest" else True if change == "remote" else "0.5.13"
    with pytest.raises(module.RuntimeActivationUnavailable):
        module.activate_locked_provider(module.MODEL)


def test_explicit_cache_root_and_model_are_required(factory, monkeypatch):
    with pytest.raises(module.RuntimeActivationUnavailable, match="APPROVED_MODEL_REQUIRED"):
        module.activate_locked_provider("qwen3.5:9b")
    monkeypatch.delenv("AEGIS_MODEL_CACHE_ROOT")
    with pytest.raises(module.RuntimeActivationUnavailable, match="EXPLICIT_MODEL_CACHE_ROOT_REQUIRED"):
        module.activate_locked_provider(module.MODEL)


@pytest.mark.parametrize("change", ["pid", "start_utc", "path", "version", "digest", "changed_file"])
def test_recheck_refuses_epoch_or_file_drift_without_generating(factory, change):
    provider = module.activate_locked_provider(module.MODEL)
    if change in ("pid", "start_utc", "path"):
        factory["native"][change] = 4321 if change == "pid" else "changed"
    else:
        factory[change] = True if change == "changed_file" else "changed"
    with pytest.raises(module.RuntimeActivationUnavailable):
        provider.verified_identity_metadata()
    assert "/api/generate" not in factory["http"]


def test_request_boolean_or_foreign_identity_cannot_authorize(factory):
    provider = OllamaProvider(model=module.MODEL)
    for supplied in (True, {"model_identity_verified": True}, module.RuntimeIdentity(object(), (), {}, "f" * 64)):
        provider._runtime_identity = supplied
        with pytest.raises(module.RuntimeActivationUnavailable, match="MODEL_RUNTIME_ACTIVATION_REQUIRED"):
            provider.verified_identity_metadata()


def test_streaming_pinned_read_keeps_exact_bytes_and_detects_bad_digest(tmp_path):
    path = tmp_path / "fixture.bin"
    raw = b"SYNTHETIC" * 20000
    path.write_bytes(raw)
    body, identity = module._read_pinned(path, len(raw), hashlib.sha256(raw).hexdigest())
    assert body == b"" and identity[4] == len(raw)
    with pytest.raises(module.RuntimeActivationUnavailable):
        module._read_pinned(path, len(raw), "0" * 64)
    with pytest.raises(module.RuntimeActivationUnavailable):
        module._read_pinned(path, len(raw) - 1, hashlib.sha256(raw).hexdigest())


def test_windows_executable_stat_projection_keeps_type_and_full_per_api_identity(monkeypatch):
    monkeypatch.setattr(os, "name", "nt")
    fields = {"st_dev": 1, "st_ino": 2, "st_nlink": 1, "st_size": 37, "st_mtime_ns": 4}
    named = SimpleNamespace(**fields, st_mode=0o100777, st_ctime_ns=5)
    opened = SimpleNamespace(**fields, st_mode=0o100666, st_ctime_ns=6)
    directory = SimpleNamespace(**fields, st_mode=0o040777, st_ctime_ns=6)
    assert module._cross_identity(named) == module._cross_identity(opened)
    assert module._cross_identity(named) != module._cross_identity(directory)
    assert module._identity(named) != module._identity(opened)


def test_native_owner_no_longer_starts_powershell_or_retries_failure(monkeypatch):
    # Synthetic API methods only. Never load DLLs or query the local host.
    monkeypatch.setattr(os, "name", "nt")
    calls = []
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Native observation must not launch a process")
    class FailedAPI:
        def listeners(self):
            calls.append("listeners")
            raise module.RuntimeActivationUnavailable("NATIVE_TABLE_CHANGED")
    monkeypatch.setattr(module.subprocess, "run", forbidden)
    monkeypatch.setattr(module.subprocess, "Popen", forbidden)
    monkeypatch.setattr(module, "_Win32OwnerAPI", FailedAPI)
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_TABLE_CHANGED") as caught:
        module._native_owner()
    assert calls == ["listeners"]
    failure = module.activation_failure_metadata(caught.value)
    assert failure["stage"] == "NATIVE_OWNER"
    assert failure["observations"]["native_stage"] == "TCP_BEFORE"
    assert failure["observations"]["automatic_retries"] == 0


def test_start_requires_approval_before_popen_or_log_creation(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "APPROVED_LOCK_SHA256", None)
    def forbidden(*_args, **_kwargs):
        raise AssertionError("Unapproved startup must not spawn")
    monkeypatch.setattr(module.subprocess, "Popen", forbidden)
    with pytest.raises(module.RuntimeActivationUnavailable, match="APPROVED_MODEL_LOCK_NOT_PINNED"):
        module.start_locked_server(executable=tmp_path / "ollama.exe", cache_root=tmp_path,
                                   stdout_path=tmp_path / "out", stderr_path=tmp_path / "err")
    assert not (tmp_path / "out").exists()


def test_start_binds_exact_child_environment_and_owned_handle(factory, monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_OWNED_SERVER", None)
    monkeypatch.setattr(module.os, "name", "nt")
    commands = []
    process = FakeProcess()
    def popen(argv, **kwargs):
        commands.append((argv, kwargs))
        return process
    monkeypatch.setattr(module.subprocess, "Popen", popen)
    executable = tmp_path / "ollama.exe"
    cache = tmp_path / "models"
    session = module.start_locked_server(executable=executable, cache_root=cache,
        stdout_path=tmp_path / "stdout.private", stderr_path=tmp_path / "stderr.private")
    assert session.process is process and session.cache_root == cache
    assert commands[0][0] == [str(executable), "serve"]
    env = commands[0][1]["env"]
    assert env["OLLAMA_MODELS"] == str(cache)
    assert env["OLLAMA_HOST"] == "127.0.0.1:11434"
    assert env["OLLAMA_NO_CLOUD"] == env["OLLAMA_NOPRUNE"] == env["OLLAMA_NUM_PARALLEL"] == "1"
    assert env["OLLAMA_KEEP_ALIVE"] == "0"
    assert all(row[0].parent.name != "blobs" for row in factory["reads"])
    monkeypatch.setattr(module, "_owned_child_processes", lambda s: ([], 10))
    monkeypatch.setattr(module, "_stop_owned_children", lambda children, pid, created: [])
    result = module.stop_owned_server()
    assert result == {"server_pid": 1234, "exit_code": 1, "cache_preserved": True,
                      "owned_children_stopped": [], "remaining_owned_children": 0}
    assert process.signals == ["terminate"] and module._OWNED_SERVER is None


@pytest.mark.parametrize("condition", ["foreign", "exited", "different-cache", "different-pid"])
def test_foreign_or_unbound_server_cannot_activate(factory, monkeypatch, condition, tmp_path):
    if condition == "foreign":
        monkeypatch.setattr(module, "_OWNED_SERVER", None)
    elif condition == "exited":
        factory["session"].process.code = 0
    elif condition == "different-cache":
        monkeypatch.setenv("AEGIS_MODEL_CACHE_ROOT", str(tmp_path / "other"))
    else:
        factory["native"]["pid"] = 7777
    with pytest.raises(module.RuntimeActivationUnavailable):
        module.activate_locked_provider(module.MODEL)


def test_stopping_foreign_session_never_terminates_any_process(factory, monkeypatch):
    process = FakeProcess()
    monkeypatch.setattr(module, "_OWNED_SERVER", module.OwnedServerSession(object(), process, Path("x"), Path("y")))
    with pytest.raises(module.RuntimeActivationUnavailable):
        module.stop_owned_server()
    assert process.signals == []


@pytest.mark.parametrize("change,stage,reason", [
    ("changed_file", "FILES_BEFORE", "ACTIVATED_SOURCE_IDENTITY_CHANGED"),
    ("pid", "OWNER_BEFORE", "ACTIVATED_SERVER_OWNER_CHANGED"),
    ("start_utc", "OWNER_BEFORE", "ACTIVATED_SERVER_OWNER_CHANGED"),
    ("path", "OWNER_BEFORE", "ACTIVATED_SERVER_OWNER_CHANGED"),
    ("version", "HTTP_VERSION", "HTTP_VERSION_RESPONSE_INVALID"),
    ("digest", "HTTP_TAGS", "HTTP_MODEL_IDENTITY_CHANGED"),
    ("endpoint", "AUTHORITY", "RUNTIME_ENDPOINT_CHANGED"),
    ("exited", "OWNED_SESSION", "OWNED_MODEL_SERVER_REQUIRED"),
])
def test_recheck_reports_exact_failed_check_and_stops_without_retry(factory, change, stage, reason):
    provider = module.activate_locked_provider(module.MODEL)
    if change in {"pid", "start_utc", "path"}:
        factory["native"][change] = 4321 if change == "pid" else "changed"
    elif change == "endpoint":
        provider.endpoint = "http://foreign.invalid:11434"
    elif change == "exited":
        factory["session"].process.code = 1
    else:
        factory[change] = True if change == "changed_file" else "changed"
    before = factory["native_calls"]
    with pytest.raises(module.RuntimeActivationUnavailable) as caught:
        provider.verified_identity_metadata()
    failure = module.activation_failure_metadata(caught.value)
    assert failure["stage"] == stage and failure["reason_code"] == reason
    assert stage not in failure["checks_completed"]
    assert factory["native_calls"] - before <= 1
    assert failure["observations"]["automatic_retries"] == 0
    assert "/api/generate" not in factory["http"]
    assert "foreign.invalid" not in json.dumps(failure)


@pytest.mark.parametrize("change,stage", [
    ("owner", "OWNER_AFTER"), ("file", "FILES_AFTER"), ("session", "OWNED_SESSION_AFTER")])
def test_recheck_catches_drift_after_identity_http_reads(factory, monkeypatch, change, stage):
    provider = module.activate_locked_provider(module.MODEL)
    original = OllamaProvider._request_json
    def http(current, path, **kwargs):
        result = original(current, path, **kwargs)
        if path == "/api/tags":
            if change == "owner":
                factory["native"]["start_utc"] = "2026-11-26T04:01:00.0000000Z"
            elif change == "file":
                factory["changed_file"] = True
            else:
                factory["session"].process.code = 1
        return result
    monkeypatch.setattr(OllamaProvider, "_request_json", http)
    with pytest.raises(module.RuntimeActivationUnavailable) as caught:
        provider.verified_identity_metadata()
    assert module.activation_failure_metadata(caught.value)["stage"] == stage
    assert "/api/generate" not in factory["http"]


def test_recheck_transport_failure_has_separate_category_and_no_native_second_chance(factory, monkeypatch):
    provider = module.activate_locked_provider(module.MODEL)
    before = factory["native_calls"]
    def failed(*_args, **_kwargs):
        raise OSError("PRIVATE_OS_SOURCE_PATH")
    monkeypatch.setattr(OllamaProvider, "_request_json", failed)
    with pytest.raises(module.RuntimeActivationUnavailable) as caught:
        provider.verified_identity_metadata()
    failure = module.activation_failure_metadata(caught.value)
    assert failure["stage"] == "HTTP_VERSION"
    assert failure["reason_code"] == "HTTP_VERSION_REQUEST_FAILED"
    assert factory["native_calls"] == before + 1
    assert "PRIVATE_OS_SOURCE_PATH" not in str(caught.value) + json.dumps(failure)


def test_recheck_success_is_fresh_and_preserves_same_epoch_and_cache_proof(factory):
    provider = module.activate_locked_provider(module.MODEL)
    before = factory["native_calls"]
    first, second = provider.verified_identity_metadata(), provider.verified_identity_metadata()
    assert factory["native_calls"] == before + 4
    assert first["proof_sha256"] == second["proof_sha256"]
    assert first["cache_launch_binding"] == "OWNED_SERVER_EXPLICIT_OLLAMA_MODELS"
    observation = second["verification_observation"]
    assert observation["checks_completed"] == ["AUTHORITY", "OWNED_SESSION", "FILES_BEFORE", "OWNER_BEFORE",
        "HTTP_VERSION", "HTTP_TAGS", "OWNER_AFTER", "OWNED_SESSION_AFTER", "FILES_AFTER"]
    assert observation["owner_observations_completed"] == 2 and observation["automatic_retries"] == 0
    assert observation["files_checked"] == 2 * len(provider.runtime_identity._files)


def test_activation_failure_metadata_cannot_reflect_private_or_unrecognized_fields():
    error = module.RuntimeActivationUnavailable("PRIVATE error C:/private/source", stage="PRIVATE_STAGE")
    error.failure_metadata.update(stage="http://private.invalid", reason_code="PRIVATE_REASON",
        checks_completed=["AUTHORITY", "PRIVATE_STEP"],
        observations={"native_stage": "PRIVATE_STAGE", "path": "C:/private/source", "automatic_retries": 100})
    safe = module.activation_failure_metadata(error)
    assert safe == {"stage": "UNSPECIFIED", "reason_code": "UNCLASSIFIED_RUNTIME_FAILURE",
        "checks_completed": ["AUTHORITY"],
        "observations": {"owner_method": module.OWNER_METHOD, "automatic_retries": 0}}
    assert module.activation_failure_metadata(ValueError("PRIVATE_VALUE")) is None


def _tcp_bytes(family, rows):
    row_type, table_type = (module._Tcp4Row, module._Tcp4Table) if family == 2 else (module._Tcp6Row, module._Tcp6Table)
    offset = table_type.rows.offset
    result = bytearray(offset + len(rows) * ctypes.sizeof(row_type))
    ctypes.c_uint32.from_buffer(result).value = len(rows)
    for index, values in enumerate(rows):
        row = row_type.from_buffer(result, offset + index * ctypes.sizeof(row_type))
        row.state, row.pid = values.get("state", 2), values.get("pid", 1234)
        row.port = int.from_bytes(values.get("port", 11434).to_bytes(2, "big"), "little") | (values.get("upper_word", 0) << 16)
        if family == 2:
            row.address = int.from_bytes(values.get("address", b"\x7f\0\0\x01"), "little")
        else:
            row.address[:] = values.get("address", bytes(15) + b"\x01")
    return bytes(result)


def test_native_table_decoder_uses_fixed_windows_layout_and_preserves_ipv6_competitors():
    assert ctypes.sizeof(module._Tcp4Row) == 24 and ctypes.sizeof(module._Tcp6Row) == 56
    assert module._Tcp4Table.rows.offset == module._Tcp6Table.rows.offset == 4
    ipv4 = module._decode_tcp_table(_tcp_bytes(2, [{}]), 2)
    assert ipv4 == [(2, b"\x7f\0\0\x01", 11434, 1234)]
    ipv6 = module._decode_tcp_table(_tcp_bytes(23, [{}]), 23)
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_LISTENER_BINDING_INVALID"):
        module._listener_pid(tuple(ipv4 + ipv6))
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_TABLE_FORMAT_INVALID"):
        module._decode_tcp_table(_tcp_bytes(2, [{}])[:-1], 2)
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_TABLE_FORMAT_INVALID"):
        module._decode_tcp_table(_tcp_bytes(2, [{"state": 6}]), 2)


def test_native_port_identity_uses_documented_low_sixteen_bits_not_unused_dword_bits():
    raw = _tcp_bytes(2, [{"port": 80, "upper_word": 0xffff}, {"upper_word": 0xabcd}])
    rows = module._decode_tcp_table(raw, 2)
    assert rows == [(2, b"\x7f\0\0\x01", 11434, 1234)]
    assert module._listener_pid(tuple(rows)) == 1234
    competing = module._decode_tcp_table(_tcp_bytes(23, [{"upper_word": 0xffff}]), 23)
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_LISTENER_BINDING_INVALID"):
        module._listener_pid(tuple(rows + competing))


@pytest.mark.parametrize("rows,reason", [
    ((), "NATIVE_LISTENER_COUNT_INVALID"),
    (((2, b"\0\0\0\0", 11434, 1234),), "NATIVE_LISTENER_BINDING_INVALID"),
    (((2, b"\x7f\0\0\x01", 11434, 0),), "NATIVE_LISTENER_OWNER_INVALID"),
    (((2, b"\x7f\0\0\x01", 11434, 1234), (2, b"\x7f\0\0\x01", 11434, 4321)), "NATIVE_LISTENER_OWNER_INVALID"),
])
def test_native_listener_snapshot_never_accepts_missing_wildcard_or_multiple_owners(rows, reason):
    with pytest.raises(module.RuntimeActivationUnavailable, match=reason):
        module._listener_pid(rows)


def test_tcp_table_growth_fails_without_retry_or_partial_family_acceptance():
    api = object.__new__(module._Win32OwnerAPI)
    calls = []
    def get_table(buffer, size, _ordered, family, table_class, reserved):
        calls.append((family, table_class, reserved, buffer is None))
        target = ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))
        target[0] = 100
        return 122
    api.get_table = get_table
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_TABLE_CHANGED"):
        api.listeners()
    assert calls == [(2, 3, 0, True), (2, 3, 0, False)]


def test_tcp_table_api_reads_both_families_once_per_sizing_and_data_query():
    api = object.__new__(module._Win32OwnerAPI)
    raw = {2: _tcp_bytes(2, [{}]), 23: _tcp_bytes(23, [])}
    calls = []
    def get_table(buffer, size, ordered, family, table_class, reserved):
        calls.append((family, buffer is None))
        assert ordered == 0 and table_class == 3 and reserved == 0
        target = ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))
        target[0] = len(raw[family])
        if buffer is None:
            return 122
        ctypes.memmove(buffer, raw[family], len(raw[family]))
        return 0
    api.get_table = get_table
    assert module._listener_pid(api.listeners()) == 1234
    assert calls == [(2, True), (2, False), (23, True), (23, False)]


def test_successful_ipv4_snapshot_cannot_replace_failed_ipv6_observation():
    api = object.__new__(module._Win32OwnerAPI)
    raw = _tcp_bytes(2, [{}])
    calls = []
    def get_table(buffer, size, _ordered, family, _table_class, _reserved):
        calls.append((family, buffer is None))
        if family == 23:
            return 5
        ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))[0] = len(raw)
        if buffer is None:
            return 122
        ctypes.memmove(buffer, raw, len(raw))
        return 0
    api.get_table = get_table
    with pytest.raises(module.RuntimeActivationUnavailable, match="NATIVE_TABLE_QUERY_FAILED"):
        api.listeners()
    assert calls == [(2, True), (2, False), (23, True)]


@pytest.mark.parametrize("condition,reason", [("changed", "NATIVE_LISTENER_CHANGED"),
    ("budget", "NATIVE_OBSERVATION_BUDGET_EXCEEDED")])
def test_native_owner_brackets_metadata_with_exact_listener_epoch_and_budget(monkeypatch, condition, reason):
    monkeypatch.setattr(module.os, "name", "nt")
    calls = []
    class API:
        def listeners(self):
            calls.append("table")
            pid = 4321 if condition == "changed" and len(calls) > 1 else 1234
            return ((2, b"\x7f\0\0\x01", 11434, pid),)
        def process_identity(self, pid):
            calls.append("process")
            return {"pid": pid, "name": "ollama.exe", "path": r"C:\fixture\ollama.exe",
                    "start_utc": "2026-11-26T04:00:00.0000001Z", "binding": "127.0.0.1:11434"}
    monkeypatch.setattr(module, "_Win32OwnerAPI", API)
    clock = iter([0, 4, 4]) if condition == "budget" else iter([0, 0, 0])
    monkeypatch.setattr(module.time, "monotonic", lambda: next(clock))
    with pytest.raises(module.RuntimeActivationUnavailable, match=reason) as caught:
        module._native_owner()
    assert calls == ["table", "process", "table"]
    failure = module.activation_failure_metadata(caught.value)
    assert failure["observations"]["native_stage"] == "TCP_AFTER"
    assert failure["observations"]["automatic_retries"] == 0


def test_filetime_creation_conversion_retains_all_seven_digits_without_float_rounding():
    base = 116444736000000000
    assert module._filetime_utc(base + 1234567) == "1970-01-01T00:00:00.1234567Z"
    assert module._filetime_utc(base + 10000009) == "1970-01-01T00:00:01.0000009Z"


@pytest.mark.parametrize("condition,reason", [
    ("ok", None), ("epoch", "NATIVE_PROCESS_EPOCH_CHANGED"),
    ("exited", "NATIVE_PROCESS_NOT_RUNNING"), ("image", "NATIVE_PROCESS_IDENTITY_INVALID"),
    ("query", "NATIVE_PROCESS_PATH_FAILED"), ("close", "NATIVE_PROCESS_HANDLE_CLOSE_FAILED")])
def test_process_handle_identity_checks_creation_image_and_liveness_then_closes(condition, reason):
    # Fill ctypes output buffers with fixture values; no DLL or host process I/O.
    api = object.__new__(module._Win32OwnerAPI)
    calls = []
    times_seen = []
    def open_process(rights, inherit, pid):
        calls.append("open")
        assert rights == 0x101000 and inherit == 0 and pid == 1234
        return 99
    def wait(handle, timeout):
        calls.append("wait")
        assert handle == 99 and timeout == 0
        return 0 if condition == "exited" else 258
    def times(handle, created, _exited, _kernel, _user):
        calls.append("times")
        ticks = 116444736000000001 + (1 if condition == "epoch" and times_seen else 0)
        target = ctypes.cast(created, ctypes.POINTER(module._FileTime))
        target[0].low, target[0].high = ticks & 0xffffffff, ticks >> 32
        times_seen.append(ticks)
        return 1
    def image(handle, flags, buffer, size):
        calls.append("image")
        assert handle == 99 and flags == 0
        buffer.value = r"C:\fixture\foreign.exe" if condition == "image" else r"C:\fixture\ollama.exe"
        ctypes.cast(size, ctypes.POINTER(ctypes.c_uint32))[0] = len(buffer.value)
        return 0 if condition == "query" else 1
    def close(handle):
        calls.append("close")
        assert handle == 99
        return 0 if condition == "close" else 1
    api.open_process, api.wait, api.get_times, api.query_image, api.close = open_process, wait, times, image, close
    if reason is None:
        result = api.process_identity(1234)
        assert result["start_utc"] == "1970-01-01T00:00:00.0000001Z"
        assert result["pid"] == 1234 and result["name"] == "ollama.exe"
        assert calls == ["open", "wait", "times", "image", "times", "wait", "close"]
    else:
        with pytest.raises(module.RuntimeActivationUnavailable, match=reason):
            api.process_identity(1234)
        assert calls[0] == "open" and calls[-1] == "close"
        assert calls.count("open") == calls.count("close") == 1


def test_win32_binding_uses_system32_only_and_explicit_fixed_width_signatures(monkeypatch):
    calls = []
    def function(*_args):
        raise AssertionError("Binding construction must not invoke native functions")
    def loader(name, **kwargs):
        calls.append((name, kwargs))
        return SimpleNamespace(**{key: type("Function", (), {"__call__": staticmethod(function)})() for key in
            ("GetExtendedTcpTable", "OpenProcess", "GetProcessTimes", "QueryFullProcessImageNameW",
             "WaitForSingleObject", "CloseHandle")})
    monkeypatch.setattr(module.os, "name", "nt")
    monkeypatch.setattr(module.ctypes, "WinDLL", loader, raising=False)
    api = module._Win32OwnerAPI()
    assert calls == [("kernel32.dll", {"use_last_error": True, "winmode": 0x800}),
                     ("iphlpapi.dll", {"use_last_error": True, "winmode": 0x800})]
    assert api.get_table.restype is ctypes.c_uint32
    assert api.get_table.argtypes[3] is ctypes.c_uint32
    assert api.open_process.restype is ctypes.c_void_p
