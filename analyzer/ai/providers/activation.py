"""Explicit locked activation and caller-owned start; no automatic activation.

No install/pull helpers or fallback. Only a trusted caller can request the
explicit owned-server start; imports and provider construction never start it.

The pinned approved source/lock and trusted local operator are the authority.
The private issuer prevents request-data booleans from authorizing a provider;
it is a cooperative Python boundary, not a sandbox against arbitrary Python.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import re
import stat
import subprocess
import time
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PureWindowsPath

from analyzer.ai.providers.ollama_provider import OllamaProvider, _strict_json

REPO_ROOT = Path(__file__).absolute().parents[3]
LOCK_PATH = REPO_ROOT / "docs/ai/approved-model-runtime-lock.json"
# Set only with the separately approved ADR/lock, never from request/env data.
APPROVED_LOCK_SHA256: str | None = "bebc54253818cb7116d48d5206113138b5973f7e7cf9d91c7c6fed3ea5d18ba8"
MODEL = "qwen2.5:7b-instruct-q4_K_M"
VERSION = "0.33.3"
EXE_SHA256 = "e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5"
MANIFEST_SHA256 = "845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e"
CONFIG = {"mediaType": "application/vnd.docker.container.image.v1+json",
          "digest": "sha256:2f15b3218f0552c60647ce60ada83632d2c09755b16259b13e3e4458e9ae419d", "size": 487}
LAYERS = [
    {"mediaType": "application/vnd.ollama.image.model", "digest": "sha256:2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730", "size": 4683073952},
    {"mediaType": "application/vnd.ollama.image.system", "digest": "sha256:66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e", "size": 68},
    {"mediaType": "application/vnd.ollama.image.template", "digest": "sha256:eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175", "size": 1482},
    {"mediaType": "application/vnd.ollama.image.license", "digest": "sha256:832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e", "size": 11343},
]
_ISSUER = object()
_OWNED_SERVER = None
OWNER_METHOD = "WIN32_TCP_PROCESS_BRACKET"
OWNER_BUDGET_SECONDS = 3.0
MAX_TCP_TABLE_BYTES = 4 * 1024 * 1024
MAX_TCP_ROWS = 65536
_STAGES = frozenset({"UNSPECIFIED", "AUTHORITY", "OWNED_SESSION", "FILES_BEFORE", "OWNER_BEFORE",
    "HTTP_VERSION", "HTTP_TAGS", "OWNER_AFTER", "OWNED_SESSION_AFTER", "FILES_AFTER", "NATIVE_OWNER"})
_NATIVE_STAGES = frozenset({"API_INIT", "TCP_BEFORE", "PROCESS", "TCP_AFTER"})
_REASONS = frozenset({
    "LOCKED_RUNTIME_NOT_VERIFIED", "WINDOWS_HOST_ACTIVATION_REQUIRED", "LOCAL_OWNER_OBSERVATION_FAILED",
    "ACTIVATED_SOURCE_IDENTITY_CHANGED", "ACTIVATED_SERVER_OWNER_CHANGED", "MODEL_RUNTIME_ACTIVATION_REQUIRED",
    "APPROVED_MODEL_LOCK_NOT_PINNED", "APPROVED_MODEL_SOURCES_UNAVAILABLE", "EXPLICIT_MODEL_CACHE_ROOT_REQUIRED",
    "OWNED_MODEL_SERVER_REQUIRED", "OWNED_MODEL_SERVER_ALREADY_EXISTS", "OWNED_MODEL_SERVER_TERMINAL_NOT_VERIFIED",
    "APPROVED_MODEL_REQUIRED", "SERVER_MODEL_CACHE_DIFFERS", "SERVER_PROCESS_NOT_OWNED",
    "LOCKED_RUNTIME_ACTIVATION_FAILED", "NATIVE_API_UNAVAILABLE", "NATIVE_TABLE_QUERY_FAILED",
    "NATIVE_TABLE_SIZE_INVALID", "NATIVE_TABLE_CHANGED", "NATIVE_TABLE_FORMAT_INVALID",
    "NATIVE_LISTENER_COUNT_INVALID", "NATIVE_LISTENER_BINDING_INVALID", "NATIVE_LISTENER_OWNER_INVALID",
    "NATIVE_LISTENER_CHANGED", "NATIVE_PROCESS_OPEN_FAILED", "NATIVE_PROCESS_NOT_RUNNING",
    "NATIVE_PROCESS_TIMES_FAILED", "NATIVE_PROCESS_PATH_FAILED", "NATIVE_PROCESS_IDENTITY_INVALID",
    "NATIVE_PROCESS_EPOCH_CHANGED", "NATIVE_PROCESS_HANDLE_CLOSE_FAILED", "NATIVE_OBSERVATION_BUDGET_EXCEEDED",
    "RUNTIME_AUTHORITY_CHANGED", "RUNTIME_ENDPOINT_CHANGED", "RUNTIME_IO_UNAVAILABLE",
    "RUNTIME_OBSERVATION_INVALID", "RUNTIME_OBSERVATION_TIMEOUT", "RUNTIME_UNEXPECTED_FAILURE",
    "HTTP_VERSION_REQUEST_FAILED", "HTTP_VERSION_RESPONSE_INVALID", "HTTP_TAGS_REQUEST_FAILED",
    "HTTP_TAGS_RESPONSE_INVALID", "HTTP_MODEL_IDENTITY_CHANGED", "UNCLASSIFIED_RUNTIME_FAILURE",
    "OWNED_PARENT_PATH_DIFFERS", "OWNED_CHILD_BOUND_EXCEEDED", "OWNED_CHILD_IDENTITY_NOT_VERIFIED",
    "OWNED_CHILD_TERMINAL_NOT_VERIFIED", "OWNED_CHILD_SNAPSHOT_RACE_NOT_VERIFIED",
    "OWNED_CHILD_ANCESTRY_NOT_OBSERVED",
    "WINDOWS_SYSTEM_DIRECTORY_NOT_VERIFIED",
})


class RuntimeActivationUnavailable(RuntimeError):
    """Bounded content-free activation failure, with no private paths/raw text."""

    def __init__(self, reason="LOCKED_RUNTIME_NOT_VERIFIED", *, stage="UNSPECIFIED",
                 checks_completed=(), observations=None):
        reason = reason if type(reason) is str and reason in _REASONS else "UNCLASSIFIED_RUNTIME_FAILURE"
        super().__init__(reason)
        completed = checks_completed[:16] if type(checks_completed) in {list, tuple} else ()
        self.failure_metadata = {
            "stage": stage if type(stage) is str and stage in _STAGES else "UNSPECIFIED",
            "reason_code": reason,
            "checks_completed": [v for v in completed if type(v) is str and v in _STAGES],
            "observations": _safe_observations(observations),
        }


def _safe_observations(values):
    result = {"owner_method": OWNER_METHOD, "automatic_retries": 0}
    if type(values) is dict:
        native_stage = values.get("native_stage")
        if type(native_stage) is str and native_stage in _NATIVE_STAGES:
            result["native_stage"] = native_stage
        for key in ("elapsed_ms", "files_checked", "owner_observations_completed"):
            value = values.get(key)
            if type(value) is int and 0 <= value <= 100000:
                result[key] = value
    return result


def activation_failure_metadata(error):
    """Only fixed categories/observations; never exception text, path or OS error."""
    if type(error) is not RuntimeActivationUnavailable:
        return None
    values = error.failure_metadata if type(error.failure_metadata) is dict else {}
    safe = RuntimeActivationUnavailable(values.get("reason_code"), stage=values.get("stage"),
        checks_completed=values.get("checks_completed", ()) if
        type(values.get("checks_completed", ())) in {list, tuple} else (),
        observations=values.get("observations"))
    return deepcopy(safe.failure_metadata)


def _need(value, reason="LOCKED_RUNTIME_NOT_VERIFIED"):
    if not value:
        raise RuntimeActivationUnavailable(reason)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size,
            info.st_mtime_ns, info.st_ctime_ns)


def _cross_identity(info):
    # Windows named executable permission bits and ctime differ from FD views.
    # Keep file type across APIs, and full mode/ctime in each API's brackets.
    result = _identity(info)
    if os.name == "nt":
        return (*result[:2], stat.S_IFMT(info.st_mode), *result[3:-1])
    return result


def _safe_stat(path):
    for parent in reversed(path.parents):
        info = parent.lstat()
        _need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
              not getattr(info, "st_file_attributes", 0) & 0x400)
    info = path.lstat()
    _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
          not getattr(info, "st_file_attributes", 0) & 0x400)
    return info


def _read_pinned(path, size, sha256, *, retain=False):
    _need(type(size) is int and 0 < size <= 5 * 1024**3)
    before = _safe_stat(path)
    _need(before.st_size == size)
    digest, count, parts = hashlib.sha256(), 0, []
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        _need(_cross_identity(before) == _cross_identity(opened))
        while True:
            chunk = stream.read(min(65536, size + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            _need(count <= size)
            digest.update(chunk)
            if retain:
                _need(size <= 65536)
                parts.append(chunk)
        final_fd = os.fstat(stream.fileno())
    final_path = _safe_stat(path)
    _need(_identity(opened) == _identity(final_fd) and _identity(before) == _identity(final_path) and
          _cross_identity(final_fd) == _cross_identity(final_path) and count == size and
          digest.hexdigest() == sha256)
    return b"".join(parts), _identity(final_path)


class _Tcp4Row(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint32) for name in
                ("state", "address", "port", "remote_address", "remote_port", "pid")]


class _Tcp6Row(ctypes.Structure):
    _fields_ = [("address", ctypes.c_ubyte * 16), ("scope", ctypes.c_uint32),
                ("port", ctypes.c_uint32), ("remote_address", ctypes.c_ubyte * 16),
                ("remote_scope", ctypes.c_uint32), ("remote_port", ctypes.c_uint32),
                ("state", ctypes.c_uint32), ("pid", ctypes.c_uint32)]


class _Tcp4Table(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("rows", _Tcp4Row * 1)]


class _Tcp6Table(ctypes.Structure):
    _fields_ = [("count", ctypes.c_uint32), ("rows", _Tcp6Row * 1)]


class _FileTime(ctypes.Structure):
    _fields_ = [("low", ctypes.c_uint32), ("high", ctypes.c_uint32)]

    @property
    def ticks(self):
        return (self.high << 32) | self.low


def _filetime_utc(ticks):
    _need(type(ticks) is int and 116444736000000000 <= ticks < 2**63,
          "NATIVE_PROCESS_IDENTITY_INVALID")
    seconds, remainder = divmod(ticks - 116444736000000000, 10000000)
    return datetime.fromtimestamp(seconds, UTC).strftime("%Y-%m-%dT%H:%M:%S") + f".{remainder:07d}Z"


def _decode_tcp_table(raw, family):
    """SDK field offsets/alignment; no hand-derived row stride or native ULONG."""
    _need(family in (2, 23) and type(raw) is bytes and 4 <= len(raw) <= MAX_TCP_TABLE_BYTES,
          "NATIVE_TABLE_FORMAT_INVALID")
    row_type, table_type = (_Tcp4Row, _Tcp4Table) if family == 2 else (_Tcp6Row, _Tcp6Table)
    count = ctypes.c_uint32.from_buffer_copy(raw).value
    offset, stride = table_type.rows.offset, ctypes.sizeof(row_type)
    _need(count <= MAX_TCP_ROWS and offset + count * stride <= len(raw), "NATIVE_TABLE_FORMAT_INVALID")
    result = []
    for index in range(count):
        row = row_type.from_buffer_copy(raw, offset + index * stride)
        # Microsoft specifies ntohs((u_short)dwLocalPort). The upper DWORD bits
        # are not port identity and are not documented as zero-initialized.
        # Keep the listener-state guard and exact effective-port comparison.
        _need(row.state == 2, "NATIVE_TABLE_FORMAT_INVALID")
        port = int.from_bytes((row.port & 0xffff).to_bytes(2, "little"), "big")
        if port != 11434:
            continue
        address = row.address.to_bytes(4, "little") if family == 2 else bytes(row.address)
        result.append((family, address, port, row.pid))
        _need(len(result) <= 16, "NATIVE_LISTENER_COUNT_INVALID")
    return result


class _Win32OwnerAPI:
    """Read-only local kernel/IP Helper queries; loaded only on explicit checks.

    API contracts: Microsoft Learn GetExtendedTcpTable/TCP_TABLE_CLASS,
    MIB_TCPROW_OWNER_PID/MIB_TCP6ROW_OWNER_PID, QueryFullProcessImageNameW,
    GetProcessTimes and WaitForSingleObject. System32-only DLL loading avoids
    executable-directory/environment DLL search. No WMI/subprocess or retry.
    """
    def __init__(self):
        _need(os.name == "nt", "WINDOWS_HOST_ACTIVATION_REQUIRED")
        kernel = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
        iphelper = ctypes.WinDLL("iphlpapi.dll", use_last_error=True, winmode=0x800)
        dword, handle = ctypes.c_uint32, ctypes.c_void_p
        pointer = ctypes.POINTER(dword)
        self.get_table = iphelper.GetExtendedTcpTable
        self.get_table.argtypes = [handle, pointer, ctypes.c_int32, dword, ctypes.c_int32, dword]
        self.get_table.restype = dword
        self.open_process = kernel.OpenProcess
        self.open_process.argtypes = [dword, ctypes.c_int32, dword]
        self.open_process.restype = handle
        self.get_times = kernel.GetProcessTimes
        self.get_times.argtypes = [handle, *([ctypes.POINTER(_FileTime)] * 4)]
        self.get_times.restype = ctypes.c_int32
        self.query_image = kernel.QueryFullProcessImageNameW
        self.query_image.argtypes = [handle, dword, ctypes.POINTER(ctypes.c_wchar), pointer]
        self.query_image.restype = ctypes.c_int32
        self.wait = kernel.WaitForSingleObject
        self.wait.argtypes = [handle, dword]
        self.wait.restype = dword
        self.close = kernel.CloseHandle
        self.close.argtypes = [handle]
        self.close.restype = ctypes.c_int32

    def listeners(self):
        result = []
        for family in (2, 23):  # AF_INET and AF_INET6, always both.
            size = ctypes.c_uint32()
            code = self.get_table(None, ctypes.byref(size), 0, family, 3, 0)
            _need(code in (0, 122), "NATIVE_TABLE_QUERY_FAILED")
            _need(4 <= size.value <= MAX_TCP_TABLE_BYTES, "NATIVE_TABLE_SIZE_INVALID")
            capacity = size.value
            buffer = ctypes.create_string_buffer(capacity)
            code = self.get_table(buffer, ctypes.byref(size), 0, family, 3, 0)
            # A growing table is an incomplete observation, not permission to
            # retry or to accept the rows from one successful address family.
            _need(code != 122, "NATIVE_TABLE_CHANGED")
            _need(code == 0, "NATIVE_TABLE_QUERY_FAILED")
            _need(4 <= size.value <= capacity, "NATIVE_TABLE_SIZE_INVALID")
            result.extend(_decode_tcp_table(buffer.raw[:size.value], family))
        return tuple(sorted(result))

    def process_identity(self, pid):
        # QUERY_LIMITED_INFORMATION plus SYNCHRONIZE; never VM/write/terminate.
        handle = self.open_process(0x1000 | 0x100000, 0, pid)
        _need(bool(handle), "NATIVE_PROCESS_OPEN_FAILED")
        completed = False
        try:
            _need(self.wait(handle, 0) == 258, "NATIVE_PROCESS_NOT_RUNNING")
            created, exited, kernel, user = (_FileTime() for _ in range(4))
            _need(self.get_times(handle, ctypes.byref(created), ctypes.byref(exited),
                                 ctypes.byref(kernel), ctypes.byref(user)) != 0, "NATIVE_PROCESS_TIMES_FAILED")
            epoch = created.ticks
            size = ctypes.c_uint32(32768)
            buffer = ctypes.create_unicode_buffer(size.value)
            _need(self.query_image(handle, 0, buffer, ctypes.byref(size)) != 0 and
                  0 < size.value < 32768, "NATIVE_PROCESS_PATH_FAILED")
            path = buffer.value
            _need(len(path) == size.value and PureWindowsPath(path).is_absolute() and
                  re.fullmatch(r"[A-Za-z]:", PureWindowsPath(path).drive) and
                  PureWindowsPath(path).name.lower() == "ollama.exe", "NATIVE_PROCESS_IDENTITY_INVALID")
            _need(self.get_times(handle, ctypes.byref(created), ctypes.byref(exited),
                                 ctypes.byref(kernel), ctypes.byref(user)) != 0, "NATIVE_PROCESS_TIMES_FAILED")
            _need(created.ticks == epoch, "NATIVE_PROCESS_EPOCH_CHANGED")
            _need(self.wait(handle, 0) == 258, "NATIVE_PROCESS_NOT_RUNNING")
            result = {"pid": pid, "name": "ollama.exe", "path": path,
                      "start_utc": _filetime_utc(epoch), "binding": "127.0.0.1:11434"}
            completed = True
            return result
        finally:
            closed = self.close(handle)
            if completed:
                _need(closed != 0, "NATIVE_PROCESS_HANDLE_CLOSE_FAILED")


def _listener_pid(rows):
    _need(type(rows) is tuple and 1 <= len(rows) <= 16, "NATIVE_LISTENER_COUNT_INVALID")
    _need(all(type(row) is tuple and len(row) == 4 and row[0] == 2 and
              row[1] == b"\x7f\x00\x00\x01" and row[2] == 11434 for row in rows),
          "NATIVE_LISTENER_BINDING_INVALID")
    owners = {row[3] for row in rows}
    _need(len(owners) == 1 and all(type(pid) is int and 0 < pid < 2**32 for pid in owners),
          "NATIVE_LISTENER_OWNER_INVALID")
    return next(iter(owners))


def _native_owner():
    _need(os.name == "nt", "WINDOWS_HOST_ACTIVATION_REQUIRED")
    started, stage = time.monotonic(), "API_INIT"
    try:
        api = _Win32OwnerAPI()
        stage = "TCP_BEFORE"
        before = api.listeners()
        pid = _listener_pid(before)
        stage = "PROCESS"
        owner = api.process_identity(pid)
        _need(type(owner) is dict and set(owner) == {"pid", "name", "path", "start_utc", "binding"} and
              type(owner["pid"]) is int and owner["pid"] == pid and owner["name"] == "ollama.exe" and
              owner["binding"] == "127.0.0.1:11434" and type(owner["path"]) is str and
              PureWindowsPath(owner["path"]).is_absolute() and type(owner["start_utc"]) is str and
              re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z", owner["start_utc"]),
              "NATIVE_PROCESS_IDENTITY_INVALID")
        stage = "TCP_AFTER"
        after = api.listeners()
        _need(before == after and _listener_pid(after) == pid, "NATIVE_LISTENER_CHANGED")
        _need(time.monotonic() - started <= OWNER_BUDGET_SECONDS, "NATIVE_OBSERVATION_BUDGET_EXCEEDED")
        return owner
    except RuntimeActivationUnavailable as error:
        code = activation_failure_metadata(error)["reason_code"]
    except (OSError, AttributeError):
        code = "NATIVE_API_UNAVAILABLE"
    except (ValueError, TypeError, OverflowError):
        code = "NATIVE_PROCESS_IDENTITY_INVALID"
    except Exception:  # noqa: BLE001 - Keep unanticipated native/FFI errors content-free and fail closed.
        code = "RUNTIME_UNEXPECTED_FAILURE"
    raise RuntimeActivationUnavailable(code, stage="NATIVE_OWNER", observations={
        "native_stage": stage, "elapsed_ms": min(100000, int((time.monotonic() - started) * 1000))}) from None


def _http_version(provider):
    try:
        version = provider._request_json("/api/version", timeout=3.0)
    except TimeoutError:
        raise RuntimeActivationUnavailable("RUNTIME_OBSERVATION_TIMEOUT") from None
    except ValueError:
        raise RuntimeActivationUnavailable("HTTP_VERSION_RESPONSE_INVALID") from None
    except OSError:
        raise RuntimeActivationUnavailable("HTTP_VERSION_REQUEST_FAILED") from None
    except Exception:  # noqa: BLE001 - Never reflect transport/JSON paths or raw native responses.
        raise RuntimeActivationUnavailable("RUNTIME_UNEXPECTED_FAILURE") from None
    _need(type(version) is dict and version.get("version") == VERSION, "HTTP_VERSION_RESPONSE_INVALID")


def _http_tags(provider):
    try:
        tags = provider._request_json("/api/tags", timeout=3.0)
    except TimeoutError:
        raise RuntimeActivationUnavailable("RUNTIME_OBSERVATION_TIMEOUT") from None
    except ValueError:
        raise RuntimeActivationUnavailable("HTTP_TAGS_RESPONSE_INVALID") from None
    except OSError:
        raise RuntimeActivationUnavailable("HTTP_TAGS_REQUEST_FAILED") from None
    except Exception:  # noqa: BLE001 - Native errors are categorized without private content.
        raise RuntimeActivationUnavailable("RUNTIME_UNEXPECTED_FAILURE") from None
    _need(type(tags) is dict and type(tags.get("models")) is list and len(tags["models"]) <= 256,
          "HTTP_TAGS_RESPONSE_INVALID")
    rows = [row for row in tags["models"] if type(row) is dict and row.get("name") == MODEL]
    _need(len(rows) == 1 and rows[0].get("digest") == MANIFEST_SHA256 and
          not any(key in rows[0] for key in ("remote_host", "remote_model")), "HTTP_MODEL_IDENTITY_CHANGED")


def _http_identity(provider):
    completed = []
    _recheck_step("HTTP_VERSION", completed, lambda: _http_version(provider), {})
    _recheck_step("HTTP_TAGS", completed, lambda: _http_tags(provider), {})
    return {"version": VERSION, "model": MODEL, "manifest_sha256": MANIFEST_SHA256}


def _recheck_step(stage, completed, operation, observations):
    try:
        result = operation()
    except RuntimeActivationUnavailable as error:
        failure = activation_failure_metadata(error)
        raise RuntimeActivationUnavailable(failure["reason_code"], stage=stage,
            checks_completed=completed, observations={**observations, **failure["observations"]}) from None
    except TimeoutError:
        raise RuntimeActivationUnavailable("RUNTIME_OBSERVATION_TIMEOUT", stage=stage,
            checks_completed=completed, observations=observations) from None
    except OSError:
        raise RuntimeActivationUnavailable("RUNTIME_IO_UNAVAILABLE", stage=stage,
            checks_completed=completed, observations=observations) from None
    except (ValueError, TypeError, KeyError):
        raise RuntimeActivationUnavailable("RUNTIME_OBSERVATION_INVALID", stage=stage,
            checks_completed=completed, observations=observations) from None
    except Exception:  # noqa: BLE001 - Fail closed, retaining category/stage without private text.
        raise RuntimeActivationUnavailable("RUNTIME_UNEXPECTED_FAILURE", stage=stage,
            checks_completed=completed, observations=observations) from None
    completed.append(stage)
    return result


@dataclass(frozen=True)
class RuntimeIdentity:
    _issuer: object = field(repr=False)
    _files: tuple = field(repr=False)
    _owner: dict = field(repr=False)
    _lock_sha: str = field(repr=False)
    _session: object = field(default=None, repr=False)

    def _proof(self):
        return {"activation_scope": "LOCKED_LOCAL_RUNTIME_AND_CACHE", "server_version": VERSION,
                "model_manifest_sha256": MANIFEST_SHA256, "model_name": MODEL,
                "model_weight_sha256": LAYERS[0]["digest"][7:],
                "server_pid": self._owner["pid"], "server_start_utc": self._owner["start_utc"],
                "executable_sha256": EXE_SHA256, "approved_lock_sha256": self._lock_sha,
                "adr_id": "ADR-019", "model_identity_verified": True,
                "cache_launch_binding": "OWNED_SERVER_EXPLICIT_OLLAMA_MODELS"}

    @property
    def proof_sha256(self):
        """Historical activation epoch identifier; does not perform a recheck."""
        _need(self._issuer is _ISSUER)
        return hashlib.sha256(json.dumps(self._proof(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()

    def recheck(self, provider):
        completed = []
        observations = {"files_checked": 0, "owner_observations_completed": 0}

        def authority():
            _need(self._issuer is _ISSUER and APPROVED_LOCK_SHA256 == self._lock_sha and
                  provider.model_name == MODEL and type(self._files) is tuple and
                  1 <= len(self._files) <= 16, "RUNTIME_AUTHORITY_CHANGED")
            _need(provider.endpoint == "http://127.0.0.1:11434" and provider.enable_fallback is False,
                  "RUNTIME_ENDPOINT_CHANGED")

        def session():
            current = _owned_server()
            _need(current is self._session and type(current.process.pid) is int and
                  current.process.pid == self._owner["pid"], "SERVER_PROCESS_NOT_OWNED")
            _need(_canonical_cache(current.cache_root) == current.cache_root, "SERVER_MODEL_CACHE_DIFFERS")
            _need(Path(self._owner["path"]) == current.executable, "SERVER_PROCESS_NOT_OWNED")

        def files():
            for path, previous in self._files:
                _need(_identity(_safe_stat(path)) == previous, "ACTIVATED_SOURCE_IDENTITY_CHANGED")
                observations["files_checked"] += 1

        def owner():
            _need(_native_owner() == self._owner, "ACTIVATED_SERVER_OWNER_CHANGED")
            observations["owner_observations_completed"] += 1

        _recheck_step("AUTHORITY", completed, authority, observations)
        _recheck_step("OWNED_SESSION", completed, session, observations)
        _recheck_step("FILES_BEFORE", completed, files, observations)
        _recheck_step("OWNER_BEFORE", completed, owner, observations)
        _recheck_step("HTTP_VERSION", completed, lambda: _http_version(provider), observations)
        _recheck_step("HTTP_TAGS", completed, lambda: _http_tags(provider), observations)
        _recheck_step("OWNER_AFTER", completed, owner, observations)
        _recheck_step("OWNED_SESSION_AFTER", completed, session, observations)
        _recheck_step("FILES_AFTER", completed, files, observations)
        return {**self._proof(), "proof_sha256": self.proof_sha256,
                "observed_utc": datetime.now(UTC).isoformat(),
                "verification_observation": {"checks_completed": completed,
                                             **_safe_observations(observations)}}


def require_runtime_identity(provider):
    identity = getattr(provider, "_runtime_identity", None)
    if type(identity) is not RuntimeIdentity or identity._issuer is not _ISSUER:
        raise RuntimeActivationUnavailable("MODEL_RUNTIME_ACTIVATION_REQUIRED", stage="AUTHORITY")
    return identity.recheck(provider)


def _approved_sources():
    # Missing approval blocks before lock/cache/native/HTTP I/O.
    _need(type(APPROVED_LOCK_SHA256) is str and re.fullmatch(r"[a-f0-9]{64}", APPROVED_LOCK_SHA256),
          "APPROVED_MODEL_LOCK_NOT_PINNED")
    try:
        lock_size = _safe_stat(LOCK_PATH).st_size
        _need(lock_size <= 65536)
        raw, lock_identity = _read_pinned(LOCK_PATH, lock_size, APPROVED_LOCK_SHA256, retain=True)
        lock = _strict_json(raw.decode("utf-8", "strict"))
        _need(type(lock) is dict and set(lock) == {"schema_version", "status", "adr", "runtime", "model"} and
              type(lock["schema_version"]) is int and lock["schema_version"] == 1 and lock["status"] == "APPROVED")
        _need(lock["runtime"] == {"version": VERSION, "executable_sha256": EXE_SHA256})
        _need(lock["model"] == {"name": MODEL, "manifest_sha256": MANIFEST_SHA256,
                               "manifest_bytes": 858, "config": CONFIG, "layers": LAYERS})
        adr = lock["adr"]
        _need(type(adr) is dict and set(adr) == {"id", "path", "sha256"} and adr["id"] == "ADR-019" and
              type(adr["path"]) is str and re.fullmatch(r"docs/02-architecture/ADR-019-[A-Z0-9-]+\.md", adr["path"]) and
              type(adr["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", adr["sha256"]))
        adr_path = REPO_ROOT / adr["path"]
        adr_size = _safe_stat(adr_path).st_size
        _need(adr_size <= 65536)
        adr_raw, adr_identity = _read_pinned(adr_path, adr_size, adr["sha256"], retain=True)
        _need(re.search(r"(?m)^Status:\s*\*{0,2}(?:APPROVED|ACCEPTED)\b", adr_raw.decode("utf-8", "strict")))
        return [(LOCK_PATH, lock_identity), (adr_path, adr_identity)]
    except RuntimeActivationUnavailable:
        raise
    except (OSError, ValueError, TypeError, KeyError):
        raise RuntimeActivationUnavailable("APPROVED_MODEL_SOURCES_UNAVAILABLE") from None


@dataclass(frozen=True)
class OwnedServerSession:
    _issuer: object = field(repr=False)
    process: object = field(repr=False)
    cache_root: Path = field(repr=False)
    executable: Path = field(repr=False)


def _canonical_cache(value):
    path = Path(value)
    _need(path.is_absolute() and path.is_dir(), "EXPLICIT_MODEL_CACHE_ROOT_REQUIRED")
    for component in [*reversed(path.parents), path]:
        info = component.lstat()
        _need(stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode) and
              not getattr(info, "st_file_attributes", 0) & 0x400)
    return path.resolve(strict=True)


def _owned_server():
    session = _OWNED_SERVER
    _need(type(session) is OwnedServerSession and session._issuer is _ISSUER and
          session.process.poll() is None, "OWNED_MODEL_SERVER_REQUIRED")
    return session


def start_locked_server(*, executable: Path, cache_root: Path, stdout_path: Path, stderr_path: Path,
                        cpu_repack: bool = True):
    """Trusted local operator only; never exposed as a request-driven endpoint."""
    global _OWNED_SERVER
    _approved_sources()  # Approval before any startup or output-file effects.
    _need(_OWNED_SERVER is None, "OWNED_MODEL_SERVER_ALREADY_EXISTS")
    _need(type(cpu_repack) is bool, "EXPLICIT_CPU_REPACK_BOOLEAN_REQUIRED")
    _need(os.name == "nt", "WINDOWS_HOST_ACTIVATION_REQUIRED")
    executable, cache = Path(executable), _canonical_cache(cache_root)
    _need(executable.is_absolute())
    size = _safe_stat(executable).st_size
    _need(size <= 64 * 1024**2)
    _read_pinned(executable, size, EXE_SHA256)
    stdout_path, stderr_path = Path(stdout_path), Path(stderr_path)
    _need(stdout_path.is_absolute() and stderr_path.is_absolute() and stdout_path != stderr_path)
    _canonical_cache(stdout_path.parent)
    _canonical_cache(stderr_path.parent)
    env = {**os.environ, "OLLAMA_MODELS": str(cache), "OLLAMA_HOST": "127.0.0.1:11434",
           "OLLAMA_NO_CLOUD": "1", "OLLAMA_NOPRUNE": "1",
           "OLLAMA_NUM_PARALLEL": "1", "OLLAMA_KEEP_ALIVE": "0"}
    # Supported by this distribution's llama-server --help. Scope to the owned
    # child tree only; no host environment mutation or alternate runtime.
    env.pop("LLAMA_ARG_NO_REPACK", None)
    env["LLAMA_ARG_REPACK"] = "1" if cpu_repack else "0"
    # Create-only logs inherit the trusted operator's protected parent directory.
    with stdout_path.open("xb") as out, stderr_path.open("xb") as err:
        process = subprocess.Popen([str(executable), "serve"], stdin=subprocess.DEVNULL,
            stdout=out, stderr=err, env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        # Retain ownership immediately, including if later parent log-close fails.
        _OWNED_SERVER = OwnedServerSession(_ISSUER, process, cache, executable)
    return _OWNED_SERVER


def _owned_child_processes(session):
    """Capture identity-bearing descendants while the owned parent is alive."""
    import psutil

    parent = psutil.Process(session.process.pid)
    _need(Path(parent.exe()) == session.executable, "OWNED_PARENT_PATH_DIFFERS")
    created = parent.create_time()
    children = parent.children(recursive=True)
    _need(len(children) <= 16, "OWNED_CHILD_BOUND_EXCEEDED")
    allowed = {session.executable, session.executable.parent / "lib/ollama/llama-server.exe"}
    if os.name == "nt":
        system = ctypes.create_unicode_buffer(32768)
        size = ctypes.windll.kernel32.GetSystemDirectoryW(system, len(system))
        _need(0 < size < len(system), "WINDOWS_SYSTEM_DIRECTORY_NOT_VERIFIED")
        allowed.add(Path(system.value) / "conhost.exe")
    for child in children:
        # psutil caches create_time and checks PID reuse on terminate/kill.
        _need(child.create_time() >= created and Path(child.exe()) in allowed,
              "OWNED_CHILD_IDENTITY_NOT_VERIFIED")
    return children, created


def _stop_owned_children(children, parent_pid, parent_created):
    import psutil

    captured = [{"pid": p.pid, "created": p.create_time()} for p in children]
    for child in reversed(children):
        try:
            child.terminate()
        except psutil.NoSuchProcess:
            pass
    _, alive = psutil.wait_procs(children, timeout=5)
    for child in alive:
        child.kill()
    _, alive = psutil.wait_procs(alive, timeout=5)
    _need(not alive, "OWNED_CHILD_TERMINAL_NOT_VERIFIED")
    # A child spawned between snapshot and parent termination must invalidate
    # cleanup, rather than silently becoming an orphan or being name-killed.
    parents = {parent_pid, *(p.pid for p in children)}
    for p in psutil.process_iter(["ppid", "create_time"]):
        _need(not (p.info["ppid"] in parents and p.info["create_time"] >= parent_created),
              "OWNED_CHILD_SNAPSHOT_RACE_NOT_VERIFIED")
    return captured


def stop_owned_server():
    """Stop the Popen-owned parent and verified descendants; retain the cache."""
    global _OWNED_SERVER
    session = _OWNED_SERVER
    _need(type(session) is OwnedServerSession and session._issuer is _ISSUER, "OWNED_MODEL_SERVER_REQUIRED")
    children, parent_created = [], None
    if session.process.poll() is None:
        children, parent_created = _owned_child_processes(session)
        session.process.terminate()
        try:
            session.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            session.process.kill()
            session.process.wait(timeout=5)
    code = session.process.poll()
    _need(type(code) is int, "OWNED_MODEL_SERVER_TERMINAL_NOT_VERIFIED")
    # If an unexpected parent exit prevents ancestry capture, parent/listener
    # absence alone cannot prove descendants released their model memory.
    _need(parent_created is not None, "OWNED_CHILD_ANCESTRY_NOT_OBSERVED")
    stopped = _stop_owned_children(children, session.process.pid, parent_created)
    _OWNED_SERVER = None
    return {"server_pid": session.process.pid, "exit_code": code, "cache_preserved": True,
            "owned_children_stopped": stopped, "remaining_owned_children": 0}


def activate_locked_provider(model: str, timeout_seconds: float = 180) -> OllamaProvider:
    # _approved_sources checks approval before cache/native/HTTP I/O.
    try:
        files = _approved_sources()
        _need(model == MODEL, "APPROVED_MODEL_REQUIRED")
        root_value = os.environ.get("AEGIS_MODEL_CACHE_ROOT")
        _need(type(root_value) is str and Path(root_value).is_absolute(), "EXPLICIT_MODEL_CACHE_ROOT_REQUIRED")
        cache, session = _canonical_cache(root_value), _owned_server()
        _need(cache == session.cache_root, "SERVER_MODEL_CACHE_DIFFERS")
        manifest_path = cache / "manifests/registry.ollama.ai/library/qwen2.5/7b-instruct-q4_K_M"
        manifest_raw, manifest_identity = _read_pinned(manifest_path, 858, MANIFEST_SHA256, retain=True)
        manifest = _strict_json(manifest_raw.decode("utf-8", "strict"))
        _need(manifest == {"schemaVersion": 2, "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                           "config": CONFIG, "layers": LAYERS})
        files.append((manifest_path, manifest_identity))
        for descriptor in [CONFIG, *LAYERS]:
            path = cache / "blobs" / descriptor["digest"].replace(":", "-", 1)
            body, identity = _read_pinned(path, descriptor["size"], descriptor["digest"][7:], retain=descriptor == CONFIG)
            files.append((path, identity))
            if descriptor == CONFIG:
                config = _strict_json(body.decode("utf-8", "strict"))
                _need(type(config) is dict and config.get("model_family") == "qwen2" and
                      not {"remote_host", "remote_model"}.intersection(config))
        owner = _native_owner()
        _need(owner["pid"] == session.process.pid and Path(owner["path"]) == session.executable,
              "SERVER_PROCESS_NOT_OWNED")
        exe_path = Path(owner["path"])
        exe_size = _safe_stat(exe_path).st_size
        _need(exe_size <= 64 * 1024**2)
        _, exe_identity = _read_pinned(exe_path, exe_size, EXE_SHA256)
        files.append((exe_path, exe_identity))
        provider = OllamaProvider(model=model, timeout_seconds=timeout_seconds, enable_fallback=False)
        _http_identity(provider)
        _need(_native_owner() == owner)
        provider._runtime_identity = RuntimeIdentity(_ISSUER, tuple(files), owner.copy(), APPROVED_LOCK_SHA256, session)
        require_runtime_identity(provider)
        return provider
    except RuntimeActivationUnavailable:
        raise
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        raise RuntimeActivationUnavailable("LOCKED_RUNTIME_ACTIVATION_FAILED") from None
