"""Trusted CLI-owned Ollama lifetime, never entered by an HTTP request.

The caller enters this context before serving the app and installs only an
already-attested provider/nullcontext in the application. Existing activation
implements the approved whole-file pins, exact ownership, cache and cleanup.
No install, pull, version change, foreign-server adoption or automatic retry.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import shutil
import socket
import subprocess
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from analyzer.ai.providers.native_metrics import native_performance

ROOT = Path(__file__).resolve().parents[3]
_SESSION_LOCK = threading.Lock()
_POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
_LOCATION_PINS = {
    "client-package-review-01.private.json": "eb8cf8e4b8945d9edd4ce9320194782d9dc23f7a06bb4b1132f94fb5286481e9",
    "cache-path-discovery-01.private.json": "0ee6cad9328a0207b44a96c5cf49c216c7d00ac5f7b320f4b9c899af67fae270",
}


class _GenerateBudget:
    """Bound generate attempts atomically; a closed CLI lifetime permits none."""

    def __init__(self, maximum):
        if type(maximum) is not int or not 1 <= maximum <= 32:
            raise ValueError("EXPLICIT_NATIVE_REQUEST_LIMIT_REQUIRED")
        self.maximum, self.used, self.active = maximum, 0, True
        self._lock = threading.Lock()

    def reserve(self):
        with self._lock:
            if not self.active or self.used >= self.maximum:
                raise RuntimeError("EXPLICIT_NATIVE_REQUEST_LIMIT_REACHED")
            self.used += 1
            return self.used

    def remaining(self):
        with self._lock:
            return max(0, self.maximum - self.used) if self.active else 0

    def close(self):
        with self._lock:
            self.active = False


def _save(directory, name, value):
    with (directory / name).open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2, allow_nan=False)
        stream.write("\n")


def _digest_record(value, *, scope, ordinal):
    # Match the provider's JSON body encoder. A decoded response re-encoding
    # remains a different hash scope from captured HTTP response wire bytes.
    raw = json.dumps(value, allow_nan=False).encode()
    return {"schema_version": 2, "scope": scope, "ordinal": ordinal,
            "content_bytes": len(raw), "content_sha256": hashlib.sha256(raw).hexdigest(),
            "hash_scope": "OLLAMA_REQUEST_JSON_BODY_ENCODER_OUTPUT" if scope == "GENERATE_REQUEST_DIGEST_ONLY"
                          else "DECODED_RESPONSE_JSON_REENCODING_NOT_HTTP_WIRE_BYTES",
            "raw_content_saved": False}


def _native_completion(value):
    """Retain only fixed completion markers and a bounded byte count, no text."""
    data = value if type(value) is dict else {}
    reason = data.get("done_reason")
    reason = reason if type(reason) is str and reason in {"stop", "length", "load", "unload"} else "OTHER" if type(reason) is str else None
    response_bytes = None
    if type(data.get("response")) is str:
        try:
            size = len(data["response"].encode("utf-8"))
            response_bytes = size if size <= 65536 else None
        except UnicodeError:
            response_bytes = None
    return {"schema_version": 1, "scope": "NATIVE_COMPLETION_METADATA_ONLY",
            "done": data.get("done") if type(data.get("done")) is bool else None,
            "done_reason": reason, "response_utf8_bytes": response_bytes}


def _make_traced_transport(transport, *, directory, budget, receipt):
    """Inspect before reservation; persist digest-only future receipts."""
    from analyzer.ai.dispatch_security import (
        SecurityInspectionRejected,
        inspect_model_output,
        inspect_payload_input,
    )

    def save_rejection(error, kind):
        # Rejected attempts get their own create-only metadata record, never a
        # generation ordinal or plaintext payload. An audit write cannot cause
        # a rejected input to be sent or consume the generate budget.
        try:
            _save(directory, "dispatch-" + kind + "-blocked-" + uuid.uuid4().hex + ".private.json", error.audit)
        except (OSError, ValueError, TypeError):
            pass

    def trace_request(path, *, payload=None, timeout):
        if path != "/api/generate":
            return transport(path, payload=payload, timeout=timeout)
        try:
            input_check = inspect_payload_input(payload)
        except SecurityInspectionRejected as error:
            save_rejection(error, "input")
            raise
        request_record = _digest_record(payload, scope="GENERATE_REQUEST_DIGEST_ONLY", ordinal=None)
        ordinal = budget.reserve()
        receipt["generate_requests"] = ordinal
        request_record.update(ordinal=ordinal, inspection=input_check, stage="BEFORE_TRANSPORT")
        _save(directory, f"native-request-{ordinal:03d}.private.json", request_record)
        request_started = time.perf_counter()
        result = transport(path, payload=payload, timeout=timeout)
        client_request_ms = (time.perf_counter() - request_started) * 1000.0
        try:
            output_check = inspect_model_output(result.get("response") if type(result) is dict else None,
                completed=type(result) is dict and result.get("done") is True,
                identity_verified=False)
        except SecurityInspectionRejected as error:
            save_rejection(error, "output")
            raise
        response_record = _digest_record(result, scope="GENERATE_RESPONSE_DIGEST_ONLY", ordinal=ordinal)
        response_record.update(inspection=output_check, stage="AFTER_TRANSPORT_BEFORE_CALLER_VALIDATION",
            numeric_performance=native_performance(result, client_request_ms=client_request_ms),
            native_completion=_native_completion(result),
            client_request_measurement="UNDERLYING_TRANSPORT_CALL_ONLY")
        _save(directory, f"native-response-{ordinal:03d}.private.json", response_record)
        return result

    return trace_request


def _powershell(command):
    result = subprocess.run(
        [_POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", command],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if len(result.stdout) > 16384 or len(result.stderr) > 4096:
        raise RuntimeError("BOUNDED_LOCAL_OBSERVATION_REQUIRED")
    return json.loads(result.stdout.decode("utf-8-sig"))


def _resource_values():
    """Same host bytes as the ELK guard, without slow CIM/Storage startup."""
    if os.name != "nt":
        raise RuntimeError("WINDOWS_HOST_RESOURCE_OBSERVATION_REQUIRED")
    class Memory(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong),
                    *[(key, ctypes.c_ulonglong) for key in ("total", "available", "page_total", "page_available",
                                                           "virtual_total", "virtual_available", "extended")]]
    memory = Memory()
    memory.length = ctypes.sizeof(memory)
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)):
        raise RuntimeError("HOST_RESOURCE_OBSERVATION_UNAVAILABLE")
    return {"free_memory_bytes": memory.available, "free_drive_bytes": shutil.disk_usage("C:/").free}


def _resources(directory, name):
    row = _resource_values()
    row["observed_at_utc"] = datetime.now(UTC).isoformat()
    _save(directory, name, row)
    if (type(row.get("free_memory_bytes")) is not int or
            type(row.get("free_drive_bytes")) is not int or
            min(row["free_memory_bytes"], row["free_drive_bytes"]) < 8 * 1024**3):
        raise RuntimeError("RESOURCE_HEADROOM_BELOW_BOUND")
    return row


def _listeners():
    # Reuse the attestation's bounded IPv4+IPv6 IP Helper reader. Slow WMI/
    # PowerShell startup must not make an already-stopped owned PID look alive.
    from analyzer.ai.providers.activation import _Win32OwnerAPI

    rows = _Win32OwnerAPI().listeners()
    if type(rows) is not tuple or len(rows) > 16:
        raise RuntimeError("BOUNDED_LISTENER_OBSERVATION_REQUIRED")
    return [{"LocalAddress": socket.inet_ntop(socket.AF_INET if family == 2 else socket.AF_INET6, address),
             "LocalPort": port, "OwningProcess": pid} for family, address, port, pid in rows]


def _locations():
    values = {}
    for name, digest in _LOCATION_PINS.items():
        raw = (ROOT / "runtime/model-integration-2026-11-26" / name).read_bytes()
        if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != digest:
            raise RuntimeError("REVIEWED_RUNTIME_LOCATION_RECORD_CHANGED")
        values[name] = json.loads(raw)
    return (Path(values["client-package-review-01.private.json"]["path"]),
            Path(values["cache-path-discovery-01.private.json"]["resolved_cache"]))


def make_provider_session(output_dir: Path, *, max_generate_requests: int = 16, cpu_repack: bool = True):
    """Return a CLI lifetime factory; construction performs no native action.

    Use max_generate_requests=1 for the single root-run validation. An explicit
    interactive CLI preview may allow a finite set of later user-click requests.
    Do not install this factory itself as a request-time application callback.
    """
    if (not isinstance(output_dir, Path) or not output_dir.is_absolute() or
            type(max_generate_requests) is not int or not 1 <= max_generate_requests <= 32 or
            type(cpu_repack) is not bool):
        raise ValueError("EXPLICIT_BOUNDED_CLI_SESSION_REQUIRED")

    @contextmanager
    def provider_session():
        from analyzer.ai.providers import activation
        from analyzer.ai.providers.ollama_provider import OllamaProvider

        if not _SESSION_LOCK.acquire(blocking=False):
            raise RuntimeError("OWNED_CLI_MODEL_SESSION_BUSY")
        directory = None
        session = None
        start_attempted = False
        trace_pin = None
        original_pin_reader = activation._read_pinned
        previous_cache = os.environ.get("AEGIS_MODEL_CACHE_ROOT")
        receipt = {
            "scope": "TRUSTED_CLI_OWNED_FIXED_MODEL_LIFETIME_NOT_REQUEST_STARTED",
            "started_at_utc": datetime.now(UTC).isoformat(), "result": "BLOCKED",
            "generate_requests": 0, "additional_downloads": 0,
            "automatic_retries": 0, "max_generate_requests": max_generate_requests,
            "cpu_repack_requested": cpu_repack,
        }
        budget = _GenerateBudget(max_generate_requests)
        pins = []
        try:
            # The protected caller directory is fixed; no request chooses a path.
            parent = activation._canonical_cache(output_dir)
            directory = parent / ("model-session-" + datetime.now(UTC).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8])
            directory.mkdir()
            activation._canonical_cache(directory)
            before = _listeners()
            _save(directory, "listeners-before-01.private.json", before)
            if before or activation._OWNED_SERVER is not None:
                raise RuntimeError("MODEL_PORT_OR_OWNED_SESSION_ALREADY_IN_USE")
            _resources(directory, "resources-before-start-01.private.json")
            executable, cache = _locations()
            os.environ["AEGIS_MODEL_CACHE_ROOT"] = str(cache)

            def trace_pin(path, size, digest, **kwargs):
                result = original_pin_reader(path, size, digest, **kwargs)
                pins.append({"file_name": path.name, "bytes": size, "sha256": digest,
                             "result": "PASS", "scope": "ACTUAL_FULL_BYTE_READ_AND_DIGEST_EQUALITY"})
                return result

            activation._read_pinned = trace_pin
            start_attempted = True
            try:
                session = activation.start_locked_server(
                    executable=executable, cache_root=cache,
                    stdout_path=directory / "owned-model-server.private.stdout.log",
                    stderr_path=directory / "owned-model-server.private.stderr.log",
                    cpu_repack=cpu_repack,
                )
            except BaseException:
                # Existing activation records its Popen handle before closing
                # log files, so a close error may precede the function return.
                # Recover only that private in-process ownership record from
                # this admitted start; never find/adopt a process by its name.
                recorded = activation._OWNED_SERVER
                if (type(recorded) is activation.OwnedServerSession and
                        recorded.cache_root == cache.resolve(strict=True) and
                        recorded.executable == executable):
                    session = recorded
                    receipt["owned_handle_recorded_before_start_return"] = True
                raise
            receipt["owned_model_server_pid"] = session.process.pid
            metadata = OllamaProvider(model=activation.MODEL)
            deadline = time.monotonic() + 30
            while True:
                if session.process.poll() is not None:
                    raise RuntimeError("OWNED_SERVER_EXITED_BEFORE_READY")
                try:
                    version = metadata._request_json("/api/version", timeout=2)
                    if type(version) is dict and version.get("version") == activation.VERSION:
                        break
                except (RuntimeError, OSError, ValueError):
                    pass
                if time.monotonic() > deadline:
                    raise RuntimeError("OWNED_SERVER_START_TIMEOUT")
                time.sleep(0.5)
            _save(directory, "native-server-version-01.private.json", version)
            provider = activation.activate_locked_provider(activation.MODEL, timeout_seconds=300)
            _save(directory, "runtime-identity-01.private.json", provider.verified_identity_metadata())
            provider._request_json = _make_traced_transport(
                provider._request_json, directory=directory, budget=budget, receipt=receipt)
            provider.remaining_generate_requests = budget.remaining
            _resources(directory, "resources-before-inference-01.private.json")
            receipt["runtime_identity"] = provider.verified_identity_metadata()
            _save(directory, "native-file-pin-results-before-serving-01.private.json", pins)
            _save(directory, "session-started-01.private.json", receipt)
            yield provider
            receipt["result"] = "PASS"
            receipt["acceptance_scope"] = "OWNED_RUNTIME_LIFETIME_ONLY_NOT_OUTPUT_SEMANTIC_REVIEW"
        except BaseException as error:
            receipt["result"] = "FAIL" if receipt["generate_requests"] else "BLOCKED"
            receipt["error_type"] = type(error).__name__
            raise
        finally:
            budget.close()
            cleanup_error = None
            try:
                if session is not None:
                    if activation._OWNED_SERVER is not session:
                        raise RuntimeError("OWNED_MODEL_SESSION_IDENTITY_CHANGED")
                    receipt["owned_model_server_cleanup"] = activation.stop_owned_server()
                    after = _listeners()
                    receipt["listeners_after"] = after
                    if any(row.get("OwningProcess") == session.process.pid for row in after):
                        raise RuntimeError("OWNED_MODEL_LISTENER_REMAINS")
            except BaseException as error:  # noqa: BLE001 - Preserve cleanup uncertainty even during interruption.
                cleanup_error = error
                receipt["result"] = "BLOCKED"
                receipt["cleanup_error_type"] = type(error).__name__
            finally:
                if trace_pin is not None and activation._read_pinned is trace_pin:
                    activation._read_pinned = original_pin_reader
                elif trace_pin is not None:
                    receipt["result"] = "BLOCKED"
                    receipt["pin_observer_changed"] = True
                    cleanup_error = cleanup_error or RuntimeError("PIN_OBSERVER_CHANGED")
                if previous_cache is None:
                    os.environ.pop("AEGIS_MODEL_CACHE_ROOT", None)
                else:
                    os.environ["AEGIS_MODEL_CACHE_ROOT"] = previous_cache
                receipt["finished_at_utc"] = datetime.now(UTC).isoformat()
                receipt["start_attempted"] = start_attempted
                try:
                    if directory is not None:
                        _save(directory, "native-file-pin-results-01.private.json", pins)
                        _save(directory, "native-session-receipt-01.private.json", receipt)
                finally:
                    _SESSION_LOCK.release()
            if cleanup_error is not None:
                raise RuntimeError("OWNED_CLI_SESSION_CLEANUP_NOT_VERIFIED") from cleanup_error

    return provider_session
