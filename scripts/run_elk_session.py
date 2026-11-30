"""Explicit bounded lifecycle for three already prepared ELK containers.

This Windows host entry point neither provisions a stack nor renews a review.
Run in the foreground. A force-killed process/host cannot execute its finally
block; the guard is not a service, WORM record, or stronger crash guarantee.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from analyzer.evidence import decode_json_object
from dashboard.bootstrap import _local_path, _read_file
from dashboard.case_ai_review import _identity
from dashboard.elk_runtime import IMAGES

SCOPE = "PREPARED_EXISTING_ELK_BOUNDED_SESSION_ONLY"
NAMES = tuple(IMAGES)
STOP_ORDER = tuple(reversed(NAMES))
GIB = 1024**3
SOURCE_FILES = (
    "infrastructure/elk/approved-profile/docker-compose.yml",
    "infrastructure/elk/approved-profile/host-publishing.override.yml",
    "infrastructure/elk/approved-profile/es-bootstrap-secret.sh",
    "infrastructure/elk/approved-profile/config/logstash.yml",
    "infrastructure/elk/approved-profile/config/pipelines.yml",
    "infrastructure/elk/approved-profile/pipeline/wazuh.conf",
    "infrastructure/elk/approved-profile/pipeline/wazuh_fragment.rb",
    "infrastructure/elk/approved-profile/pipeline/metadata-sink.conf",
)
PRIVATE_FILES = ("es_config", "es_ca", "es_leaf", "es_leaf_key", "es_bootstrap_password",
    "kibana_config", "kibana_ca", "kibana_leaf", "kibana_leaf_key", "kibana_keystore",
    "logstash_keystore", "logstash_ca", "ingest_profile", "es_readiness_credentials", "kibana_readiness_credentials")
FIELDS = {"id": ".Id", "name": ".Name", "image": ".Config.Image", "user": ".Config.User",
    "privileged": ".HostConfig.Privileged", "memory": ".HostConfig.Memory",
    "restart": ".HostConfig.RestartPolicy.Name", "ports": ".HostConfig.PortBindings",
    "mounts": ".Mounts", "networks": ".NetworkSettings.Networks", "labels": ".Config.Labels",
    "running": ".State.Running", "state": ".State.Status"}
INSPECT = "{" + ",".join('"' + key + '":{{json ' + field + "}}" for key, field in FIELDS.items()) + "}"
ES_START_INSPECT = '{"id":{{json .Id}},"running":{{json .State.Running}},"started_at_utc":{{json .State.StartedAt}},"health":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}'
VOLUMES = {NAMES[0]: "soc-es81920-validation-data", NAMES[1]: "soc-kibana81920-data", NAMES[2]: "soc-logstash81920-data"}
TARGETS = {
    NAMES[0]: {"/usr/share/elasticsearch/data", "/usr/local/bin/aegis-bootstrap-secret.sh", "/usr/share/elasticsearch/config/elasticsearch.yml", "/usr/share/elasticsearch/config/reviewed-certs", "/run/secrets/es_bootstrap_password"},
    NAMES[1]: {"/usr/share/kibana/data", "/usr/share/kibana/config/kibana.yml", "/usr/share/kibana/config/kibana.keystore", "/usr/share/kibana/config/reviewed-certs"},
    NAMES[2]: {"/usr/share/logstash/data", "/var/ossec/logs", "/usr/share/logstash/pipeline", "/usr/share/logstash/config/logstash.yml", "/usr/share/logstash/config/pipelines.yml", "/usr/share/logstash/config/logstash.keystore", "/usr/share/logstash/config/es-ca.crt", "/run/secrets/wazuh_ingest_profile.json"},
}


class SessionUnavailable(ValueError):
    """Fixed reason codes only; no native errors, private paths or secrets."""


class StartupPending(OSError):
    """Finite retry with an allowlisted diagnostic, never an exception message."""
    def __init__(self, code, exception_class):
        allowed = {"STARTUP_TLS_CONNECTION_ENDED": {"SSLEOFError", "SSLZeroReturnError"},
            "STARTUP_HTTP_SERVICE_NOT_READY": {"HTTPError"}, "STARTUP_CONNECTION_NOT_READY": {"URLError"}}
        if code not in allowed or exception_class not in allowed[code]:
            raise SessionUnavailable("STARTUP_DIAGNOSTIC_INVALID")
        super().__init__(code)
        self.code, self.exception_class = code, exception_class


class StartupRejected(SessionUnavailable):
    def __init__(self, code, exception_class):
        allowed = {"STARTUP_TLS_REJECTED": {"SSLCertVerificationError", "SSLError"},
            "STARTUP_AUTHORIZATION_REJECTED": {"HTTPError"}, "STARTUP_RESPONSE_INVALID": {"HTTPError"}}
        if code not in allowed or exception_class not in allowed[code]:
            raise SessionUnavailable("STARTUP_DIAGNOSTIC_INVALID")
        super().__init__(code)
        self.exception_class = exception_class


def tls_outcome(error):
    if isinstance(error, ssl.SSLEOFError):
        raise StartupPending("STARTUP_TLS_CONNECTION_ENDED", "SSLEOFError") from None
    if isinstance(error, ssl.SSLZeroReturnError):
        raise StartupPending("STARTUP_TLS_CONNECTION_ENDED", "SSLZeroReturnError") from None
    if isinstance(error, ssl.SSLCertVerificationError):
        raise StartupRejected("STARTUP_TLS_REJECTED", "SSLCertVerificationError") from None
    raise StartupRejected("STARTUP_TLS_REJECTED", "SSLError") from None


def need(value, reason="INPUT_INVALID"):
    if not value:
        raise SessionUnavailable(reason)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def utc(value):
    if type(value) is str:
        value = datetime.fromisoformat(value)
    need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0))
    return value.astimezone(UTC)


def pinned(value, maximum=2 * 1024**2):
    need(type(value) is dict and set(value) == {"path", "sha256"} and
         type(value["sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", value["sha256"]))
    raw = _read_file(_local_path(value["path"]), maximum)
    need(hashlib.sha256(raw).hexdigest() == value["sha256"], "INPUT_PIN_CHANGED")
    return raw


def load_config(path, expected_sha256, *, now=None):
    """Local files only: hash/schema validation is not native preparation PASS."""
    value = decode_json_object(pinned({"path": str(path), "sha256": expected_sha256}, 65536))
    need(set(value) == {"schema_version", "scope", "deadline_utc", "docker_executable", "compose_env_file", "preparation", "receipt_directory"} and value["schema_version"] == 1 and type(value["schema_version"]) is int and value["scope"] == SCOPE)
    current = utc(datetime.now(UTC) if now is None else now)
    deadline = utc(value["deadline_utc"])
    need(current < deadline <= current + timedelta(hours=8), "DEADLINE_INVALID")
    need(_local_path(value["docker_executable"]["path"]).name.lower() == "docker.exe")
    pinned(value["docker_executable"], 256 * 1024**2)
    pinned(value["compose_env_file"], 65536)
    prepared = decode_json_object(pinned(value["preparation"], 65536))
    need(set(prepared) == {"schema_version", "scope", "prepared_at_utc", "valid_until_utc", "source_pins", "private_pins", "containers", "native_logstash_config_receipt"} and type(prepared["schema_version"]) is int and prepared["schema_version"] == 1 and prepared["scope"] == "EXPLICIT_ELK_STARTUP_PREPARATION_ONLY")
    need(utc(prepared["prepared_at_utc"]) <= current < deadline <= utc(prepared["valid_until_utc"]), "PREPARATION_EXPIRED")
    need(type(prepared["source_pins"]) is dict and set(prepared["source_pins"]) == set(SOURCE_FILES))
    for name, expected in prepared["source_pins"].items():
        pinned({"path": str(ROOT / name), "sha256": expected})
    need(type(prepared["private_pins"]) is dict and set(prepared["private_pins"]) == set(PRIVATE_FILES))
    for selected in prepared["private_pins"].values():
        pinned(selected)
    receipt = decode_json_object(pinned(prepared["native_logstash_config_receipt"], 65536))
    need(receipt.get("configuration_ok") is True and type(receipt.get("commands")) is list and
         any(type(row) is dict and row.get("step") == "native_logstash_config_test" and type(row.get("exit_code")) is int and row["exit_code"] == 0 for row in receipt["commands"]), "NATIVE_CONFIG_PREPARATION_MISSING")
    need(type(prepared["containers"]) is dict and set(prepared["containers"]) == set(NAMES))
    identities = []
    for selected in prepared["containers"].values():
        need(type(selected) is dict and set(selected) == {"container_id", "contract_sha256"} and
             all(type(v) is str and re.fullmatch(r"[a-f0-9]{64}", v) for v in selected.values()))
        identities.append(selected["container_id"])
    need(len(set(identities)) == 3)
    directory = _local_path(value["receipt_directory"])
    need(directory.is_dir(), "PRIVATE_RECEIPT_DIRECTORY_REQUIRED")
    return value, prepared


def contract(native, name, identity):
    """Selected immutable inspect contract; never includes environment values."""
    need(type(native) is dict and set(native) == set(FIELDS), "IDENTITY_UNAVAILABLE")
    labels = native["labels"]
    need(native["id"] == identity and native["name"] == "/" + name and native["image"] == IMAGES[name] and
         native["user"] == "1000:0" and native["privileged"] is False and native["restart"] == "no" and
         type(native["memory"]) is int and native["memory"] == (6, 2, 3)[NAMES.index(name)] * GIB and
         type(labels) is dict and labels.get("com.docker.compose.project") == "soc-elk81920" and labels.get("com.docker.compose.service") == name and
         type(native["networks"]) is dict and set(native["networks"]) == {"soc-elk81920-published-net"}, "CONTAINER_CONTRACT_CHANGED")
    ports = native["ports"] or {}
    expected = {} if name == NAMES[2] else {("9200/tcp" if name == NAMES[0] else "5601/tcp"): [{"HostIp": "127.0.0.1", "HostPort": "9201" if name == NAMES[0] else "5602"}]}
    need(ports == expected and type(native["mounts"]) is list and len(native["mounts"]) == len(TARGETS[name]), "CONTAINER_CONTRACT_CHANGED")
    mounts = []
    data = "/usr/share/" + ("elasticsearch" if name == NAMES[0] else "kibana" if name == NAMES[1] else "logstash") + "/data"
    for item in native["mounts"]:
        need(type(item) is dict and item.get("Destination") in TARGETS[name] and type(item.get("RW")) is bool and type(item.get("Source")) is str, "MOUNT_CONTRACT_CHANGED")
        target = item["Destination"]
        expected_volume = VOLUMES[name] if target == data else "docker_wazuh-manager-logs" if target == "/var/ossec/logs" else None
        need(item["RW"] is (target == data) and item.get("Type") == ("volume" if expected_volume else "bind") and (not expected_volume or item.get("Name") == expected_volume), "MOUNT_CONTRACT_CHANGED")
        mounts.append({"type": item["Type"], "source": item["Source"], "destination": target, "name": item.get("Name"), "rw": item["RW"]})
    need({item["destination"] for item in mounts} == TARGETS[name], "MOUNT_CONTRACT_CHANGED")
    need(type(native["running"]) is bool and native["state"] in {"created", "running", "paused", "restarting", "exited", "dead"}, "STATE_UNAVAILABLE")
    return {"id": identity, "name": name, "image": IMAGES[name], "user": native["user"], "memory": native["memory"], "privileged": False, "restart": "no", "ports": ports, "network": "soc-elk81920-published-net", "mounts": sorted(mounts, key=lambda row: row["destination"])}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


class StartupReadiness:
    """Fixed strict-TLS deployment observations; no default credential fallback."""
    def __init__(self, private):
        def authorization(selected):
            credentials = decode_json_object(pinned(selected, 8192))
            need(set(credentials) == {"username", "password"} and all(type(v) is str and 0 < len(v) <= 4096 for v in credentials.values()))
            return "Basic " + base64.b64encode((credentials["username"] + ":" + credentials["password"]).encode()).decode("ascii")

        self.targets = {}
        for name, url, credential, ca in ((NAMES[0], "https://localhost:9201", "es_readiness_credentials", "es_ca"), (NAMES[1], "https://localhost:5602", "kibana_readiness_credentials", "kibana_ca")):
            need(credential in private, "READINESS_CREDENTIALS_REQUIRED")
            auth = authorization(private[credential])
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cadata=pinned(private[ca], 131072).decode("ascii"))
            self.targets[name] = (url, auth, urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPSHandler(context=context)))

    def _get(self, name, path):
        url, authorization, opener = self.targets[name]
        request = urllib.request.Request(url + path, headers={"Authorization": authorization, "Accept": "application/json"})
        try:
            with opener.open(request, timeout=5) as response:
                raw = response.read(1024**2 + 1)
                need(response.status == 200 and len(raw) <= 1024**2, "STARTUP_RESPONSE_INVALID")
                return decode_json_object(raw)
        except urllib.error.HTTPError as error:
            if error.code in {401, 403}:
                raise StartupRejected("STARTUP_AUTHORIZATION_REJECTED", "HTTPError") from None
            if error.code in {502, 503, 504}:
                raise StartupPending("STARTUP_HTTP_SERVICE_NOT_READY", "HTTPError") from None
            raise StartupRejected("STARTUP_RESPONSE_INVALID", "HTTPError") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, ssl.SSLError):
                tls_outcome(error.reason)
            raise StartupPending("STARTUP_CONNECTION_NOT_READY", "URLError") from None
        except ssl.SSLError as error:
            tls_outcome(error)

    def __call__(self, name, deadline):
        if name == NAMES[0]:
            need(self._get(name, "/").get("version", {}).get("number") == "8.19.20", "VERSION_CHANGED")
            license_value = self._get(name, "/_license").get("license", {})
            expiry = license_value.get("expiry_date_in_millis")
            need(license_value.get("status") == "active" and license_value.get("type") == "trial" and type(expiry) is int and expiry > deadline.timestamp() * 1000, "LICENSE_PREPARATION_UNAVAILABLE")
            return self._get(name, "/_cluster/health").get("status") == "green"
        if name == NAMES[1]:
            value = self._get(name, "/api/status")
            need(value.get("version", {}).get("number") == "8.19.20", "VERSION_CHANGED")
            return value.get("status", {}).get("overall", {}).get("level") == "available"
        return True


def host_resources():
    need(os.name == "nt", "WINDOWS_HOST_REQUIRED")
    class Memory(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong), *[(key, ctypes.c_ulonglong) for key in ("total", "available", "page_total", "page_available", "virtual_total", "virtual_available", "extended")]]
    memory = Memory()
    memory.length = ctypes.sizeof(memory)
    need(ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(memory)), "RESOURCE_OBSERVATION_UNAVAILABLE")
    return {"free_ram": memory.available, "c_free": shutil.disk_usage("C:/").free, "i_free": shutil.disk_usage("I:/").free}


class WindowsLease:
    """One host-session owner for the same immutable three container IDs."""
    def __init__(self, containers):
        self.name = "Local\\AegisELKSession-" + digest({name: value["container_id"] for name, value in containers.items()})[:32]
        self.handle = None

    def __enter__(self):
        need(os.name == "nt", "WINDOWS_HOST_REQUIRED")
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        kernel.CreateMutexW.restype = ctypes.c_void_p
        kernel.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel.ReleaseMutex.argtypes = [ctypes.c_void_p]
        self.kernel = kernel
        ctypes.set_last_error(0)
        self.handle = kernel.CreateMutexW(None, True, self.name)
        if not self.handle or ctypes.get_last_error() == 183:
            if self.handle:
                kernel.CloseHandle(self.handle)
                self.handle = None
            raise SessionUnavailable("SESSION_ALREADY_OWNED")
        return self

    def __exit__(self, *_args):
        if self.handle:
            try:
                self.kernel.ReleaseMutex(self.handle)
            finally:
                self.kernel.CloseHandle(self.handle)
                self.handle = None


class Session:
    def __init__(self, config, prepared, *, runner=None, readiness=None, resources=None, clock=None, monotonic=None, sleeper=None, lease=None, stop_file=None):
        if stop_file is not None:
            need(isinstance(stop_file, Path) and stop_file.is_absolute() and ".." not in stop_file.parts and
                 stop_file.parent.is_dir() and not stop_file.parent.is_symlink() and
                 not stop_file.exists() and not stop_file.is_symlink(), "STOP_SIGNAL_PATH_INVALID")
        self.stop_file = stop_file
        self.config, self.prepared = config, prepared
        self.runner = runner
        self.resources, self.clock = resources or host_resources, clock or (lambda: datetime.now(UTC))
        self.monotonic, self.sleep = monotonic or time.monotonic, sleeper or time.sleep
        self.readiness = readiness
        self.deadline, self.previous = utc(config["deadline_utc"]), None
        self.started_at, self.started_tick = utc(self.clock()), self.monotonic()
        self.duration = (self.deadline - self.started_at).total_seconds()
        need(0 < self.duration <= 28800, "DEADLINE_INVALID")
        self.previous_tick = self.started_tick
        self.owned, self.failures, self.log, self.started = False, 0, None, set()
        self.es_started_at = None
        self.lease = lease if lease is not None else WindowsLease(prepared["containers"])
        self.binary_identity = _identity(_local_path(config["docker_executable"]["path"]).lstat())

    def emit(self, step, **values):
        try:
            recorded = utc(self.clock()).isoformat()
        except Exception:  # noqa: BLE001 - Preserve an unknown clock as null without raw diagnostics.
            recorded = None
        raw = (json.dumps({"step": step, "recorded_at_utc": recorded, **values}, sort_keys=True) + "\n").encode()
        need(self.log is not None and self.log.tell() + len(raw) <= 8 * 1024**2, "RECEIPT_UNAVAILABLE")
        self.log.write(raw)
        self.log.flush()
        os.fsync(self.log.fileno())

    def call(self, args, timeout=10):
        need(_identity(_local_path(self.config["docker_executable"]["path"]).lstat()) == self.binary_identity, "DOCKER_EXECUTABLE_CHANGED")
        env = {key: value for key, value in os.environ.items() if not key.startswith(("AEGIS_ELK_", "SOC_ELK_", "SOC_WAZUH_", "COMPOSE_", "DOCKER_"))}
        command = [self.config["docker_executable"]["path"], "--context", "desktop-linux", *args]
        options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL, "shell": False, "env": env, "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        if self.runner is not None:
            result = self.runner(command, **options, timeout=timeout, check=False)
            need(type(result.returncode) is int and result.returncode == 0 and type(result.stdout) is bytes and len(result.stdout) <= 1024**2, "NATIVE_COMMAND_UNAVAILABLE")
            return result.stdout
        process = subprocess.Popen(command, **options)
        received, done = [], threading.Event()

        def read():
            try:
                received.append(process.stdout.read(1024**2 + 1))
            except OSError:
                received.append(None)
            finally:
                done.set()

        worker = threading.Thread(target=read, daemon=True)
        try:
            worker.start()
            need(done.wait(timeout) and received and type(received[0]) is bytes and len(received[0]) <= 1024**2, "NATIVE_COMMAND_UNAVAILABLE")
            need(process.wait(timeout=1) == 0, "NATIVE_COMMAND_UNAVAILABLE")
            return received[0]
        finally:
            if process.poll() is None:
                process.kill()  # Only this bounded Docker CLI child, never a container/host process.
            process.wait(timeout=2)
            process.stdout.close()
            worker.join(timeout=1)

    def inspect(self, name):
        expected = self.prepared["containers"][name]
        native = decode_json_object(self.call(["inspect", "--format", INSPECT, expected["container_id"]]))
        need(digest(contract(native, name, expected["container_id"])) == expected["contract_sha256"], "CONTAINER_CONTRACT_CHANGED")
        return native

    def es_start_lifetime(self):
        identity = self.prepared["containers"][NAMES[0]]["container_id"]
        value = decode_json_object(self.call(["inspect", "--format", ES_START_INSPECT, identity]))
        need(set(value) == {"id", "running", "started_at_utc", "health"} and value["id"] == identity and value["running"] is True and
             type(value["started_at_utc"]) is str and 0 < len(value["started_at_utc"]) <= 40 and value["health"] in {None, "starting", "healthy", "unhealthy"}, "ES_START_OBSERVATION_UNAVAILABLE")
        utc(value["started_at_utc"])
        if self.es_started_at is None:
            self.es_started_at = value["started_at_utc"]
            self.emit("ES_START_LIFETIME_SELECTED", started_at_utc=self.es_started_at)
        need(value["started_at_utc"] == self.es_started_at, "ES_START_LIFETIME_CHANGED")
        return value

    def time_reason(self):
        try:
            now, tick = utc(self.clock()), self.monotonic()
            need(type(tick) in {int, float} and tick >= self.previous_tick, "MONOTONIC_CLOCK_INVALID")
        except Exception:  # noqa: BLE001 - An unknown clock cannot extend the session.
            return "CLOCK_UNAVAILABLE"
        if self.previous is not None and now < self.previous:
            return "CLOCK_ROLLBACK"
        self.previous, self.previous_tick = now, tick
        if now >= self.deadline or tick - self.started_tick >= self.duration:
            return "DEADLINE_REACHED"
        if self.stop_file is not None:
            try:
                if self.stop_file.exists() or self.stop_file.is_symlink():
                    return "STOP_REQUESTED"
            except OSError:
                return "STOP_SIGNAL_UNAVAILABLE"
        return None

    def observe(self, *, initial=False):
        reason = self.time_reason()
        if reason:
            return reason
        sample = self.resources()
        need(type(sample) is dict and set(sample) == {"free_ram", "c_free", "i_free"} and all(type(v) is int and v >= 0 for v in sample.values()), "RESOURCE_OBSERVATION_UNAVAILABLE")
        if sample["free_ram"] < (16 if initial else 5) * GIB or sample["c_free"] < 30 * GIB or sample["i_free"] < 15 * GIB:
            self.emit("RESOURCE_LIMIT_OBSERVED", **sample)
            return "RESOURCE_LIMIT"
        pinned(self.config["compose_env_file"], 65536)
        pinned(self.config["preparation"], 65536)
        for name, expected in self.prepared["source_pins"].items():
            pinned({"path": str(ROOT / name), "sha256": expected})
        for selected in self.prepared["private_pins"].values():
            pinned(selected)
        if not initial:
            for name in NAMES:
                need(self.inspect(name)["running"] is (name in self.started), "OWNED_PROCESS_STATE_CHANGED")
            raw = self.call(["exec", "--user", "1000:0", self.prepared["containers"][NAMES[0]]["container_id"], "du", "-sb", "/usr/share/elasticsearch/data"])
            parts = raw.decode("ascii").split()
            need(len(parts) == 2 and parts[0].isdigit() and parts[1] == "/usr/share/elasticsearch/data", "ES_DATA_OBSERVATION_UNAVAILABLE")
            sample["es_data_bytes"] = int(parts[0])
            if sample["es_data_bytes"] > GIB:
                self.emit("ES_DATA_LIMIT_OBSERVED", **sample)
                return "ES_ABSOLUTE_ONE_GIB_LIMIT"
        self.emit("OBSERVATION", **sample)
        return self.time_reason()

    def guard_step(self):
        failure_code = "GUARD_OBSERVATION_UNAVAILABLE"
        try:
            reason = self.observe()
            self.failures = 0
            return reason
        except SessionUnavailable as error:
            if str(error) in {"INPUT_PIN_CHANGED", "CONTAINER_CONTRACT_CHANGED", "MOUNT_CONTRACT_CHANGED", "DOCKER_EXECUTABLE_CHANGED"}:
                return str(error)
            if str(error) in {"RESOURCE_OBSERVATION_UNAVAILABLE", "OWNED_PROCESS_STATE_CHANGED", "ES_DATA_OBSERVATION_UNAVAILABLE", "NATIVE_COMMAND_UNAVAILABLE"}:
                failure_code = str(error)
        except Exception:  # noqa: BLE001 - Never substitute a missing observation with zero.
            failure_code = "GUARD_OBSERVATION_UNAVAILABLE"
        self.failures += 1
        self.emit("OBSERVATION_UNAVAILABLE", failure_code=failure_code, consecutive_failures=self.failures)
        return "OBSERVATION_FAILED_THREE_TIMES" if self.failures >= 3 else None

    def stop(self):
        results = []
        for name in STOP_ORDER:
            verified, failure_code = False, None
            try:
                native = self.inspect(name)
                if native["running"]:
                    self.call(["stop", "--time", "90", self.prepared["containers"][name]["container_id"]], timeout=100)
                verified = self.inspect(name)["running"] is False
            except Exception:  # noqa: BLE001 - Stop one exact owner at most once, continue other owners.
                failure_code = "STOP_OR_POSTCHECK_UNAVAILABLE"
            if not verified and failure_code is None:
                failure_code = "STOP_POSTCHECK_NOT_STOPPED"
            results.append({"name": name, "observed_stopped": verified, "failure_code": failure_code})
        return results

    def run(self):
        """One foreground session; no retries of start/stop or automatic renewal."""
        reason, stops = "STARTUP_UNAVAILABLE", []
        receipt = _local_path(self.config["receipt_directory"]) / "session-events.private.jsonl"
        with self.lease, receipt.open("xb") as stream:
            self.log = stream
            try:
                self.emit("SESSION_SELECTED", deadline_utc=self.deadline.isoformat(), container_contracts=self.prepared["containers"], source_pins=self.prepared["source_pins"])
                need(self.observe(initial=True) is None, "STARTUP_RESOURCE_OR_DEADLINE_REJECTED")
                need(all(self.inspect(name)["running"] is False for name in NAMES), "EXISTING_SESSION_OR_PROCESS_RUNNING")
                self.call(["compose", "--project-name", "soc-elk81920", "--env-file", self.config["compose_env_file"]["path"], "-f", str(ROOT / SOURCE_FILES[0]), "-f", str(ROOT / SOURCE_FILES[1]), "--profile", "elk-review", "config", "--quiet"])
                readiness = self.readiness or StartupReadiness(self.prepared["private_pins"])
                self.owned = True
                for name in NAMES:
                    need(self.time_reason() is None, "STARTUP_DEADLINE_REACHED")
                    self.call(["start", self.prepared["containers"][name]["container_id"]])
                    started_tick = self.monotonic()
                    self.started.add(name)
                    self.emit("STARTED", name=name)
                    # Native cold Kibana plugin setup can exceed two minutes.
                    # This remains bounded by the overall deadline and every
                    # unchanged resource/TLS/authentication guard observation.
                    until = started_tick + (240 if name == NAMES[1] else 120)
                    barrier_reported = False
                    while True:
                        reason = self.time_reason()
                        need(reason is None, reason if reason in {"STOP_REQUESTED", "STOP_SIGNAL_UNAVAILABLE"} else "STARTUP_READINESS_UNAVAILABLE")
                        need(self.monotonic() < until, "STARTUP_READINESS_UNAVAILABLE")
                        reason = self.guard_step()
                        need(reason is None, "STARTUP_DEADLINE_REACHED" if reason == "DEADLINE_REACHED" else reason or "STARTUP_UNAVAILABLE")
                        if self.failures:
                            self.sleep(2)
                            continue
                        if name == NAMES[0]:
                            lifetime = self.es_start_lifetime()
                            if self.monotonic() - started_tick < 60 or lifetime["health"] != "healthy":
                                self.sleep(2)
                                continue
                            if not barrier_reported:
                                self.emit("ES_START_BARRIER_READY", elapsed_seconds=round(self.monotonic() - started_tick, 3), started_at_utc=self.es_started_at,
                                    health="healthy", scope="CANONICAL_TLS_401_CHECK_NOT_AUTHENTICATED_READINESS")
                                barrier_reported = True
                        try:
                            if readiness(name, self.deadline):
                                if name == NAMES[0]:
                                    need(self.es_start_lifetime()["health"] == "healthy", "ES_START_HEALTH_CHANGED")
                                self.emit("STARTUP_READY", name=name)
                                break
                        except (OSError, urllib.error.URLError) as error:
                            self.emit("STARTUP_PENDING", name=name,
                                failure_code=error.code if isinstance(error, StartupPending) else "TRANSIENT_CONNECTION_OR_SERVICE_NOT_READY",
                                exception_class=error.exception_class if isinstance(error, StartupPending) else "OSError")
                        reason = self.time_reason()
                        need(reason is None, reason if reason in {"STOP_REQUESTED", "STOP_SIGNAL_UNAVAILABLE"} else "STARTUP_READINESS_UNAVAILABLE")
                        need(self.monotonic() < until, "STARTUP_READINESS_UNAVAILABLE")
                        self.sleep(2)
                while True:
                    reason = self.guard_step()
                    if reason:
                        break
                    self.sleep(10)
            except KeyboardInterrupt:
                reason = "INTERRUPTED"
            except SessionUnavailable as error:
                reason = str(error)
                if isinstance(error, StartupRejected):
                    self.emit("STARTUP_REJECTED", failure_code=reason, exception_class=error.exception_class)
            except Exception:  # noqa: BLE001 - No native errors or credential reflection.
                reason = "SESSION_UNAVAILABLE"
            finally:
                if self.owned:
                    stops = self.stop()
                self.emit("ENDED", reason=reason, owned=self.owned, stops=stops)
        return {"scope": SCOPE, "status": "STOPPED" if self.owned and len(stops) == 3 and all(row["observed_stopped"] for row in stops) else "BLOCKED", "reason": reason, "owned": self.owned, "stops": stops, "model_calls": 0, "security_response_actions": 0, "acceptance": "NOT_SOC_PIPELINE_ACCEPTANCE"}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "run"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--expected-sha256", required=True)
    parser.add_argument("--stop-file", type=Path, help="Optional absent absolute local signal for orderly owned-container shutdown")
    arguments = parser.parse_args(argv)
    try:
        config, prepared = load_config(arguments.config, arguments.expected_sha256)
        if arguments.mode == "check":
            result = {"scope": SCOPE, "status": "LOCAL_INPUTS_PINNED_ONLY", "docker_calls": 0, "runtime_verified": False}
        else:
            need(os.name == "nt", "WINDOWS_HOST_REQUIRED")
            result = Session(config, prepared, stop_file=arguments.stop_file).run()
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result["status"] == "LOCAL_INPUTS_PINNED_ONLY" or result["status"] == "STOPPED" and result["reason"] in {"DEADLINE_REACHED", "STOP_REQUESTED"} else 2
    except Exception:  # noqa: BLE001 - CLI must never print underlying private failures.
        print(json.dumps({"scope": SCOPE, "status": "BLOCKED", "reason": "ELK_SESSION_INPUT_OR_EXECUTION_UNAVAILABLE"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
