"""Explicit local ELK process/counter observations, separate from alert admission.

Only the trusted host selects the executable, exact container IDs and review
expiry. No HTTP input selects a command, container, endpoint or path. Node
counters describe the observed Logstash lifetime, not unique events, successful
security detection, indexing latency, losslessness or collector health PASS.
"""
from __future__ import annotations

import re
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

from analyzer.evidence import decode_json_object

SCOPE = "LOCAL_ELK_COLLECTOR_RUNTIME_ONLY"
MAX_STDOUT_BYTES = 128 * 1024
IMAGES = {
    "soc-elasticsearch-81920": "docker.elastic.co/elasticsearch/elasticsearch:8.19.20@sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52",
    "soc-kibana-81920": "docker.elastic.co/kibana/kibana:8.19.20@sha256:bdbe9b2af8d999919475effb0d65c00e993f2898dd13aebe98c76882c53bb13b",
    "soc-logstash-81920": "docker.elastic.co/logstash/logstash:8.19.20@sha256:9b4c730b154c3137f88b3fb45fbaca23225d627c88f2501d0f3490b0797075aa",
}
PIPELINES = ("wazuh-alert-metadata-ingress", "wazuh-alert-metadata-sink")
OUTPUTS = ("reviewed_wazuh_create_only", "reviewed_wazuh_digest_error_create_only")
EVENT_KEYS = ("in", "out", "filtered", "duration_in_millis", "queue_push_duration_in_millis")
DOCUMENT_KEYS = ("successes", "non_retryable_failures", "retryable_failures", "dlq_routed")
BULK_KEYS = ("successes", "with_errors", "failures")
INSPECT_FORMAT = "|".join("{{json " + field + "}}" for field in (
    ".Id", ".Name", ".Config.Image", ".State.Running", ".State.Status", ".State.StartedAt"))
LIMITATIONS = [
    "Docker running은 프로세스 관측이며 서비스·수집 정상 PASS가 아닙니다.",
    "카운터는 해당 Logstash 실행 누계입니다. pipeline out·bulk 성공은 개별 ES 저장 성공과 다릅니다.",
    "memory queue 수량·크기는 formatter 기본0을 계측값으로 사용하지 않고 미계측으로 표시합니다.",
    "duration은 worker 처리·queue 대기 누계이며 ES 인덱싱 지연시간이 아닙니다.",
    "파싱 오류·ES 출력 거부·전체 오류 수는 이 응답에서 합산하지 않습니다. 오류 출력의 저장 건수는 원천 경보가 아닙니다.",
    "non_retryable_failures에는 중복409가, retryable_failures에는 재시도가 포함될 수 있습니다. dlq_routed는 보관 성공을 증명하지 않습니다.",
]


def _need(value):
    if not value:
        raise ValueError("ELK_RUNTIME_OBSERVATION_UNAVAILABLE")


def _utc(value):
    _need(type(value) is datetime and value.tzinfo is not None and value.utcoffset() == timedelta(0))
    return value.astimezone(UTC)


def _stamp(value):
    return value.isoformat().replace("+00:00", "Z") if value is not None else None


def _number(value):
    _need(value is None or type(value) is int and 0 <= value <= 2**53 - 1)
    return value


def _counters(value, keys):
    _need(value is None or type(value) is dict)
    value = value or {}
    return {key: _number(value.get(key)) for key in keys}


def _empty(status="NOT_CONFIGURED", observed=None):
    return {"schema_version": 1, "scope": SCOPE, "status": status,
        "observed_at_utc": _stamp(observed), "expires_at_utc": None,
        "components": [], "logstash": {"status": "UNAVAILABLE", "pipelines": [], "outputs": [],
            "error_counts_status": "NOT_COLLECTED"}, "limitations": list(LIMITATIONS),
        "model_calls": 0, "actions_created": 0}


def _stats(value):
    _need(value.get("version") == "8.19.20" and value.get("name") == "soc-logstash-81920")
    pipelines = value.get("pipelines")
    _need(type(pipelines) is dict and set(pipelines) == set(PIPELINES))
    selected = []
    for identity in PIPELINES:
        native = pipelines[identity]
        _need(type(native) is dict)
        queue = native.get("queue")
        _need(type(queue) is dict and queue.get("type") in {"memory", "persisted"})
        persisted = queue["type"] == "persisted"
        # v8.19.20 creates zero-shaped memory queue values even without depth
        # measurements. Only persisted queue values have this measurement scope.
        measured = persisted and any(queue.get(key) is not None for key in
                                    ("events_count", "queue_size_in_bytes", "max_queue_size_in_bytes"))
        selected.append({"id": identity, "events": _counters(native.get("events"), EVENT_KEYS),
            "queue": {"type": queue["type"], "measurement_status": "AVAILABLE" if measured else "NOT_MEASURED",
                **{key: _number(queue.get(key)) if persisted else None for key in
                   ("events_count", "queue_size_in_bytes", "max_queue_size_in_bytes")}}})
    plugins = pipelines[PIPELINES[1]].get("plugins")
    _need(type(plugins) is dict and type(plugins.get("outputs")) is list and len(plugins["outputs"]) <= 16)
    outputs = []
    for identity in OUTPUTS:
        matching = [row for row in plugins["outputs"] if type(row) is dict and row.get("id") == identity]
        _need(len(matching) == 1 and matching[0].get("name") == "elasticsearch")
        native = matching[0]
        bulk = native.get("bulk_requests")
        projected = _counters(bulk, BULK_KEYS)
        responses = bulk.get("responses") if bulk is not None else None
        _need(responses is None or type(responses) is dict and len(responses) <= 32)
        projected["responses"] = None
        if responses is not None:
            _need(all(type(key) is str and re.fullmatch(r"[1-5][0-9]{2}", key) for key in responses))
            projected["responses"] = {key: _number(responses[key]) for key in sorted(responses)}
        outputs.append({"id": identity, "events": _counters(native.get("events"),
            ("in", "out", "duration_in_millis")), "documents": _counters(native.get("documents"), DOCUMENT_KEYS),
            "bulk_requests": projected})
    return {"status": "AVAILABLE", "pipelines": selected, "outputs": outputs,
            "error_counts_status": "NOT_COLLECTED"}


class FixedDockerElkRuntimeReader:
    """No service control or source/index reads; constructor performs no probe."""

    def __init__(self, docker_executable: Path, container_ids: dict, review_expires_at: datetime,
                 *, runner=None, clock=None):
        _need(isinstance(docker_executable, Path) and docker_executable.is_absolute() and
              docker_executable.is_file() and not docker_executable.is_symlink())
        _need(type(container_ids) is dict and set(container_ids) == set(IMAGES) and
              all(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value) for value in container_ids.values()) and
              len(set(container_ids.values())) == 3)
        self._docker = docker_executable
        self._ids = tuple((name, container_ids[name]) for name in IMAGES)
        self._expiry = _utc(review_expires_at)
        self._runner = runner
        self._clock = clock or (lambda: datetime.now(UTC))
        self._previous = None
        self._clock_failed = False
        self._lock = threading.Lock()
        self._now()

    def _now(self):
        now = _utc(self._clock())
        if self._previous is not None and now < self._previous:
            self._clock_failed = True
        _need(not self._clock_failed and now < self._expiry)
        self._previous = now
        return now

    def _run(self, arguments):
        command = [str(self._docker), "--context", "desktop-linux", *arguments]
        options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.PIPE, "stderr": subprocess.DEVNULL,
                   "shell": False, "creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        if self._runner is not None:
            result = self._runner(command, **options, timeout=4, check=False)
            _need(result.returncode == 0 and type(result.stdout) is bytes and 0 < len(result.stdout) <= MAX_STDOUT_BYTES)
            return result.stdout
        # Bound the actual pipe, not merely the size after communicate() has
        # buffered a response. Only this short-lived Docker CLI child is stopped.
        process = subprocess.Popen(command, **options)
        finished = threading.Event()
        result = []

        def receive():
            try:
                raw = bytearray()
                while len(raw) <= MAX_STDOUT_BYTES:
                    part = process.stdout.read(min(4096, MAX_STDOUT_BYTES + 1 - len(raw)))
                    if not part:
                        break
                    raw.extend(part)
                result.append(bytes(raw))
            except OSError:
                result.append(None)
            finally:
                finished.set()

        thread = threading.Thread(target=receive, daemon=True)
        try:
            thread.start()
            _need(finished.wait(4) and result and type(result[0]) is bytes and
                  0 < len(result[0]) <= MAX_STDOUT_BYTES)
            _need(process.wait(timeout=1) == 0)
            return result[0]
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=2)
            process.stdout.close()
            thread.join(timeout=1)

    def _inspect(self):
        raw = self._run(["inspect", "--format", INSPECT_FORMAT, *(identity for _, identity in self._ids)])
        lines = raw.splitlines()
        _need(len(lines) == 3)
        result = []
        for (name, identity), line in zip(self._ids, lines, strict=True):
            fields = [decode_json_object(b'{"v":' + item + b'}')["v"] for item in line.split(b"|")]
            _need(len(fields) == 6)
            actual_id, actual_name, image, running, status, started = fields
            _need(actual_id == identity and actual_name == "/" + name and image == IMAGES[name] and
                  type(running) is bool and type(status) is str and status in {"created", "running", "paused", "restarting", "removing", "exited", "dead"} and
                  type(started) is str and len(started) <= 40)
            stamp = datetime.fromisoformat(started)
            _need(stamp.tzinfo is not None and stamp.utcoffset() == timedelta(0))
            result.append({"name": name, "container_id": identity, "image": image, "running": running,
                           "status": status, "started_at_utc": started})
        return result

    def read(self):
        if not self._lock.acquire(blocking=False):
            return _empty("UNAVAILABLE")
        try:
            now = self._now()
            result = _empty("UNAVAILABLE", now)
            components = self._inspect()
            result["components"] = components
            result["status"] = "PARTIAL"
            if components[2]["running"]:
                raw = self._run(["exec", "--user", "1000:0", self._ids[2][1], "/usr/bin/curl",
                    "--silent", "--show-error", "--fail", "--connect-timeout", "1", "--max-time", "3",
                    "--max-filesize", str(MAX_STDOUT_BYTES), "http://127.0.0.1:9600/_node/stats/pipelines"])
                result["logstash"] = _stats(decode_json_object(raw))
                # A restart between the two reads cannot bind counters to old
                # process observations. Same exact container IDs are not enough.
                _need(self._inspect() == components)
                result["status"] = "AVAILABLE"
            now = self._now()
            result["observed_at_utc"] = _stamp(now)
            result["expires_at_utc"] = _stamp(min(now + timedelta(seconds=60), self._expiry))
            return result
        except Exception:  # noqa: BLE001 - Never return native errors, response bodies, paths or credentials.
            return _empty("UNAVAILABLE")
        finally:
            self._lock.release()


_reader = None
_selection_lock = threading.RLock()


def build_elk_runtime(selection, docker_executable):
    """Parse only the explicit trusted-host selection; no executable probe."""
    _need(type(selection) is dict and set(selection) == {"container_ids", "review_expires_at"} and
          type(selection["review_expires_at"]) is str)
    return FixedDockerElkRuntimeReader(docker_executable, selection["container_ids"],
        datetime.fromisoformat(selection["review_expires_at"]))


def configure_elk_runtime(reader=None):
    """Trusted assembly only; no probe, secret selection, thread or background IO."""
    global _reader
    _need(reader is None or type(reader) is FixedDockerElkRuntimeReader)
    with _selection_lock:
        _reader = reader


def get_elk_runtime():
    with _selection_lock:
        selected = _reader
    if selected is None:
        return _empty()
    result = selected.read()
    with _selection_lock:
        return result if _reader is selected else _empty("UNAVAILABLE")
