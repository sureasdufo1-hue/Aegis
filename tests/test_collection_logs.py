"""Synthetic fixed-command reader contracts; no real Docker or runtime gate."""
import json
import os
import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from dashboard import collection_logs as module
from dashboard.collection_logs import CONTAINERS, IMAGES, FixedDockerWazuhLogReader

NOW = datetime(2026, 11, 28, 5, 0, tzinfo=UTC)


def encoded(value):
    return json.dumps(value).encode()


def inspect_output(drift=False):
    rows = []
    for name in CONTAINERS:
        image = "wazuh/wazuh-manager:latest" if drift and name == CONTAINERS[0] else IMAGES[name]
        rows.append("|".join(json.dumps(item) for item in
                             ("/" + name, image, True, "running", "2026-11-28T04:00:00Z")))
    return ("\n".join(rows) + "\n").encode()


def tail_output(message="SYNTHETIC observed signature", timestamp="2026-11-28T04:59:00Z"):
    row = {"id": "a" * 64, "channel": "ALERT_METADATA", "timestamp_text": timestamp,
           "agent_id": "001", "agent_name": "soc-sensor", "rule_id": "100102", "rule_level": 10,
           "component": None, "level": None, "message": message}
    operation = {"id": "b" * 64, "channel": "MANAGER_OPERATIONAL", "timestamp_text": "2026/11/28 04:59:00",
                 "agent_id": None, "agent_name": None, "rule_id": None, "rule_level": None,
                 "component": "wazuh-agentlessd", "level": "INFO", "message": "SYNTHETIC collector message"}
    return encoded({"sources": [{"channel": "ALERT_METADATA", "status": "AVAILABLE", "bytes": 123, "returned": 1},
                                {"channel": "MANAGER_OPERATIONAL", "status": "AVAILABLE", "bytes": 65536, "returned": 1}],
                    "rows": [row, operation]})


AGENTS = b"Wazuh agent_control. List of available agents:\n   ID: 000, Name: soc-wazuh-manager (server), IP: 127.0.0.1, Active/Local\n   ID: 001, Name: soc-sensor, IP: any, Disconnected\n   ID: 002, Name: soc-victim, IP: any, Disconnected\n"


@pytest.fixture
def system(tmp_path, monkeypatch):
    executable = tmp_path / "docker.exe"
    executable.write_bytes(b"SYNTHETIC_EXECUTABLE_NOT_RUN")
    outputs, calls = [inspect_output(), tail_output(), AGENTS], []

    def run(argv, **kwargs):
        calls.append((argv, kwargs))
        value = outputs.pop(0)
        if isinstance(value, Exception):
            raise value
        return SimpleNamespace(returncode=1 if value is None else 0, stdout=value or b"")

    monkeypatch.setattr(module.subprocess, "run", run)
    monkeypatch.setattr(module, "_now", lambda: NOW)
    return FixedDockerWazuhLogReader(executable), outputs, calls, executable


def test_fixed_three_commands_do_not_allow_caller_paths_or_raw_fields(system):
    reader, _, calls, executable = system
    result = reader.read()
    assert result["status"] == "AVAILABLE" and result["schema_version"] == 1
    assert len(calls) == 3 and all(call[0][0] == str(executable) for call in calls)
    assert calls[0][0][1:] == ["inspect", "--format", module.INSPECT_FORMAT, *CONTAINERS]
    assert calls[1][0][1:] == ["exec", CONTAINERS[0], "/var/ossec/framework/python/bin/python3", "-c", module.TAIL_PROGRAM]
    assert calls[2][0][1:] == ["exec", CONTAINERS[0], "/var/ossec/bin/agent_control", "-l"]
    assert all(call[1]["shell"] is False and call[1]["timeout"] == 4 for call in calls)
    assert all(call[1]["stderr"] == subprocess.DEVNULL for call in calls)
    assert ".Config.Env" not in module.INSPECT_FORMAT and ".State.Health" not in module.INSPECT_FORMAT
    # The child may privately match a fixed SSH message. Its public output must
    # still withhold raw fields; executed-tail auth tests cover that boundary.
    assert "full_log" not in json.dumps(result)
    assert result["expires_at_utc"] == "2026-11-28T05:01:00Z"
    assert [item["status"] for item in result["agents"]] == ["Active/Local", "Disconnected", "Disconnected"]
    assert result["model_calls"] == result["actions_created"] == 0
    assert all(row["source_review"] == "NOT_VERIFIED" and row["counts_as_accepted_alert"] is False for row in result["rows"])
    with pytest.raises(TypeError):
        reader.read(path="/etc/private", command="anything")


def test_aware_recent_historical_and_naive_time_never_fabricate_current_admission(system):
    reader, outputs, _, _ = system
    outputs[1] = tail_output(timestamp="2026-11-26T10:53:43.474708+0000")
    result = reader.read()
    assert result["rows"][0]["time_scope"] == "HISTORICAL"
    assert result["rows"][0]["timestamp_utc"] == "2026-11-26T10:53:43.474708Z"
    assert result["rows"][1]["timestamp_text"] == "2026/11/28 04:59:00"
    assert result["rows"][1]["timestamp_utc"] is None
    assert result["rows"][1]["time_scope"] == "TIME_UNVERIFIED"


@pytest.mark.parametrize("message", ["password=SYNTHETIC_SECRET", "reading /var/ossec/etc/private", "token=" + "x" * 50, "x" * 3000])
def test_sensitive_or_oversize_text_is_withheld_without_echo(system, message):
    reader, outputs, _, _ = system
    outputs[1] = tail_output(message=message)
    result = reader.read()
    assert result["rows"][0]["message"] is None and result["rows"][0]["message_withheld"] is True
    assert message not in json.dumps(result)


def test_missing_message_stays_none_without_asserting_sensitive_text(system):
    reader, outputs, _, _ = system
    outputs[1] = tail_output(message=None)
    row = reader.read()["rows"][0]
    assert row["message"] is None and row["message_withheld"] is False


@pytest.mark.parametrize("message", ['full_log: SYNTHETIC_RAW_EVENT', 'payload="SYNTHETIC_PACKET"',
                                      'event.original = SYNTHETIC_RAW', 'decoder dump: {"timestamp":"SYNTHETIC_RAW"}',
                                      '["SYNTHETIC_RAW_ARRAY"]'])
def test_operational_message_cannot_reflect_raw_dump_fields(system, message):
    reader, outputs, _, _ = system
    value = json.loads(tail_output())
    value["rows"][1]["message"] = message
    outputs[1] = encoded(value)
    row = reader.read()["rows"][1]
    assert row["message"] is None and row["message_withheld"] is True
    assert message not in json.dumps(row)


def test_failed_source_is_not_reported_as_available_empty_or_cached_fallback(system):
    reader, outputs, calls, _ = system
    outputs[1] = None
    first = reader.read()
    assert first["status"] == "PARTIAL" and first["rows"] == []
    assert [source["status"] for source in first["sources"][1:3]] == ["UNAVAILABLE", "UNAVAILABLE"]
    outputs[:] = [None, None, None]
    second = reader.read()
    assert second["status"] == "UNAVAILABLE" and second["rows"] == second["agents"] == []
    assert all(item["running"] is None for item in second["components"])
    assert len(calls) == 6


def test_absent_and_valid_empty_sources_are_distinct(system):
    reader, outputs, _, _ = system
    outputs[1] = encoded({"sources": [{"channel": "ALERT_METADATA", "status": "ABSENT", "bytes": None, "returned": 0},
                                      {"channel": "MANAGER_OPERATIONAL", "status": "AVAILABLE", "bytes": 0, "returned": 0}], "rows": []})
    result = reader.read()
    assert result["status"] == "PARTIAL"
    assert result["sources"][1]["status"] == "ABSENT" and result["sources"][2]["status"] == "AVAILABLE"


@pytest.mark.parametrize("failure", [b"x" * (module.MAX_STDOUT_BYTES + 1), b'{"full_log":"SYNTHETIC_RAW"}', subprocess.TimeoutExpired("SYNTHETIC", 4)], ids=["oversize", "wrong-shape", "timeout"])
def test_output_bound_bad_shape_or_timeout_fails_without_raw_echo(system, failure):
    reader, outputs, _, _ = system
    outputs[1] = failure
    result = reader.read()
    assert result["status"] == "PARTIAL" and result["rows"] == []
    assert "SYNTHETIC_RAW" not in json.dumps(result)


def test_version_drift_is_visible_without_upgrading_or_reading_environment(system):
    reader, outputs, _, _ = system
    outputs[0] = inspect_output(drift=True)
    result = reader.read()
    assert result["status"] == "PARTIAL"
    assert result["components"][0]["image"] == "wazuh/wazuh-manager:latest"
    assert any("4.14.7" in value for value in result["limitations"])


def test_trusted_launcher_must_supply_an_existing_absolute_executable(tmp_path):
    with pytest.raises(ValueError, match="EXPLICIT_DOCKER"):
        FixedDockerWazuhLogReader(tmp_path / "missing.exe")
    with pytest.raises(ValueError, match="EXPLICIT_DOCKER"):
        FixedDockerWazuhLogReader("docker.exe")


def test_fixed_tail_parser_uses_last_bounded_bytes_and_never_returns_invalid_or_raw_event(tmp_path, monkeypatch, capsys):
    alerts, operations = tmp_path / "alerts.json", tmp_path / "ossec.log"
    alerts.write_bytes(b"{BROKEN_SYNTHETIC_RAW_SECRET}\n" + encoded({
        "timestamp": "2026-11-26T10:53:43Z", "agent": {"id": "001", "name": "soc-sensor"},
        "rule": {"id": "100102", "level": 10, "description": "SYNTHETIC selected metadata"},
        "full_log": "SYNTHETIC_RAW_FULL_LOG", "data": {"payload": "SYNTHETIC_RAW_PAYLOAD"}}) + b"\n")
    operations.write_bytes(b"SYNTHETIC_OLD_PREFIX\n" * 4000 +
                           b"2026/11/28 04:59:00 wazuh-modulesd:syscollector: INFO: SYNTHETIC final line\n")
    original_open = os.open
    fixed = {"/var/ossec/logs/alerts/alerts.json": alerts, "/var/ossec/logs/ossec.log": operations}

    def bounded_open(path, flags):
        assert path in fixed and flags & os.O_WRONLY == 0
        return original_open(fixed[path], flags)

    monkeypatch.setattr(os, "open", bounded_open)
    exec(module.TAIL_PROGRAM, {})  # noqa: S102 - fixed repository program over temporary fixtures only
    text = capsys.readouterr().out
    assert len(text.encode()) <= module.MAX_STDOUT_BYTES
    assert not any(value in text for value in ("SYNTHETIC_RAW_FULL_LOG", "SYNTHETIC_RAW_PAYLOAD", "BROKEN_SYNTHETIC_RAW_SECRET"))
    value = json.loads(text)
    assert value["sources"][0]["status"] == "UNAVAILABLE" and value["sources"][0]["returned"] == 1
    assert value["sources"][1]["bytes"] == 65536 and value["sources"][1]["returned"] == 20
    assert value["rows"][-1]["component"] == "wazuh-modulesd:syscollector"


def test_identical_operational_lines_keep_two_distinct_presentation_ids(tmp_path, monkeypatch, capsys):
    alerts, operations = tmp_path / "alerts.json", tmp_path / "ossec.log"
    alerts.write_bytes(b"")
    operations.write_bytes(b"2026/11/28 04:59:00 wazuh-manager: INFO: SYNTHETIC repeated line\n" * 2)
    original_open = os.open
    fixed = {"/var/ossec/logs/alerts/alerts.json": alerts, "/var/ossec/logs/ossec.log": operations}
    monkeypatch.setattr(os, "open", lambda path, flags: original_open(fixed[path], flags))
    exec(module.TAIL_PROGRAM, {})  # noqa: S102 - fixed repository program over temporary fixtures only
    value = json.loads(capsys.readouterr().out)
    assert len(value["rows"]) == 2 and value["sources"][1]["returned"] == 2
    assert len({row["id"] for row in value["rows"]}) == 2
    assert value["rows"][0]["message"] == value["rows"][1]["message"]
