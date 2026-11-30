"""Synthetic relay fixtures: no Docker, network, model or Wazuh process."""
import json
from pathlib import Path

import pytest
from test_gateway_audit import event

from analyzer.ai.gateway.audit import GatewayAuditError, GatewayAuditLog
from analyzer.ai.gateway.siem import relay_once, snapshot


def source(tmp_path):
    path = tmp_path / "audit.jsonl"
    audit = GatewayAuditLog(path)
    audit.append(event(phase="INPUT", decision="ATTEMPT"))
    audit.append(event(phase="FINAL", decision="ALLOW", reason_code="GATEWAY_INSPECTION_COMPLETED"))
    audit.append(event(phase="FINAL"))
    audit.close()
    return path


def test_only_final_validated_metadata_is_sent_and_cursor_does_not_resend(tmp_path):
    path, state, sent = source(tmp_path), tmp_path / "cursor.json", []
    before = path.read_bytes()
    result = relay_once(path, state, sent.extend, provenance="SYNTHETIC")
    assert result == {"records_advanced": 3, "events_queued": 2, "indexing_acknowledged": False}
    assert [row["gateway_decision"] for row in sent] == ["ALLOW", "BLOCK"]
    assert all(row["gateway_input_provenance"] == "SYNTHETIC" for row in sent)
    assert not {"detail", "actor", "subject_sha256", "tenant_sha256", "prompt", "output"} & set(sent[0])
    assert len({row["gateway_record_id"] for row in sent}) == 2
    assert relay_once(path, state, sent.extend, provenance="SYNTHETIC")["events_queued"] == 0
    assert len(sent) == 2 and path.read_bytes() == before


def test_submit_failure_does_not_advance_cursor_and_retry_reuses_ids(tmp_path):
    path, state, attempted = source(tmp_path), tmp_path / "cursor.json", []
    def fail(rows):
        attempted.extend(rows)
        raise TimeoutError
    with pytest.raises(TimeoutError):
        relay_once(path, state, fail)
    assert not state.exists()
    sent = []
    relay_once(path, state, sent.extend)
    assert sent == attempted  # At least once, never invented exactly-once semantics.


@pytest.mark.parametrize("mutation", ["truncate", "malformed", "different-source", "provenance", "cursor"])
def test_source_or_cursor_rebinding_is_rejected_before_send(tmp_path, mutation):
    path, state = source(tmp_path), tmp_path / "cursor.json"
    relay_once(path, state, lambda _: None)
    provenance = "NOT_VERIFIED"
    if mutation == "truncate":
        path.write_bytes(b"")
    elif mutation == "malformed":
        with path.open("ab") as stream:
            stream.write(b'{"raw_secret":"SYNTHETIC_ONLY"}\n')
    elif mutation == "different-source":
        new = tmp_path / "different"; new.mkdir()
        path = source(new)
    elif mutation == "provenance":
        provenance = "SYNTHETIC"
    else:
        value = json.loads(state.read_text())
        value["consumed"] = True
        state.write_text(json.dumps(value))
    with pytest.raises((GatewayAuditError, ValueError)):
        relay_once(path, state, lambda _: pytest.fail("MUST_NOT_SEND"), provenance=provenance)


def test_new_appends_preserve_prefix_and_only_deliver_new_final(tmp_path):
    path, state, sent = source(tmp_path), tmp_path / "cursor.json", []
    relay_once(path, state, sent.extend)
    audit = GatewayAuditLog(path)
    audit.append(event(phase="FINAL", decision="UNAVAILABLE", reason_code="GATEWAY_BACKEND_UNAVAILABLE"))
    audit.close()
    result = relay_once(path, state, sent.extend)
    assert result["records_advanced"] == result["events_queued"] == 1
    assert sent[-1]["gateway_decision"] == "UNAVAILABLE"


def test_missing_source_is_not_created_and_unknown_provenance_rejected(tmp_path):
    path = tmp_path / "missing.jsonl"
    with pytest.raises(GatewayAuditError):
        snapshot(path)
    assert not path.exists() and not path.with_name(path.name + ".lock").exists()
    with pytest.raises(GatewayAuditError):
        relay_once(Path("unused"), tmp_path / "cursor.json", lambda _: None, provenance="inferred-live")


@pytest.mark.parametrize("permanent,duration", [(False, 10), (True, 10), (True, 1)])
def test_follower_bounds_unavailability_without_claiming_zero_delivery(tmp_path, monkeypatch, capsys, permanent, duration):
    import sys

    from scripts import run_gateway_audit_relay as cli

    now, calls = [0], []
    def step(*_args, **_kwargs):
        calls.append(1)
        if permanent or len(calls) == 1:
            raise GatewayAuditError()
        return {"records_advanced": 0, "events_queued": 0, "indexing_acknowledged": False}
    monkeypatch.setattr(cli, "relay_once", step)
    monkeypatch.setattr(cli.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: now.__setitem__(0, now[0] + seconds))
    result = cli.main(["--source", str(tmp_path / "source.jsonl"), "--state", str(tmp_path / "cursor.json"),
        "--docker", sys.executable, "--manager-id", "0" * 64, "--follow-seconds", str(duration)])
    assert result == (2 if permanent else 0)
    emitted = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert emitted[0]["events_queued"] is None
    if permanent:
        assert len(calls) == (3 if duration == 10 else 2)
        assert all(row["events_queued"] is None for row in emitted)
    else:
        assert any(row.get("records_advanced") == 0 for row in emitted)


def test_gateway_owned_worker_follows_until_explicit_stop():
    from scripts.run_gateway_audit_relay import running_relay

    calls, failures = [], []
    def worker(args, *, stop_event, ready_event):
        calls.append(args)
        ready_event.set()
        stop_event.wait(5)
        return 0
    with running_relay(Path("audit"), {"state": "cursor", "docker": "docker", "manager_id": "0" * 64,
                       "provenance": "NOT_VERIFIED"}, on_failure=lambda: failures.append(1), worker=worker) as result:
        assert result["exit_code"] is None
        assert "--follow" in calls[0] and "--follow-seconds" not in calls[0]
    assert result["exit_code"] == 0 and not failures


def test_real_follow_loop_has_no_finite_timeout_and_obeys_owned_stop(tmp_path, monkeypatch):
    import sys
    import threading

    from scripts import run_gateway_audit_relay as cli

    calls, ready = [], threading.Event()
    class Stop:
        def is_set(self):
            return len(calls) >= 3
        def wait(self, delay):
            assert delay == 2
    def step(*_args, **_kwargs):
        calls.append(1)
        return {"records_advanced": 0, "events_queued": 0, "indexing_acknowledged": False}
    monkeypatch.setattr(cli, "relay_once", step)
    assert cli.main(["--source", str(tmp_path / "source"), "--state", str(tmp_path / "cursor"),
        "--docker", sys.executable, "--manager-id", "0" * 64, "--follow", "--quiet-idle"],
        stop_event=Stop(), ready_event=ready) == 0
    assert len(calls) == 3 and ready.is_set()


@pytest.mark.parametrize("code", [0, 2])
def test_unexpected_worker_exit_is_never_healthy_gateway_shutdown(code):
    import threading

    from scripts.run_gateway_audit_relay import running_relay

    failed = threading.Event()
    def worker(_args, *, stop_event, ready_event):
        ready_event.set()
        return code
    with pytest.raises(RuntimeError), running_relay(Path("audit"),
            {"state": "cursor", "docker": "docker", "manager_id": "0" * 64, "provenance": "NOT_VERIFIED"},
            on_failure=failed.set, worker=worker):
        failed.wait(1)
    assert failed.is_set()
