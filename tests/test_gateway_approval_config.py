"""Trusted-config parsing only; fixture TLS files are never served."""
import hashlib
import json

import pytest

from scripts.run_ai_gateway import load_gateway


@pytest.mark.parametrize("port", ["0", "65536", "-1", "localhost:8080", "18080x", "1.5", ""])
def test_invalid_listener_port_rejects_before_private_configuration(monkeypatch, port):
    from scripts import run_ai_gateway
    monkeypatch.setattr(run_ai_gateway, "load_gateway", lambda *_: pytest.fail("CONFIG_MUST_NOT_BE_READ"))
    with pytest.raises(SystemExit) as error:
        run_ai_gateway.main(["--config", "not-read.json", "--port", port])
    assert error.value.code == 2


@pytest.mark.parametrize("port", ["1", "18080", "65535"])
def test_explicit_listener_port_preserves_integer_selection(port):
    from scripts.run_ai_gateway import _listen_port
    assert _listen_port(port) == int(port)


@pytest.mark.parametrize("mutation", [None, "default-provenance", "unknown-field", "duplicate", "manager", "schema-bool"])
def test_explicit_relay_settings_are_local_and_strict(tmp_path, mutation):
    from scripts.run_ai_gateway import load_relay_config

    value = {"schema_version": 1, "docker": str(tmp_path / "docker.exe"), "state": str(tmp_path / "cursor.json"),
             "manager_id": "a" * 64, "provenance": "NOT_VERIFIED"}
    if mutation == "default-provenance":
        del value["provenance"]
    elif mutation == "unknown-field":
        value["command"] = "caller selected command"
    elif mutation == "manager":
        value["manager_id"] = "soc-wazuh-manager"
    elif mutation == "schema-bool":
        value["schema_version"] = True
    path = tmp_path / "relay.json"
    raw = json.dumps(value)
    if mutation == "duplicate":
        raw = raw[:-1] + ', "schema_version":1}'
    path.write_text(raw, encoding="utf-8")
    if mutation is None:
        result = load_relay_config(path)
        assert result["state"] == tmp_path / "cursor.json"
        assert result["provenance"] == "NOT_VERIFIED"
    else:
        with pytest.raises(ValueError):
            load_relay_config(path)
    assert not (tmp_path / "cursor.json").exists()


def configured(tmp_path, *, enabled=True):
    key = tmp_path / "synthetic-jwt.key"
    key.write_bytes(b"synthetic-test-key-not-for-deployment-01")
    certificate, tls_key = tmp_path / "synthetic.crt", tmp_path / "synthetic-tls.key"
    certificate.write_bytes(b"SYNTHETIC_CONFIG_FIXTURE_NOT_A_CERTIFICATE")
    tls_key.write_bytes(b"SYNTHETIC_CONFIG_FIXTURE_NOT_A_PRIVATE_KEY")
    data = {"schema_version": 1, "jwt": {"issuer": "https://synthetic.invalid/hitl", "audience": "synthetic-hitl",
        "key_file": str(key), "key_sha256": hashlib.sha256(key.read_bytes()).hexdigest(),
        "allowed_roles": ["request", "review"], "max_token_lifetime_seconds": 3600},
        "audit_log": str(tmp_path / "audit.private.jsonl"), "tls": {"certificate_file": str(certificate),
        "private_key_file": str(tls_key)}, "rag": None, "allowed_chat_roles": [], "owned_model": None}
    if enabled:
        data["hitl"] = {"approval_store": str(tmp_path / "approval.private.json"),
            "tenant_id": "synthetic-tenant",
            "allow_request_roles": ["request"], "allow_review_roles": ["review"], "execution_mode": "DRY_RUN",
            "proposals": [{"proposal_id": "SYNTHETIC-PROP", "incident_id": "SYNTHETIC-INC",
                "action_type": "BLOCK_IP", "target": "10.77.20.20", "direction": "INBOUND", "duration_minutes": 60,
                "rule_syntax_preview": "nft add rule inet filter input ip saddr 10.77.20.20 counter drop",
                "rationale": "Synthetic registered proposal; no live operation"}]}
    return data


def load(tmp_path, data):
    path = tmp_path / "gateway.private.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_gateway(path)


@pytest.mark.parametrize("selection", ["omitted", True, False, None, 0, "false"])
def test_model_repacking_is_operator_only_and_strict_boolean(tmp_path, selection):
    data = configured(tmp_path, enabled=False)
    data["owned_model"] = {"output_directory": str(tmp_path), "max_generate_requests": 2}
    if selection != "omitted":
        data["owned_model"]["cpu_repack"] = selection
    if selection == "omitted" or type(selection) is bool:
        selected = load(tmp_path, data)
        assert selected["owned_model"]["cpu_repack"] is (True if selection == "omitted" else selection)
        selected["audit"].close()
    else:
        with pytest.raises(ValueError):
            load(tmp_path, data)
        assert not (tmp_path / "audit.private.jsonl").exists()


@pytest.mark.parametrize("off", ["omitted", "null"])
def test_legacy_config_stays_model_and_hitl_disabled_without_creating_approval_file(tmp_path, off):
    data = configured(tmp_path, enabled=False)
    if off == "null":
        data["hitl"] = None
    selected = load(tmp_path, data)
    assert selected["hitl"] is None and selected["owned_model"] is None
    assert not (tmp_path / "approval.private.json").exists()
    selected["audit"].close()


def test_explicit_pinned_catalogue_enables_only_local_review_not_model_or_execution(tmp_path):
    selected = load(tmp_path, configured(tmp_path))
    assert selected["hitl"].available and selected["owned_model"] is None
    assert not (tmp_path / "approval.private.json").exists()
    selected["audit"].close()


@pytest.mark.parametrize("mutation", ["broader-role", "duplicate-role", "duplicate-proposal", "live", "mock",
    "unregistered-field", "protected-target", "noninteger-duration"])
def test_invalid_trust_catalogue_and_modes_fail_before_audit_creation(tmp_path, mutation):
    data = configured(tmp_path)
    hitl = data["hitl"]
    if mutation == "broader-role":
        hitl["allow_review_roles"] = ["not-in-jwt-trust"]
    elif mutation == "duplicate-role":
        hitl["allow_request_roles"] = ["request", "request"]
    elif mutation == "duplicate-proposal":
        hitl["proposals"].append(dict(hitl["proposals"][0]))
    elif mutation in {"live", "mock"}:
        hitl["execution_mode"] = mutation.upper()
    elif mutation == "unregistered-field":
        hitl["proposals"][0]["reviewer"] = "caller-selected"
    elif mutation == "protected-target":
        hitl["proposals"][0]["target"] = "10.77.10.1"
    else:
        hitl["proposals"][0]["duration_minutes"] = True
    with pytest.raises((ValueError, TypeError)):
        load(tmp_path, data)
    assert not (tmp_path / "audit.private.jsonl").exists()
    assert not (tmp_path / "approval.private.json").exists()


def test_launcher_owns_relay_lifetime_and_keeps_loopback_tls(tmp_path, monkeypatch):
    import ssl
    from contextlib import contextmanager
    from types import SimpleNamespace

    import uvicorn

    from scripts import run_ai_gateway as cli
    from scripts import run_gateway_audit_relay as relay

    steps = []
    audit = SimpleNamespace(close=lambda: steps.append("audit-close"))
    selected = {"audit": audit, "audit_path": tmp_path / "audit.jsonl", "owned_model": None,
                "restoration": None, "factory": lambda **_: object(), "trust": object(), "rag": None,
                "allowed_chat_roles": frozenset(), "hitl": None,
                "certificate": tmp_path / "cert", "private_key": tmp_path / "key"}
    monkeypatch.setattr(cli, "load_gateway", lambda _: selected)
    monkeypatch.setattr(cli, "load_relay_config", lambda _: {"state": tmp_path / "cursor.json"})
    class Config:
        def __init__(self, _app, **kw):
            assert kw["host"] == "127.0.0.1" and kw["port"] == 18080
            assert kw["proxy_headers"] is False
            self.ssl = SimpleNamespace(minimum_version=None)
        def load(self):
            pass
    class Server:
        def __init__(self, cfg):
            self.should_exit = False
            assert cfg.ssl.minimum_version == ssl.TLSVersion.TLSv1_3
        def run(self):
            assert steps == ["relay-start"]
            steps.append("serve")
    @contextmanager
    def running(source, config, *, on_failure):
        assert source == selected["audit_path"]
        steps.append("relay-start")
        yield
        steps.append("relay-stop")
    monkeypatch.setattr(uvicorn, "Config", Config)
    monkeypatch.setattr(uvicorn, "Server", Server)
    monkeypatch.setattr(relay, "running_relay", running)
    assert cli.main(["--config", str(tmp_path / "not-read"), "--siem-config", str(tmp_path / "relay"), "--port", "18080"]) == 0
    assert steps == ["relay-start", "serve", "relay-stop", "audit-close"]


def test_local_stop_file_stops_only_current_cli_without_reading_contents(tmp_path):
    import time
    from types import SimpleNamespace

    from scripts.run_ai_gateway import local_stop_signal
    server = SimpleNamespace(should_exit=False)
    path = tmp_path / "operator.stop"
    with local_stop_signal(server, path):
        assert server.should_exit is False
        path.touch()
        until = time.monotonic() + 3
        while not server.should_exit and time.monotonic() < until:
            time.sleep(0.01)
        assert server.should_exit is True
    assert path.is_file()


def test_missing_optional_stop_file_creates_no_signal_or_server_change():
    from types import SimpleNamespace

    from scripts.run_ai_gateway import local_stop_signal
    server = SimpleNamespace(should_exit=False)
    with local_stop_signal(server, None):
        assert server.should_exit is False
    assert server.should_exit is False


@pytest.mark.parametrize("seconds", ["omitted", 60, 180, 300, None, True, -1, 0, 59, 301, 180.0, "180"])
def test_residency_is_bounded_operator_config_before_audit_effects(tmp_path, seconds):
    data = configured(tmp_path, enabled=False)
    data["owned_model"] = {"output_directory": str(tmp_path), "max_generate_requests": 4}
    if seconds != "omitted":
        data["owned_model"]["keep_alive_seconds"] = seconds
    if seconds == "omitted" or (type(seconds) is int and 60 <= seconds <= 300):
        selected = load(tmp_path, data)
        assert selected["owned_model"]["keep_alive_seconds"] == (60 if seconds == "omitted" else seconds)
        selected["audit"].close()
    else:
        with pytest.raises(ValueError):
            load(tmp_path, data)
        assert not (tmp_path / "audit.private.jsonl").exists()


@pytest.mark.parametrize("profile", ["omitted", "concise_chat", "investigation", "investigation_scoped", None, True, {}, "unknown"])
def test_answer_profile_is_trusted_configuration_before_audit_effects(tmp_path, profile):
    data = configured(tmp_path, enabled=False)
    data["owned_model"] = {"output_directory": str(tmp_path), "max_generate_requests": 4}
    if profile != "omitted":
        data["owned_model"]["answer_profile"] = profile
    if type(profile) is str and profile in {"omitted", "concise_chat", "investigation", "investigation_scoped"}:
        selected = load(tmp_path, data)
        assert selected["owned_model"]["answer_profile"] == ("concise_chat" if profile == "omitted" else profile)
        selected["audit"].close()
    else:
        with pytest.raises(ValueError):
            load(tmp_path, data)
        assert not (tmp_path / "audit.private.jsonl").exists()
