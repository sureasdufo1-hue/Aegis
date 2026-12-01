"""Static contract checks; these do not validate a running Docker/IDS stack."""

from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent


def dashboard_profile():
    return yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))


def mounts(service):
    result = {}
    for volume in service["volumes"]:
        if isinstance(volume, dict):
            result[volume["target"]] = volume
        else:
            source, target, *options = volume.split(":")
            result[target] = {"source": source, "read_only": "ro" in options}
    return result


def test_default_profile_only_runs_host_dashboard():
    services = dashboard_profile()["services"]
    assert set(services) == {"soc-dashboard"}
    dashboard = services["soc-dashboard"]
    assert "depends_on" not in dashboard
    assert "network_mode" not in dashboard
    assert not dashboard.get("privileged", False)
    assert not dashboard.get("cap_add", [])
    assert dashboard["cap_drop"] == ["ALL"]


def test_dashboard_binding_is_management_scoped_and_notifications_are_dry_run():
    service = dashboard_profile()["services"]["soc-dashboard"]
    assert service["ports"] == ["${SOC_DASHBOARD_BIND_IP:-10.77.10.10}:8501:8501"]
    assert service["environment"]["AEGIS_ALERT_DRY_RUN"] == "true"
    assert service["environment"]["LLM_PROVIDER"] == "${LLM_PROVIDER:-disabled}"
    assert "127.0.0.1:8501/health" in service["healthcheck"]["test"][-1]


def test_sensor_inputs_are_read_only_and_app_state_is_separate():
    service = dashboard_profile()["services"]["soc-dashboard"]
    volumes = mounts(service)
    for source, target in (
        ("./logs/suricata", "/var/log/suricata"),
        ("./logs/snort", "/var/log/snort"),
    ):
        assert volumes[target]["source"] == source
        assert volumes[target]["read_only"] is True
        assert volumes[target]["bind"]["create_host_path"] is False
    assert service["environment"]["SURICATA_EVE_PATH"] == "/var/log/suricata/eve.json"
    assert service["environment"]["SNORT_ALERT_PATH"] == "/var/log/snort/alert_json.txt"
    assert volumes["/app/logs"] == {"source": "dashboard-state", "read_only": False}
    assert volumes["/app/runtime"] == {"source": "dashboard-runtime", "read_only": False}
    assert service["read_only"] is True


def test_dashboard_uses_canonical_rule_sources_and_verified_capture_inputs():
    service = dashboard_profile()["services"]["soc-dashboard"]
    volumes = mounts(service)
    for source, target in (
        ("./suricata/rules", "/app/suricata/rules"),
        ("./snort/rules", "/app/snort/rules"),
        ("./wazuh/rules", "/app/wazuh/rules"),
        ("./playbooks", "/app/playbooks"),
        ("./docs/06-detection", "/app/docs/06-detection"),
        ("./pcaps/samples", "/app/pcaps/samples"),
        ("./pcaps/metadata", "/app/pcaps/metadata"),
    ):
        assert volumes[target]["source"] == source
        assert volumes[target]["read_only"] is True
    assert not any(v["source"] in {"./rules", "./rules/suricata", "./rules/snort"} for v in volumes.values())


def test_build_context_is_default_deny_and_image_copies_only_code():
    ignored = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8")
    patterns = [line.strip() for line in ignored.splitlines() if line.strip() and not line.startswith("#")]
    assert patterns[0] == "**"
    assert set(line for line in patterns if line.startswith("!")) == {
        "!Dockerfile", "!.dockerignore", "!requirements.txt", "!analyzer/", "!analyzer/**", "!dashboard/", "!dashboard/**",
    }
    for pattern in ("**/.env", "**/.env.*", "**/*.key", "**/*.pem", "**/*.pfx", "**/*.zip", "**/*.vhdx", "**/*.pcap", "**/credentials/**", "**/secrets/**"):
        assert pattern in patterns
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    copies = [line.strip() for line in dockerfile.splitlines() if line.startswith("COPY ")]
    assert copies == ["COPY requirements.txt .", "COPY analyzer ./analyzer", "COPY dashboard ./dashboard"]
    assert "USER soc" in dockerfile
    assert "tcpdump" not in dockerfile
