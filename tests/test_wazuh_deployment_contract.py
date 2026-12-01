"""Approved Wazuh deployment source contract; no services or credentials are provisioned."""

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from xml.etree import ElementTree

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CANONICAL = ROOT / "wazuh/docker/docker-compose.yml"
COMPATIBILITY = ROOT / "infrastructure/docker/docker-compose.wazuh.yml"
SERVICES = {"soc-wazuh-indexer", "soc-wazuh-manager", "soc-wazuh-dashboard"}


def compose_source():
    return yaml.safe_load(CANONICAL.read_text(encoding="utf-8"))


def test_only_pinned_baseline_components_are_defined():
    source = compose_source()
    assert set(source["services"]) == SERVICES
    for name, service in source["services"].items():
        assert service["container_name"] == service["hostname"] == name
        assert service["image"] == f"wazuh/wazuh-{name.removeprefix('soc-wazuh-')}:4.14.7"
        assert service["networks"] == ["soc-wazuh-net"]
    assert source["networks"]["soc-wazuh-net"]["name"] == "soc-wazuh-net"


def test_published_ports_have_only_the_approved_management_bindings():
    services = compose_source()["services"]
    assert services["soc-wazuh-indexer"]["ports"] == ["127.0.0.1:9200:9200/tcp"]
    assert services["soc-wazuh-manager"]["ports"] == [
        "10.77.10.10:1514:1514/tcp", "10.77.10.10:1515:1515/tcp", "127.0.0.1:55000:55000/tcp",
    ]
    assert services["soc-wazuh-dashboard"]["ports"] == ["10.77.10.10:443:5601/tcp"]


def test_compatibility_entrypoint_cannot_diverge_from_canonical_services():
    compatibility = yaml.safe_load(COMPATIBILITY.read_text(encoding="utf-8"))
    assert set(compatibility) == {"include"}
    entry = compatibility["include"][0]["path"]
    assert (COMPATIBILITY.parent / entry).resolve() == CANONICAL


def test_credentials_require_explicit_values_and_match_runtime_templates():
    services = compose_source()["services"]
    manager = services["soc-wazuh-manager"]["environment"]
    dashboard = services["soc-wazuh-dashboard"]["environment"]
    for settings in (manager, dashboard):
        for name, value in settings.items():
            if "PASSWORD" in name:
                assert re.fullmatch(r"\$\{WAZUH_[A-Z_]+:\?[^}]+\}", value)
                assert ":-" not in value
    for key, variable in (("API_USERNAME", "WAZUH_API_USER"),
                          ("API_PASSWORD", "WAZUH_API_PASSWORD"),
                          ("INDEXER_PASSWORD", "WAZUH_INDEXER_ADMIN_PASSWORD")):
        assert manager[key].startswith(f"${{{variable}:?")
        assert dashboard[key].startswith(f"${{{variable}:?")


def test_missing_runtime_material_is_not_created_by_docker():
    bindings = [v for service in compose_source()["services"].values()
                for v in service["volumes"] if isinstance(v, dict)]
    assert bindings
    for binding in bindings:
        assert binding["read_only"] is True
        assert binding["bind"]["create_host_path"] is False
    targets = {binding["target"] for binding in bindings}
    assert "/usr/share/wazuh-indexer/config/opensearch-security/internal_users.yml" in targets
    assert "/wazuh-config-mount/etc/ossec.conf" in targets
    assert "/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml" in targets


def test_manager_to_indexer_and_dashboard_transport_remain_tls_verified():
    services = compose_source()["services"]
    settings = services["soc-wazuh-manager"]["environment"]
    assert settings["INDEXER_URL"] == "https://soc-wazuh-indexer:9200"
    assert settings["FILEBEAT_SSL_VERIFICATION_MODE"] == "full"
    assert services["soc-wazuh-dashboard"]["environment"]["WAZUH_API_URL"] == "https://soc-wazuh-manager"
    indexer = yaml.safe_load((ROOT / "infrastructure/docker/opensearch.yml").read_text(encoding="utf-8"))
    assert indexer["plugins.security.disabled"] is False
    assert indexer["plugins.security.ssl.http.enabled"] is True
    assert indexer["plugins.security.ssl.transport.enforce_hostname_verification"] is True
    assert "CN=soc-wazuh-indexer,OU=Wazuh,O=Wazuh,L=California,C=US" in indexer["plugins.security.nodes_dn"]
    dashboard = yaml.safe_load((ROOT / "infrastructure/docker/opensearch_dashboards.yml").read_text(encoding="utf-8"))
    assert dashboard["opensearch.hosts"] == ["https://soc-wazuh-indexer:9200"]
    assert dashboard["opensearch.ssl.verificationMode"] == "full"
    assert dashboard["server.ssl.enabled"] is True
    assert dashboard.get("opensearch_security.enabled", True) is True


def test_dashboard_yaml_readonly_does_not_block_entrypoint_keystore_writes():
    # Pinned v4.14.7 entrypoint creates its keystore in config/, then reads the YAML.
    service = compose_source()["services"]["soc-wazuh-dashboard"]
    assert service.get("read_only", False) is False
    bindings = [volume for volume in service["volumes"] if isinstance(volume, dict)]
    assert not any(volume["target"] == "/usr/share/wazuh-dashboard/config" and volume.get("read_only")
                   for volume in bindings)
    settings = next(volume for volume in bindings if volume["target"].endswith("/opensearch_dashboards.yml"))
    assert settings["read_only"] is True


def test_environment_example_has_empty_credentials_and_runtime_paths():
    settings = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and "=" in line:
            name, value = line.split("=", 1)
            settings[name] = value
            if "PASSWORD" in name or name.endswith("WEBHOOK_URL"):
                assert value == "", "Example credentials must remain empty"
    required = set(re.findall(r"\$\{(WAZUH_[A-Z_]+):\?", CANONICAL.read_text(encoding="utf-8")))
    assert required.issubset(settings)
    assert all(settings[name] == "" for name in required)
    assert settings["HOST_MGMT_IP"] == "10.77.10.10"
    assert settings["AEGIS_ALERT_DRY_RUN"] == "true"
    assert settings["SENSOR_MONITOR_IFACE"] == ""


@pytest.fixture
def isolated_compose(tmp_path):
    if not shutil.which("docker"):
        pytest.skip("Docker CLI not installed; actual Compose syntax check NOT VERIFIED")
    for path in [CANONICAL, COMPATIBILITY,
                 ROOT / "infrastructure/docker/opensearch.yml",
                 ROOT / "infrastructure/docker/opensearch_dashboards.yml",
                 ROOT / "wazuh/rules/local_rules.xml",
                 ROOT / "wazuh/decoders/soc_python_http.xml",
                 ROOT / "wazuh/rules/soc_web_access.xml",
                 ROOT / "wazuh/config/local_internal_options.conf"]:
        target = tmp_path / path.relative_to(ROOT)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    empty_env = tmp_path / "validation.env"
    empty_env.write_text("", encoding="utf-8")
    env = {key: value for key, value in os.environ.items()
           if not key.startswith(("WAZUH_", "COMPOSE_"))}
    variables = set(re.findall(r"\$\{(WAZUH_[A-Z_]+):\?", CANONICAL.read_text(encoding="utf-8")))
    env.update({name: "non-deployment-validation-placeholder" for name in variables})
    env.update({
        "WAZUH_TLS_DIR": str(tmp_path / "not-provisioned/tls"),
        "WAZUH_INDEXER_USERS_FILE": str(tmp_path / "not-provisioned/internal_users.yml"),
        "WAZUH_MANAGER_CONFIG_FILE": str(tmp_path / "not-provisioned/ossec.conf"),
        "WAZUH_DASHBOARD_API_CONFIG_FILE": str(tmp_path / "not-provisioned/wazuh.yml"),
    })
    return tmp_path, empty_env, env


def run_compose(fixture, file, *arguments):
    root, env_file, env = fixture
    return subprocess.run(
        ["docker", "compose", "--project-name", "soc-wazuh-contract-check",
         "--env-file", str(env_file), "-f", str(root / file.relative_to(ROOT)), "config", *arguments],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        check=False,
    )


def test_both_entrypoints_have_identical_compose_models_without_running_services(isolated_compose):
    signatures = []
    for path in (CANONICAL, COMPATIBILITY):
        quiet = run_compose(isolated_compose, path, "--quiet")
        assert quiet.returncode == 0, "Compose syntax check failed; no deployment was attempted"
        result = run_compose(isolated_compose, path, "--format", "json")
        assert result.returncode == 0, "Compose model resolution failed"
        model = json.loads(result.stdout)
        assert set(model["services"]) == SERVICES
        # Resolve each entrypoint in an isolated checkout, not an existing volume
        # whose manually copied files could conceal missing deployment sources.
        mounts = {volume["target"]: volume for volume in model["services"]["soc-wazuh-manager"]["volumes"]}
        mounted_files = {}
        for target in ("/var/ossec/etc/rules/local_rules.xml",
                       "/var/ossec/etc/decoders/soc_python_http.xml",
                       "/var/ossec/etc/rules/soc_web_access.xml",
                       "/var/ossec/etc/local_internal_options.conf"):
            binding = mounts[target]
            assert binding["type"] == "bind" and binding["read_only"] is True
            assert binding["bind"]["create_host_path"] is False
            source_file = Path(binding["source"])
            assert source_file.is_file(), "Resolved Manager configuration is absent from a fresh checkout"
            mounted_files[target] = source_file.read_bytes()
        mounted_xml = {target: ElementTree.fromstring(raw) for target, raw in mounted_files.items()
                       if target.endswith(".xml")}
        decoder = mounted_xml["/var/ossec/etc/decoders/soc_python_http.xml"]
        web_rules = mounted_xml["/var/ossec/etc/rules/soc_web_access.xml"].findall("rule")
        assert decoder.tag == "decoder" and decoder.attrib.get("name")
        assert {rule.attrib["id"] for rule in web_rules} == {"100130"}
        assert all(rule.findtext("decoded_as") == decoder.attrib["name"] for rule in web_rules)
        rule_ids = [rule.attrib["id"] for root in mounted_xml.values() for rule in root.iter("rule")]
        assert len(rule_ids) == len(set(rule_ids)), "Mounted custom rule IDs collide"
        options = {}
        for line in mounted_files["/var/ossec/etc/local_internal_options.conf"].decode("utf-8").splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            key, value = line.split("=", 1)
            assert key not in options, "Mounted internal option is defined more than once"
            options[key] = value
        # The approved bounded override must reach both resolved entrypoints;
        # no broad vendor internal_options.conf replacement or unrelated option.
        assert options == {"analysisd.decoder_order_size": "512"}
        assert "/var/ossec/etc/internal_options.conf" not in mounts
        signatures.append(hashlib.sha256(json.dumps(model, sort_keys=True).encode()).hexdigest())
    assert signatures[0] == signatures[1], "Compatibility Compose model differs from canonical source"


def test_missing_password_fails_compose_before_any_deployment(isolated_compose):
    isolated_compose[2].pop("WAZUH_INDEXER_ADMIN_PASSWORD")
    result = run_compose(isolated_compose, CANONICAL, "--quiet")
    assert result.returncode != 0
    assert "WAZUH_INDEXER_ADMIN_PASSWORD" in result.stderr
