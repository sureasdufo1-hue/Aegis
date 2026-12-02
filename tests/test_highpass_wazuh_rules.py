from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from scripts.run_highpass_wazuh_tunnel import build_tunnel_command

RULES_PATH = Path(__file__).resolve().parents[1] / "wazuh" / "rules" / "highpass_prod_rules.xml"


def test_highpass_wazuh_rules_xml_valid_and_ids_unique():
    root = ET.fromstring(RULES_PATH.read_text(encoding="utf-8"))
    rules = root.findall("rule")
    ids = [r.attrib["id"] for r in rules]
    assert ids == ["100160", "100161", "100162", "100163", "100164", "100165"]
    assert len(set(ids)) == len(ids)

    # Injection rule must be high severity (>= 10) and MITRE mapped
    inj = next(r for r in rules if r.attrib["id"] == "100162")
    assert int(inj.attrib["level"]) >= 10
    assert inj.findtext("mitre/id") == "T1190"


def test_build_tunnel_command_validates_target_and_forwards_only_loopback(tmp_path: Path):
    key = tmp_path / "id_rsa"
    key.write_text("dummy", encoding="utf-8")
    cmd = build_tunnel_command(ssh_target="hpadmin@20.222.125.133", ssh_port=22222, ssh_key=key)
    assert "127.0.0.1:1514:127.0.0.1:1514" in cmd
    assert "127.0.0.1:1515:127.0.0.1:1515" in cmd
    assert "ExitOnForwardFailure=yes" in cmd

    with pytest.raises(ValueError):
        build_tunnel_command(ssh_target="bad target; rm -rf /")
