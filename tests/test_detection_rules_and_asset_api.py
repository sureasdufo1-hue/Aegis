"""
Tests for Detection Rules Manager and Asset Telemetry Endpoints
Authoritative validation for 41 repository rules and Hyper-V asset telemetry.
"""
import pytest
from fastapi.testclient import TestClient
from dashboard.app import app
from dashboard.rules_manager import get_all_detection_rules, get_rule_by_id
from dashboard.telemetry import get_asset_detail_telemetry

client = TestClient(app)

def test_rules_manager_loads_all_repository_rules():
    data = get_all_detection_rules()
    assert data["total_rules"] == 41
    assert data["suricata_count"] == 24
    assert data["snort_count"] == 10
    assert data["wazuh_count"] == 7
    assert len(data["rules"]) == 41

    # Verify rule structure
    for rule in data["rules"]:
        assert "id" in rule
        assert "engine" in rule
        assert rule["engine"] in ["Suricata", "Snort", "Wazuh"]
        assert "sid" in rule
        assert "msg" in rule
        assert "severity" in rule
        assert "stage" in rule
        assert "raw" in rule

def test_api_rules_endpoint():
    res = client.get("/api/rules")
    assert res.status_code == 200
    data = res.json()
    assert data["total_rules"] == 41
    assert len(data["rules"]) == 41

def test_api_rules_engine_filters():
    # Suricata
    res_suri = client.get("/api/rules/suricata")
    assert res_suri.status_code == 200
    data_suri = res_suri.json()
    assert data_suri["total_rules"] == 24
    for r in data_suri["rules"]:
        assert r["engine"] == "Suricata"

    # Snort
    res_snort = client.get("/api/rules/snort")
    assert res_snort.status_code == 200
    data_snort = res_snort.json()
    assert data_snort["total_rules"] == 10
    for r in data_snort["rules"]:
        assert r["engine"] == "Snort"

    # Wazuh
    res_wazuh = client.get("/api/rules/wazuh")
    assert res_wazuh.status_code == 200
    data_wazuh = res_wazuh.json()
    assert data_wazuh["total_rules"] == 7
    for r in data_wazuh["rules"]:
        assert r["engine"] == "Wazuh"

def test_api_rule_detail_endpoint():
    # Test valid Suricata rule SID
    res = client.get("/api/rules/detail/9000001")
    assert res.status_code == 200
    rule = res.json()
    assert rule["sid"] == 9000001
    assert rule["engine"] == "Suricata"
    assert "Nmap Stealth NULL Scan" in rule["msg"]

    # Test valid Snort rule SID
    res_snort = client.get("/api/rules/detail/9100001")
    assert res_snort.status_code == 200
    rule_snort = res_snort.json()
    assert rule_snort["sid"] == 9100001
    assert rule_snort["engine"] == "Snort"

    # Test invalid rule
    res_inv = client.get("/api/rules/detail/99999999")
    assert res_inv.status_code == 404

def test_api_asset_telemetry_detail():
    # Victim VM
    res_victim = client.get("/api/assets/10.77.30.20")
    assert res_victim.status_code == 200
    vic_data = res_victim.json()
    assert vic_data["asset_id"] == "AST-VICTIM-01"
    assert vic_data["zone"] == "ZONE-VICTIM"
    assert "mirroring" in vic_data
    assert vic_data["mirroring"]["role"] == "Source"

    # Sensor VM
    res_sensor = client.get("/api/assets/AST-SENSOR-01")
    assert res_sensor.status_code == 200
    sensor_data = res_sensor.json()
    assert sensor_data["ip"] == "10.77.10.20"
    assert sensor_data["mirroring"]["role"] == "Destination"
