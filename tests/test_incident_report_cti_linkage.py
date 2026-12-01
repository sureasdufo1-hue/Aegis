"""Unit & Integration tests for KISA/NIST Incident Report CTI & Simulation Linkage

and Sensor Port-Mirror NIC Telemetry Feedback Loop.
"""

from fastapi.testclient import TestClient

from dashboard.app import app
from dashboard.attack_simulator import attack_simulator_engine, LaunchRequest
from dashboard.telemetry import get_network_interfaces_telemetry, get_traffic_analysis_data

client = TestClient(app)


def test_unavailable_template_never_returns_fabricated_threat_intelligence():
    """Synthetic scenario lookup cannot provide measured CTI or hypotheses."""
    for suffix in ("", "/markdown", "/html"):
        response = client.get(f"/api/incidents/IR-06/report{suffix}?source=template&scenario=MULTI")
        assert response.status_code == 503
        assert response.json()["detail"]["status"] == "BLOCKED"
        for unsupported in ("95/100", "AbuseIPDB", "VirusTotal", "MALICIOUS", "threat_intelligence"):
            assert unsupported not in response.text


def test_simulation_never_invents_sensor_packet_measurements():
    """Synthetic records cannot prove capture or increment unmeasured NIC counters."""
    # 1. Capture baseline packet counts
    ifaces_before = {i["interface"]: i for i in get_network_interfaces_telemetry()}
    nic_before_pkts = ifaces_before["nic-monitor"]["rx_pkts"]
    eth1_before_pkts = ifaces_before["nic-attack"]["tx_pkts"]

    # 2. Launch 1-Click attack simulation
    sim_res = attack_simulator_engine.launch_scenario(
        LaunchRequest(scenario_id="recon_nmap", intensity=5, live_inject=False)
    )
    assert sim_res.status == "SUCCESS"
    assert sim_res.alerts_generated == 0

    # 3. Verify telemetry counters incremented dynamically
    ifaces_after = {i["interface"]: i for i in get_network_interfaces_telemetry()}
    nic_after_pkts = ifaces_after["nic-monitor"]["rx_pkts"]
    eth1_after_pkts = ifaces_after["nic-attack"]["tx_pkts"]

    assert nic_after_pkts is nic_before_pkts is None
    assert eth1_after_pkts is eth1_before_pkts is None
    assert ifaces_after["nic-monitor"]["runtime_verified"] is False

    # 4. Verify traffic analysis ranking data also reflects simulation
    traffic = get_traffic_analysis_data("1H")
    assert traffic["runtime_verified"] is False
    assert traffic["top_sources"] == []
