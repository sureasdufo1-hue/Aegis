"""Dashboard data views with explicit origin and unverified runtime state.

The approved inventory is configuration intent. Local event files establish
recorded events, never live service health, packet counters or firewall actions.
"""

import hashlib
import ipaddress
import json
import os
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from analyzer.detection.correlation_engine import CorrelationEngine, Incident
from analyzer.models import DataProvenance, NormalizedAlert, Severity
from analyzer.parsers.eve_parser import stream_eve_log
from analyzer.parsers.snort_parser import stream_snort_log

SURICATA_LOG = Path(os.getenv("SURICATA_EVE_PATH", "logs/suricata/eve.json"))
SNORT_LOG = Path(os.getenv("SNORT_ALERT_PATH", "logs/snort/alert_json.txt"))
SYNTHETIC_LOG_ROOT = Path(__file__).resolve().parent.parent / "logs" / "synthetic"
SYNTHETIC_SURICATA_LOG = SYNTHETIC_LOG_ROOT / "suricata" / "eve.json"
SYNTHETIC_SNORT_LOG = SYNTHETIC_LOG_ROOT / "snort" / "alert_json.txt"
NOT_VERIFIED = "NOT VERIFIED"


def get_geo_info(ip: str) -> dict[str, str]:
    """Classify approved lab zones without inventing public-IP geolocation."""
    for prefix, name in (("10.77.20.", "ZONE-ATTACK"), ("10.77.30.", "ZONE-VICTIM"), ("10.77.10.", "ZONE-MGMT")):
        if ip.startswith(prefix):
            return {"country": name, "code": "LAB", "flag": "🔒"}
    return {"country": NOT_VERIFIED, "code": "UNKNOWN", "flag": "🌐"}


def load_normalized_alerts(*, include_synthetic: bool = False) -> list[NormalizedAlert]:
    """Load normal input files; the synthetic dataset requires explicit opt-in.

    Known historical simulator events in normal input files are excluded too.
    Unmarked records remain UNKNOWN and are never promoted to RUNTIME.
    """
    sources = [(SURICATA_LOG, stream_eve_log, "suri"), (SNORT_LOG, stream_snort_log, "snort")]
    if include_synthetic:
        sources.extend([
            (SYNTHETIC_SURICATA_LOG, stream_eve_log, "suri"),
            (SYNTHETIC_SNORT_LOG, stream_snort_log, "snort"),
        ])
    alerts: list[NormalizedAlert] = []
    seen_paths: set[Path] = set()
    for path, stream, engine in sources:
        path = Path(path)
        if path.resolve() in seen_paths:
            continue
        seen_paths.add(path.resolve())
        for index, alert in enumerate(stream(path)):
            if path in (SYNTHETIC_SURICATA_LOG, SYNTHETIC_SNORT_LOG):
                alert.data_provenance = DataProvenance.SYNTHETIC
            if not include_synthetic and alert.data_provenance == DataProvenance.SYNTHETIC:
                continue
            source_record = json.dumps(alert.raw_data, sort_keys=True, ensure_ascii=False)
            key = f"{path.resolve()}:{index}:{source_record}"
            alert.id = f"EV-{engine}-{hashlib.sha256(key.encode()).hexdigest()[:16]}"
            alert.source_path = str(path)
            alerts.append(alert)
    alerts.sort(key=lambda alert: (alert.timestamp, alert.id), reverse=True)
    return alerts


def build_incidents(alerts: list[NormalizedAlert]) -> list[Incident]:
    # Synthetic records must not contribute to a runtime/unknown incident.
    engines: dict[DataProvenance, CorrelationEngine] = {}
    incidents: dict[tuple[DataProvenance, str], Incident] = {}
    for alert in sorted(alerts, key=lambda item: item.timestamp):
        engine = engines.setdefault(alert.data_provenance, CorrelationEngine(window_minutes=60))
        incident = engine.process_alert(alert)
        if incident:
            incidents[(alert.data_provenance, incident.incident_id)] = incident
    return list(incidents.values())


def _provenance_counts(alerts: list[NormalizedAlert]) -> dict[str, int]:
    counts = Counter(alert.data_provenance.value for alert in alerts)
    return {origin.value: counts[origin.value] for origin in DataProvenance}


def get_dashboard_summary_telemetry(*, include_synthetic: bool = False) -> dict[str, Any]:
    alerts = load_normalized_alerts(include_synthetic=include_synthetic)
    incidents = build_incidents(alerts)
    total = len(alerts)
    recent = []
    for alert in alerts[:8]:
        recent.append({
            "id": alert.id, "timestamp": alert.timestamp.isoformat(),
            "engine": alert.engine.value, "severity": alert.severity.value,
            "signature": alert.signature, "src_ip": alert.src_ip, "src_port": alert.src_port,
            "dst_ip": alert.dst_ip, "dst_port": alert.dst_port, "category": alert.category,
            "action": "ALERT", "sid": alert.sid,
            "data_provenance": alert.data_provenance.value, "source_path": alert.source_path,
        })
    def top_ips(field: str) -> list[dict[str, Any]]:
        return [{"ip": ip, "count": count, "geo": get_geo_info(ip), "pct": round(count / max(total, 1) * 100, 1)}
                for ip, count in Counter(getattr(alert, field) for alert in alerts).most_common(5)]
    return {
        "data_provenance": DataProvenance.UNKNOWN.value,
        "provenance_counts": _provenance_counts(alerts),
        "include_synthetic": include_synthetic, "runtime_verified": False,
        "verification_status": NOT_VERIFIED,
        "kpis": {
            "critical_alerts": sum(alert.severity == Severity.CRITICAL for alert in alerts),
            "high_alerts": sum(alert.severity == Severity.HIGH for alert in alerts),
            "medium_alerts": sum(alert.severity == Severity.MEDIUM for alert in alerts),
            "low_alerts": sum(alert.severity in (Severity.LOW, Severity.INFO) for alert in alerts),
            "open_incidents": len(incidents), "total_alerts": total,
            "blocked_connections": None, "active_sensors": NOT_VERIFIED, "events_per_sec": None,
        },
        "system_telemetry": {
            "data_provenance": DataProvenance.UNKNOWN.value, "status": NOT_VERIFIED,
            "model": NOT_VERIFIED, "serial": NOT_VERIFIED, "policy_manager_ip": NOT_VERIFIED,
            "policy_manager_connected": None, "firmware": NOT_VERIFIED, "last_backup": NOT_VERIFIED,
            "uptime": NOT_VERIFIED, "cpu_usage_pct": None, "memory_usage_pct": None,
            "disk_usage_pct": None, "object_usage_pct": None, "power_status": NOT_VERIFIED,
            "ports_active": [],
        },
        "policy_status": {"zero_hit_count": None, "period_expired_count": None, "total_policies": None},
        "threat_response_status": {
            "ips_detected": total, "ips_blocked": None, "app_control": None,
            "anti_virus": None, "malicious_site": None, "web_filter": None,
            "dns_filter": None, "c2_block": None, "data_leak_prevention": None,
        },
        "engines": dict(Counter(alert.engine.value for alert in alerts)),
        "categories": dict(Counter(alert.category for alert in alerts)),
        "protocols": dict(Counter(alert.protocol.upper() for alert in alerts)),
        "top_attackers": top_ips("src_ip"), "top_targets": top_ips("dst_ip"),
        "recent_alerts": recent, "timeline": generate_traffic_and_event_timeline(alerts),
    }


def generate_traffic_and_event_timeline(alerts: list[NormalizedAlert]) -> dict[str, Any]:
    now = datetime.now(UTC)
    start = now - timedelta(minutes=60)
    critical = [0] * 12
    high = [0] * 12
    for alert in alerts:
        index = int((alert.timestamp - start).total_seconds() // 300)
        if 0 <= index < 12:
            if alert.severity == Severity.CRITICAL:
                critical[index] += 1
            elif alert.severity == Severity.HIGH:
                high[index] += 1
    return {
        "labels": [(start + timedelta(minutes=5 * index)).strftime("%H:%M") for index in range(12)],
        "rx_kbps": [None] * 12, "tx_kbps": [None] * 12,
        "critical_events": critical, "high_events": high, "blocked_events": [None] * 12,
        "data_provenance": DataProvenance.UNKNOWN.value,
        "provenance_counts": _provenance_counts(alerts), "runtime_verified": False,
    }


def get_simulation_traffic_increments() -> dict[str, Any]:
    """Synthetic record counts only; no inferred network packets or bandwidth."""
    from dashboard.attack_simulator import attack_simulator_engine
    return {
        "data_provenance": DataProvenance.SYNTHETIC.value, "runtime_verified": False,
        "synthetic_records": sum(result.alerts_generated for result in attack_simulator_engine.history),
        "extra_pkts": 0, "extra_bytes": 0, "rx_pps_boost": 0.0, "rx_bps_boost": 0.0,
    }


def get_traffic_analysis_data(time_range: str = "1H", *, include_synthetic: bool = False) -> dict[str, Any]:
    # Alert logs are not packet/byte counters. No metrics adapter is configured.
    return {
        "time_range": time_range, "data_provenance": DataProvenance.UNKNOWN.value,
        "runtime_verified": False, "verification_status": NOT_VERIFIED,
        "include_synthetic": include_synthetic,
        "total_rx_mbps": None, "total_tx_mbps": None, "total_mbps": None,
        "top_sources": [], "top_destinations": [], "top_services": [], "top_protocols": [],
        "top_dest_countries": [], "top_policies": [], "top_interfaces": [],
    }


def get_network_interfaces_telemetry() -> list[dict[str, Any]]:
    """Approved logical adapters, not discovered Linux interfaces or live state."""
    expected = [
        ("soc-gateway", "nic-mgmt", "MGMT", "10.77.10.1/24"),
        ("soc-gateway", "nic-attack", "ATTACK", "10.77.20.1/24"),
        ("soc-gateway", "nic-victim", "VICTIM", "10.77.30.1/24"),
        ("soc-sensor", "nic-monitor", "MONITOR", "NO L3 IP"),
        ("soc-sensor", "nic-mgmt", "MGMT", "10.77.10.20/24"),
        ("soc-victim", "nic-victim", "VICTIM", "10.77.30.20/24"),
        ("soc-attacker", "nic-attack", "ATTACK", "10.77.20.20/24"),
    ]
    records = []
    for device, logical_name, zone, address in expected:
        row = {
            "interface": logical_name, "expected_interface": logical_name,
            "runtime_interface": NOT_VERIFIED, "device": device, "zone": zone,
            "expected_ipv4": address, "ipv4": NOT_VERIFIED, "ipv6": NOT_VERIFIED,
            "status": NOT_VERIFIED, "in_use": None, "type": "EXPECTED CONFIGURATION",
            "data_provenance": DataProvenance.UNKNOWN.value, "runtime_verified": False,
            "link": NOT_VERIFIED, "speed": NOT_VERIFIED, "stp": None,
        }
        row.update({key: None for key in (
            "rx_bps", "tx_bps", "rx_pps", "tx_pps", "rx_bytes", "tx_bytes", "rx_pkts", "tx_pkts",
            "peak_rx", "peak_tx", "avg_rx", "avg_tx",
        )})
        records.append(row)
    return records


def get_assets_telemetry() -> list[dict[str, Any]]:
    expected = [
        ("AST-VICTIM-01", "soc-victim", "10.77.30.20", "ZONE-VICTIM", "Isolated target", "Source"),
        ("AST-GATEWAY-01", "soc-gateway", "10.77.10.1 / 10.77.20.1 / 10.77.30.1", "BOUNDARY", "Default-deny router", "Router"),
        ("AST-SENSOR-01", "soc-sensor", "10.77.10.20", "ZONE-MGMT / MONITOR", "Passive IDS sensor; monitor has no L3 IP", "Destination"),
        ("AST-ATTACKER-01", "soc-attacker", "10.77.20.20", "ZONE-ATTACK", "Authorized lab traffic generator", "None"),
        ("AST-SIEM-01", "soc-wazuh-siem", "10.77.10.10", "ZONE-MGMT", "Wazuh 4.14.7 on approved Windows host", "None"),
    ]
    alerts = load_normalized_alerts()
    result = []
    for asset_id, name, address, zone, role, mirror_role in expected:
        addresses = {value.strip() for value in address.split("/")}
        related = [alert for alert in alerts if alert.src_ip in addresses or alert.dst_ip in addresses]
        result.append({
            "asset_id": asset_id, "name": name, "ip": address, "expected_ip": address,
            "os": NOT_VERIFIED, "zone": zone, "role": role,
            "risk_score": None, "risk_level": NOT_VERIFIED, "open_alerts": len(related),
            "last_seen": NOT_VERIFIED, "status": NOT_VERIFIED, "mirror_status": NOT_VERIFIED,
            "data_provenance": DataProvenance.UNKNOWN.value, "runtime_verified": False,
            "configuration_scope": "APPROVED_BASELINE",
            "mirroring": {"role": mirror_role, "verified": False, "scope": "EXPECTED CONFIGURATION"},
        })
    return result


def get_asset_detail_telemetry(identifier: str, *, include_synthetic: bool = False) -> dict[str, Any] | None:
    ident = identifier.strip().lower()
    aliases = {"ast-vic-01": "ast-victim-01", "ast-gw-01": "ast-gateway-01", "ast-sen-01": "ast-sensor-01", "ast-atk-01": "ast-attacker-01"}
    ident = aliases.get(ident, ident)
    asset = next((dict(row) for row in get_assets_telemetry() if ident in (row["asset_id"].lower(), row["name"].lower()) or ident in {part.strip() for part in row["ip"].split("/")}), None)
    if asset is None:
        try:
            ipaddress.ip_address(ident)
        except ValueError:
            return None
        asset = {
            "asset_id": f"EXT-{ident.replace('.', '-')}", "name": f"Endpoint ({identifier})",
            "ip": identifier, "os": NOT_VERIFIED, "zone": NOT_VERIFIED, "role": NOT_VERIFIED,
            "risk_score": None, "risk_level": NOT_VERIFIED, "status": NOT_VERIFIED,
            "last_seen": NOT_VERIFIED, "mirror_status": NOT_VERIFIED,
            "mirroring": {"role": "UNKNOWN", "verified": False},
            "data_provenance": DataProvenance.UNKNOWN.value, "runtime_verified": False,
        }
    addresses = {part.strip() for part in asset["ip"].split("/")}
    alerts = [alert for alert in load_normalized_alerts(include_synthetic=include_synthetic) if alert.src_ip in addresses or alert.dst_ip in addresses]
    asset.update({
        "recent_alerts": [alert.model_dump(mode="json") for alert in alerts[:15]],
        "open_alerts": len(alerts), "provenance_counts": _provenance_counts(alerts),
        "include_synthetic": include_synthetic, "wazuh_agent": NOT_VERIFIED, "open_services": [],
        "hyperv_vswitch": NOT_VERIFIED, "port_mirror_role": NOT_VERIFIED,
    })
    return asset


def get_sensors_telemetry() -> list[dict[str, Any]]:
    expected = [
        ("SNS-SURI-01", "Suricata IDS", "Primary passive IDS", "8.0.6", "AF_PACKET", "nic-monitor", "/var/log/suricata/eve.json"),
        ("SNS-SNRT-01", "Snort 3", "Secondary offline PCAP validation", "3.12.2.0 (libDAQ 3.0.27)", "OFFLINE PCAP", "NOT APPLICABLE", "logs/snort/alert_json.txt"),
        ("SNS-WAZUH-AGT", "Wazuh Agent (Sensor)", "EVE shipper", "4.14.7", "localfile", "nic-mgmt", "/var/ossec/etc/ossec.conf"),
        ("SNS-WAZUH-MGR", "Wazuh Manager", "SIEM manager", "4.14.7", "TCP 1514/1515", "NOT VERIFIED", "/var/ossec/logs/alerts/alerts.json"),
        ("SNS-INDEXER", "Wazuh Indexer", "SIEM indexer", "4.14.7", "LOCALHOST API", "127.0.0.1:9200", "wazuh-alerts-4.x-*"),
        ("SNS-CORRELATION", "Correlation Engine", "Local event correlation", "NOT VERIFIED", "Local files", "NOT APPLICABLE", "analyzer/detection/correlation_engine.py"),
        ("SNS-AI-COPILOT", "AI Orchestrator & HITL", "Incident assistance", "NOT VERIFIED", "Configured provider", "NOT VERIFIED", "analyzer/ai/orchestrator.py"),
    ]
    return [{
        "id": sensor_id, "name": name, "role": role, "version": version,
        "expected_version": version, "version_verified": False,
        "capture_mode": mode, "interface": NOT_VERIFIED, "expected_interface": interface,
        "status": NOT_VERIFIED, "health": NOT_VERIFIED, "heartbeat": NOT_VERIFIED,
        "last_event": NOT_VERIFIED, "eps": None, "active_rules": None, "log_path": log,
        "data_provenance": DataProvenance.UNKNOWN.value, "runtime_verified": False,
    } for sensor_id, name, role, version, mode, interface, log in expected]


def get_security_policies_telemetry() -> list[dict[str, Any]]:
    # Baseline intent only. Applied nftables configuration must be observed independently.
    expected = [
        ("FW-001", "Default deny", "ANY", "ANY", "ANY", "DROP"),
        ("FW-002", "Authorized Attack to Victim lab traffic", "10.77.20.0/24", "10.77.30.0/24", "Authorized tests", "ACCEPT"),
        ("FW-003", "Deny Attack to Management", "10.77.20.0/24", "10.77.10.0/24", "ANY", "DROP"),
        ("FW-004", "Victim Wazuh forwarding", "10.77.30.20", "10.77.10.10", "TCP 1514,1515", "ACCEPT"),
        ("FW-005", "Sensor Wazuh forwarding", "10.77.10.20", "10.77.10.10", "TCP 1514,1515", "ACCEPT"),
        ("FW-006", "Analyst dashboard", "Approved analyst", "10.77.10.10", "HTTPS 443", "ACCEPT"),
    ]
    return [{
        "policy_id": policy_id, "name": name, "category": "BASELINE_INTENT",
        "source": source, "destination": destination, "service": service, "action": action,
        "hits": None, "last_hit": NOT_VERIFIED, "status": NOT_VERIFIED, "is_zero_hit": None,
        "data_provenance": DataProvenance.UNKNOWN.value, "runtime_verified": False,
    } for policy_id, name, source, destination, service, action in expected]


def get_threats_countries_data() -> list[dict[str, Any]]:
    # No GeoIP provider is configured, so geographic claims remain unverified.
    groups: dict[str, list[NormalizedAlert]] = defaultdict(list)
    for alert in load_normalized_alerts():
        groups[get_geo_info(alert.src_ip)["country"]].append(alert)
    return [{
        "country": country, "code": "LAB" if country.startswith("ZONE-") else "UNKNOWN",
        "flag": "🌐", "attack_count": len(alerts), "blocked_count": None,
        "critical_count": sum(alert.severity == Severity.CRITICAL for alert in alerts),
        "top_ip": Counter(alert.src_ip for alert in alerts).most_common(1)[0][0],
        "top_rule": alerts[0].signature, "severity": alerts[0].severity.value,
        "lat": None, "lng": None, "data_provenance": DataProvenance.UNKNOWN.value,
        "provenance_counts": _provenance_counts(alerts), "runtime_verified": False,
    } for country, alerts in groups.items()]
