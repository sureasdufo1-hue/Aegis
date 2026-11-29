"""
remote_infra_adapter.py
Adapter to normalize and enrich raw logs from remote infrastructure (LOG/ELK Server 192.168.30.3, infra-logs-*)
into standard SOC NormalizedAlert and telemetry objects for the Aegis SOC Command Center.
"""

from datetime import UTC, datetime
from typing import Any, Dict, List, Optional


def map_action_to_mitre(action: str, dst_port: Optional[int] = None) -> Dict[str, str]:
    """Map infrastructure event action and destination port to MITRE ATT&CK v19.2 technique."""
    if action == "ssh-login-failure":
        return {
            "technique_id": "T1110.001",
            "technique_name": "Brute Force: Password Guessing",
            "tactic": "Credential Access"
        }
    elif action == "firewall-drop":
        if dst_port == 22:
            return {
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery (SSH Port Probe)",
                "tactic": "Discovery"
            }
        elif dst_port in (80, 443, 8080):
            return {
                "technique_id": "T1190",
                "technique_name": "Exploit Public-Facing Application (Web Probe)",
                "tactic": "Initial Access"
            }
        elif dst_port in (3306, 5432):
            return {
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery (Database Port Probe)",
                "tactic": "Discovery"
            }
        else:
            return {
                "technique_id": "T1046",
                "technique_name": "Network Service Discovery (Reconnaissance)",
                "tactic": "Discovery"
            }
    elif action in ("web-access", "web-error"):
        return {
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application",
            "tactic": "Initial Access"
        }
    else:
        return {
            "technique_id": "T1059",
            "technique_name": "Command and Scripting Interpreter",
            "tactic": "Execution"
        }


def normalize_infra_event(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a raw Elasticsearch infra-logs-* hit into a normalized Aegis SOC event."""
    src = hit.get("_source", {})
    syslog = src.get("syslog", {})
    event = src.get("event", {})
    iptables = src.get("iptables", {})
    source = src.get("source", {})
    destination = src.get("destination", {})

    action = event.get("action") or "system-event"
    dst_port = destination.get("port") or (int(iptables.get("DPT")) if iptables.get("DPT") else None)
    src_port = source.get("port") or (int(iptables.get("SPT")) if iptables.get("SPT") else None)
    src_ip = source.get("ip") or iptables.get("SRC") or syslog.get("source_ip") or "unknown"
    dst_ip = destination.get("ip") or iptables.get("DST") or "192.168.30.2"
    protocol = src.get("network", {}).get("transport") or iptables.get("PROTO", "tcp").lower()

    mitre = map_action_to_mitre(action, dst_port)

    # Determine severity
    if action == "ssh-login-failure":
        severity = 3  # High / Critical
        severity_label = "HIGH"
    elif action == "firewall-drop":
        severity = 2  # Medium / High
        severity_label = "HIGH" if dst_port == 22 else "MEDIUM"
    elif action == "web-error":
        severity = 2
        severity_label = "MEDIUM"
    else:
        severity = 1
        severity_label = "LOW"

    # Signature naming
    if action == "firewall-drop":
        sig = f"NET-FW DROP Inbound {protocol.upper()} Port {dst_port or 'N/A'}"
    elif action == "ssh-login-failure":
        sig = f"AUTH SSH Failed Login Attempt from {src_ip}"
    elif action == "web-access":
        sig = "WEB HTTP Inbound Request"
    elif action == "web-error":
        sig = "WEB HTTP Error Response (4xx/5xx)"
    else:
        sig = f"SYS {syslog.get('program', 'system')} Event"

    return {
        "id": hit.get("_id"),
        "index": hit.get("_index"),
        "timestamp": src.get("@timestamp") or datetime.now(UTC).isoformat(),
        "engine": "iptables" if action == "firewall-drop" else ("auth" if "ssh" in action else "apache"),
        "action": action,
        "signature": sig,
        "severity": severity,
        "severity_label": severity_label,
        "source_ip": src_ip,
        "source_port": src_port,
        "destination_ip": dst_ip,
        "destination_port": dst_port,
        "protocol": protocol,
        "host": syslog.get("host_name") or src.get("host", {}).get("name") or "unknown",
        "mitre_technique_id": mitre["technique_id"],
        "mitre_technique_name": mitre["technique_name"],
        "mitre_tactic": mitre["tactic"],
        "raw_message": src.get("message", "")
    }
