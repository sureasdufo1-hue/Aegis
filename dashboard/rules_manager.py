"""
dashboard/rules_manager.py
Authoritative Detection-as-Code (DaC) Rule Manager for SOC Lab Dashboard.
Parses real Suricata 8.0.6, Snort 3.12.2, and Wazuh 4.14.7 rule definitions
directly from repository rule files and correlates live event hit statistics.
Strictly zero synthetic/mock generation.
"""

from __future__ import annotations

import os
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

from analyzer.ai.localization.korean_dict import (
    ENGINE_MAP,
    MITRE_TECHNIQUE_MAP,
    SEVERITY_MAP,
    SIGNATURE_MAP,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_suricata_rules(repo_root: Path) -> list[dict[str, Any]]:
    rules = []
    rule_dir = repo_root / "suricata" / "rules"
    if not rule_dir.exists():
        return rules

    for rpath in sorted(rule_dir.glob("*.rules")):
        rel_path = rpath.relative_to(repo_root).as_posix()
        with open(rpath, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if not line.startswith(("alert", "drop", "pass", "reject")):
                    continue

                # Header extraction: action proto src src_port -> dst dst_port
                m_header = re.match(
                    r"^([a-z]+)\s+([a-zA-Z0-9_\$]+)\s+([^\s]+)\s+([^\s]+)\s*->\s*([^\s]+)\s+([^\s]+)\s*\((.*)\)$",
                    line,
                )
                action = "ALERT"
                proto = "TCP"
                src = "$EXTERNAL_NET any"
                dst = "$HOME_NET any"
                opts = line
                if m_header:
                    action = m_header.group(1).upper()
                    proto = m_header.group(2).upper()
                    src = f"{m_header.group(3)}:{m_header.group(4)}"
                    dst = f"{m_header.group(5)}:{m_header.group(6)}"
                    opts = m_header.group(7)

                sid_m = re.search(r"\bsid\s*:\s*(\d+)\s*;", opts)
                rev_m = re.search(r"\brev\s*:\s*(\d+)\s*;", opts)
                msg_m = re.search(r'\bmsg\s*:\s*"([^"]+)"\s*;', opts)
                classtype_m = re.search(r"\bclasstype\s*:\s*([^;]+)\s*;", opts)
                mitre_m = re.search(r"attack_technique\s+([T0-9\.]+)", opts)
                sev_m = re.search(r"severity\s+([A-Za-z]+)", opts)
                stage_m = re.search(r"stage\s+([A-Za-z0-9_\s]+)", opts)

                sid = int(sid_m.group(1)) if sid_m else 0
                rev = int(rev_m.group(1)) if rev_m else 1
                msg = msg_m.group(1) if msg_m else f"Suricata Rule {sid}"
                classtype = classtype_m.group(1).strip() if classtype_m else "ids-rule"
                mitre_id = mitre_m.group(1).strip() if mitre_m else ""
                severity = sev_m.group(1).strip().upper() if sev_m else "MEDIUM"
                stage = stage_m.group(1).strip() if stage_m else "Detection"

                # If mitre_id is missing, infer from known signature mapping or classtype
                if not mitre_id:
                    if "9000" in str(sid) or "Scan" in msg or "scan" in msg:
                        mitre_id = "T1046"
                    elif "9010" in str(sid) or "SQL" in msg or "Log4j" in msg:
                        mitre_id = "T1190"
                    elif "9020" in str(sid) or "Brute" in msg or "SSH" in msg:
                        mitre_id = "T1110.001"
                    elif "9030" in str(sid) or "C2" in msg or "Reverse Shell" in msg:
                        mitre_id = "T1071"

                # Korean localization from SIGNATURE_MAP
                sig_info = SIGNATURE_MAP.get(msg, {})
                ko_title = sig_info.get("ko_title", msg)

                rules.append({
                    "id": f"suri-{sid}",
                    "engine": "Suricata",
                    "engine_version": "8.0.6",
                    "engine_role": "Primary Real-Time IDS (AF_PACKET)",
                    "sid": sid,
                    "rev": rev,
                    "action": action,
                    "protocol": proto,
                    "source": src,
                    "destination": dst,
                    "msg": msg,
                    "ko_title": ko_title,
                    "classtype": classtype,
                    "mitre_id": mitre_id,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(mitre_id, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": line_no,
                    "status": "ACTIVE",
                    "raw": line,
                })
    return rules


def _parse_snort_rules(repo_root: Path) -> list[dict[str, Any]]:
    rules = []
    rule_dir = repo_root / "snort" / "rules"
    if not rule_dir.exists():
        return rules

    for rpath in sorted(rule_dir.glob("*.rules")):
        rel_path = rpath.relative_to(repo_root).as_posix()
        with open(rpath, "r", encoding="utf-8", errors="ignore") as f:
            for line_no, raw_line in enumerate(f, start=1):
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if not line.startswith(("alert", "drop", "pass", "block", "reject")):
                    continue

                m_header = re.match(
                    r"^([a-z]+)\s+([a-zA-Z0-9_\$]+)\s+([^\s]+)\s+([^\s]+)\s*->\s*([^\s]+)\s+([^\s]+)\s*\((.*)\)$",
                    line,
                )
                action = "ALERT"
                proto = "TCP"
                src = "$EXTERNAL_NET any"
                dst = "$HOME_NET any"
                opts = line
                if m_header:
                    action = m_header.group(1).upper()
                    proto = m_header.group(2).upper()
                    src = f"{m_header.group(3)}:{m_header.group(4)}"
                    dst = f"{m_header.group(5)}:{m_header.group(6)}"
                    opts = m_header.group(7)

                sid_m = re.search(r"\bsid\s*:\s*(\d+)\s*;", opts)
                rev_m = re.search(r"\brev\s*:\s*(\d+)\s*;", opts)
                msg_m = re.search(r'\bmsg\s*:\s*"([^"]+)"\s*;', opts)
                classtype_m = re.search(r"\bclasstype\s*:\s*([^;]+)\s*;", opts)

                sid = int(sid_m.group(1)) if sid_m else 0
                rev = int(rev_m.group(1)) if rev_m else 1
                msg = msg_m.group(1) if msg_m else f"Snort Rule {sid}"
                classtype = classtype_m.group(1).strip() if classtype_m else "snort-rule"

                # Infer MITRE & Severity
                mitre_id = ""
                severity = "MEDIUM"
                stage = "Offline Validation"
                if "Scan" in msg or "910002" in str(sid):
                    mitre_id = "T1046"
                    stage = "Reconnaissance"
                elif "SQL" in msg or "XSS" in msg or "Log4j" in msg or "LFI" in msg:
                    mitre_id = "T1190"
                    severity = "HIGH"
                    stage = "Initial Access"
                elif "Reverse Shell" in msg or "910003" in str(sid):
                    mitre_id = "T1059.004"
                    severity = "CRITICAL"
                    stage = "Execution"
                elif "Flood" in msg or "Ping" in msg:
                    mitre_id = "T1498"
                    stage = "Impact"

                sig_info = SIGNATURE_MAP.get(msg, {})
                ko_title = sig_info.get("ko_title", msg)

                rules.append({
                    "id": f"snort-{sid}",
                    "engine": "Snort",
                    "engine_version": "3.12.2.0",
                    "engine_role": "Secondary DaC / Offline PCAP Verification",
                    "sid": sid,
                    "rev": rev,
                    "action": action,
                    "protocol": proto,
                    "source": src,
                    "destination": dst,
                    "msg": msg,
                    "ko_title": ko_title,
                    "classtype": classtype,
                    "mitre_id": mitre_id,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(mitre_id, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": line_no,
                    "status": "ACTIVE",
                    "raw": line,
                })
    return rules


def _parse_wazuh_rules(repo_root: Path) -> list[dict[str, Any]]:
    rules = []
    rule_dir = repo_root / "wazuh" / "rules"
    if not rule_dir.exists():
        return rules

    for rpath in sorted(rule_dir.glob("*.xml")):
        rel_path = rpath.relative_to(repo_root).as_posix()
        try:
            tree = ET.parse(rpath)
            root = tree.getroot()
            for rule_elem in root.findall(".//rule"):
                rule_id_str = rule_elem.get("id")
                if not rule_id_str:
                    continue
                rule_id = int(rule_id_str)
                level = int(rule_elem.get("level", "3"))

                desc_elem = rule_elem.find("description")
                desc = desc_elem.text.strip() if desc_elem is not None and desc_elem.text else f"Wazuh Rule {rule_id}"

                mitre_ids = [m.text.strip() for m in rule_elem.findall(".//mitre/id") if m.text]
                primary_mitre = mitre_ids[0] if mitre_ids else ""

                severity = "INFO"
                if level >= 12:
                    severity = "CRITICAL"
                elif level >= 8:
                    severity = "HIGH"
                elif level >= 5:
                    severity = "MEDIUM"
                elif level >= 3:
                    severity = "LOW"

                stage = "SIEM Correlation"
                if "Recon" in desc or "Scanning" in desc:
                    stage = "Reconnaissance"
                elif "Web" in desc:
                    stage = "Initial Access"
                elif "Brute" in desc:
                    stage = "Credential Access"
                elif "Malware" in desc or "Reverse Shell" in desc or "Takeover" in desc:
                    stage = "Command and Control"

                raw_xml = ET.tostring(rule_elem, encoding="utf-8").decode("utf-8").strip()

                rules.append({
                    "id": f"wazuh-{rule_id}",
                    "engine": "Wazuh",
                    "engine_version": "4.14.7",
                    "engine_role": "Central SIEM & Host Agent EVE Correlator",
                    "sid": rule_id,
                    "rev": 1,
                    "action": f"LEVEL {level}",
                    "protocol": "EVE/JSON",
                    "source": "Agent (soc-sensor / soc-victim)",
                    "destination": "soc-wazuh-manager (1514/TCP)",
                    "msg": desc,
                    "ko_title": desc,
                    "classtype": "siem-correlation",
                    "mitre_id": primary_mitre,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(primary_mitre, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": 0,
                    "status": "ACTIVE",
                    "raw": raw_xml,
                })
        except Exception:
            continue
    return rules


def get_all_detection_rules(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or REPO_ROOT
    suri_rules = _parse_suricata_rules(root)
    snort_rules = _parse_snort_rules(root)
    wazuh_rules = _parse_wazuh_rules(root)

    # Correlate live hits from actual logs if available
    from dashboard.telemetry import load_normalized_alerts

    try:
        alerts = load_normalized_alerts()
        # Count hits per SID
        hits_by_sid: Counter[int] = Counter()
        last_hit_by_sid: dict[int, str] = {}
        for a in alerts:
            hits_by_sid[a.sid] += 1
            if a.sid not in last_hit_by_sid:
                ts_str = a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if hasattr(a.timestamp, "strftime") else str(a.timestamp)[:19]
                last_hit_by_sid[a.sid] = ts_str
    except Exception:
        hits_by_sid = Counter()
        last_hit_by_sid = {}

    all_rules = suri_rules + snort_rules + wazuh_rules
    for r in all_rules:
        sid = r["sid"]
        hit_count = hits_by_sid.get(sid, 0)
        # If Wazuh rule with ^9000 regex, sum relevant hits
        if r["engine"] == "Wazuh":
            if sid == 100101:  # recon
                hit_count = sum(cnt for s, cnt in hits_by_sid.items() if str(s).startswith("9000"))
            elif sid == 100102:  # web
                hit_count = sum(cnt for s, cnt in hits_by_sid.items() if str(s).startswith("9010"))
            elif sid == 100103:  # auth
                hit_count = sum(cnt for s, cnt in hits_by_sid.items() if str(s).startswith("9020"))
            elif sid == 100104:  # c2
                hit_count = sum(cnt for s, cnt in hits_by_sid.items() if str(s).startswith("9030"))

        r["hits"] = hit_count
        r["last_hit"] = last_hit_by_sid.get(sid, "미탐지" if hit_count == 0 else "최근 관측")

    # Aggregates
    severity_breakdown = Counter(r["severity"] for r in all_rules)
    stage_breakdown = Counter(r["stage"] for r in all_rules)

    return {
        "total_rules": len(all_rules),
        "suricata_count": len(suri_rules),
        "snort_count": len(snort_rules),
        "wazuh_count": len(wazuh_rules),
        "severity_summary": dict(severity_breakdown),
        "stage_summary": dict(stage_breakdown),
        "rules": all_rules,
    }


def get_rule_by_id(rule_id: str | int, repo_root: Path | None = None) -> dict[str, Any] | None:
    data = get_all_detection_rules(repo_root=repo_root)
    clean_id = str(rule_id).strip().lower()
    for r in data["rules"]:
        if r["id"].lower() == clean_id or str(r["sid"]).lower() == clean_id:
            return r
    return None

