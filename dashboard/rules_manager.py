"""
dashboard/rules_manager.py
Authoritative Detection-as-Code (DaC) Rule Manager for SOC Lab Dashboard.
Parses real Suricata 8.0.6, Snort 3.12.2, and Wazuh 4.14.7 rule definitions
directly from repository rule files. Source declarations do not prove deployment.
Hit statistics describe only explicitly runtime-labelled loaded source records.
"""

from __future__ import annotations

import logging
import re
import stat
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from typing import Any

from analyzer.ai.localization.korean_dict import (
    MITRE_TECHNIQUE_MAP,
    SIGNATURE_MAP,
)
from analyzer.models import DataProvenance, EngineType, classify_data_provenance
from analyzer.parsers.snort_identity import parse_snort_identity

REPO_ROOT = Path(__file__).resolve().parent.parent
LOGGER = logging.getLogger(__name__)


def _declared_mitre_ids(options: str) -> list[str]:
    """Read metadata options, excluding quoted messages/content and SID guesses."""
    fields = []
    start = 0
    quoted = escaped = False
    for index, char in enumerate(options):
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == ';' and not quoted:
            fields.append(options[start:index])
            start = index + 1
    if not quoted:
        fields.append(options[start:])
    ids = []
    for field in fields:
        metadata = re.fullmatch(r"\s*metadata\s*:\s*(.*)", field)
        if metadata:
            for item in metadata.group(1).split(','):
                value = re.fullmatch(r"\s*attack_technique\s+(T[0-9]{4}(?:\.[0-9]{3})?)\s*", item)
                if value and value.group(1) not in ids:
                    ids.append(value.group(1))
    return ids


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
                gid_m = re.search(r"\bgid\s*:\s*(\d+)\s*;", opts)
                rev_m = re.search(r"\brev\s*:\s*(\d+)\s*;", opts)
                msg_m = re.search(r'\bmsg\s*:\s*"([^"]+)"\s*;', opts)
                classtype_m = re.search(r"\bclasstype\s*:\s*([^;]+)\s*;", opts)
                mitre_ids = _declared_mitre_ids(opts)
                sev_m = re.search(r"severity\s+([A-Za-z]+)", opts)
                stage_m = re.search(r"stage\s+([A-Za-z0-9_\s]+)", opts)

                sid = int(sid_m.group(1)) if sid_m else 0
                rev = int(rev_m.group(1)) if rev_m else 1
                msg = msg_m.group(1) if msg_m else f"Suricata Rule {sid}"
                classtype = classtype_m.group(1).strip() if classtype_m else "ids-rule"
                mitre_id = mitre_ids[0] if mitre_ids else ""
                severity = sev_m.group(1).strip().upper() if sev_m else "MEDIUM"
                stage = stage_m.group(1).strip() if stage_m else "Detection"

                # Preserve declared metadata; SID ranges and words are not
                # observed ATT&CK behavior or a substitute for missing metadata.

                # Korean localization from SIGNATURE_MAP
                sig_info = SIGNATURE_MAP.get(msg, {})
                ko_title = sig_info.get("ko_title", msg)

                rules.append({
                    "id": f"suri-{sid}",
                    "engine": "Suricata",
                    "engine_version": "8.0.6",
                    "engine_role": "Primary Real-Time IDS (AF_PACKET)",
                    "sid": sid,
                    "gid": int(gid_m.group(1)) if gid_m else 1,
                    "rev": rev,
                    "action": action,
                    "protocol": proto,
                    "source": src,
                    "destination": dst,
                    "msg": msg,
                    "ko_title": ko_title,
                    "classtype": classtype,
                    "mitre_id": mitre_id,
                    "mitre_ids": mitre_ids,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(mitre_id, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": line_no,
                    "status": "SOURCE_ONLY",
                    "runtime_status": "NOT VERIFIED",
                    "mitre_mapping_status": "RULE_DECLARED" if mitre_id else "NOT VERIFIED",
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
                gid_m = re.search(r"\bgid\s*:\s*(\d+)\s*;", opts)
                rev_m = re.search(r"\brev\s*:\s*(\d+)\s*;", opts)
                msg_m = re.search(r'\bmsg\s*:\s*"([^"]+)"\s*;', opts)
                classtype_m = re.search(r"\bclasstype\s*:\s*([^;]+)\s*;", opts)

                sid = int(sid_m.group(1)) if sid_m else 0
                rev = int(rev_m.group(1)) if rev_m else 1
                msg = msg_m.group(1) if msg_m else f"Snort Rule {sid}"
                classtype = classtype_m.group(1).strip() if classtype_m else "snort-rule"

                # ATT&CK mappings are source declarations, not SID/message guesses.
                mitre_ids = _declared_mitre_ids(opts)
                mitre_id = mitre_ids[0] if mitre_ids else ""
                severity = "MEDIUM"
                stage = "Offline Validation"
                if "Scan" in msg or "910002" in str(sid):
                    stage = "Reconnaissance"
                elif "SQL" in msg or "XSS" in msg or "Log4j" in msg or "LFI" in msg:
                    severity = "HIGH"
                    stage = "Initial Access"
                elif "Reverse Shell" in msg or "910003" in str(sid):
                    severity = "CRITICAL"
                    stage = "Execution"
                elif "Flood" in msg or "Ping" in msg:
                    stage = "Impact"

                sig_info = SIGNATURE_MAP.get(msg, {})
                ko_title = sig_info.get("ko_title", msg)

                rules.append({
                    "id": f"snort-{sid}",
                    "engine": "Snort",
                    "engine_version": "3.12.2.0",
                    "engine_role": "Secondary DaC / Offline PCAP Verification",
                    "sid": sid,
                    "gid": int(gid_m.group(1)) if gid_m else 1,
                    "rev": rev,
                    "action": action,
                    "protocol": proto,
                    "source": src,
                    "destination": dst,
                    "msg": msg,
                    "ko_title": ko_title,
                    "classtype": classtype,
                    "mitre_id": mitre_id,
                    "mitre_ids": mitre_ids,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(mitre_id, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": line_no,
                    "status": "SOURCE_ONLY",
                    "runtime_status": "NOT VERIFIED",
                    "mitre_mapping_status": "RULE_DECLARED" if mitre_id else "NOT VERIFIED",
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
                    "gid": None,
                    "rev": None,
                    "action": f"LEVEL {level}",
                    "protocol": "EVE/JSON",
                    "source": "Agent (soc-sensor / soc-victim)",
                    "destination": "soc-wazuh-manager (1514/TCP)",
                    "msg": desc,
                    "ko_title": desc,
                    "classtype": "siem-correlation",
                    "mitre_id": primary_mitre,
                    "mitre_ids": mitre_ids,
                    "mitre_technique": MITRE_TECHNIQUE_MAP.get(primary_mitre, {}).get("name", ""),
                    "stage": stage,
                    "severity": severity,
                    "file": rel_path,
                    "line": 0,
                    "status": "SOURCE_ONLY",
                    "runtime_status": "NOT VERIFIED",
                    "mitre_mapping_status": "RULE_DECLARED" if primary_mitre else "NOT VERIFIED",
                    "raw": raw_xml,
                })
        except (ET.ParseError, OSError, ValueError):
            LOGGER.warning("Wazuh rule source unavailable: %s", rel_path)
            continue
    return rules


def get_repository_detection_rules(repo_root: Path | None = None) -> list[dict[str, Any]]:
    """Read declarations only; never load event files or infer runtime status."""
    root = repo_root or REPO_ROOT
    return _parse_suricata_rules(root) + _parse_snort_rules(root) + _parse_wazuh_rules(root)


def _native_hit_identity(alert: Any) -> tuple[str, int | None, int, int | None]:
    """Use the owning engine's native ID; preserve absent revision as unknown."""
    raw = alert.raw_data
    engine = alert.engine
    if engine == EngineType.SURICATA:
        native = raw["alert"]
        gid, sid, rev = native["gid"], native["signature_id"], native.get("rev")
    elif engine == EngineType.SNORT:
        gid, sid, parsed_rev = parse_snort_identity(raw)
        if "rule" not in raw and "gid" not in raw:
            raise ValueError("NATIVE_GENERATOR_REQUIRED")
        rev = parsed_rev if "rule" in raw or "rev" in raw else None
    elif engine == EngineType.WAZUH:
        native = raw["rule"]
        value = native["id"]
        sid = int(value) if type(value) is str and re.fullmatch(r"[0-9]+", value) else value
        gid, rev = None, native.get("rev")
    else:
        raise ValueError("OWNING_ENGINE_REQUIRED")
    if (type(sid) is not int or sid != alert.sid or
            (engine != EngineType.WAZUH and type(gid) is not int) or
            (gid is not None and (type(gid) is not int or gid != alert.gid)) or
            (rev is not None and (type(rev) is not int or rev != alert.rev))):
        raise ValueError("NATIVE_AND_NORMALIZED_IDENTITY_DIFFER")
    return engine.value, gid, sid, rev


def _loaded_hit_statistics(alerts: list[Any]) -> tuple[Counter, dict, set, set]:
    """Count a loaded subset, never engine health, global misses or SIEM joins."""
    counts: Counter = Counter()
    latest: dict = {}
    available: set[str] = set()
    invalid: set[str] = set()
    source_ok: dict[str, bool] = {}
    for alert in alerts:
        raw = getattr(alert, "raw_data", {})
        # Synthetic markers override a claimed RUNTIME label; UNKNOWN stays out.
        if (getattr(alert, "data_provenance", None) != DataProvenance.RUNTIME or
                not isinstance(raw, dict) or classify_data_provenance(raw) != DataProvenance.RUNTIME):
            continue
        engine = getattr(alert, "engine", None)
        if engine not in (EngineType.SURICATA, EngineType.SNORT, EngineType.WAZUH):
            continue
        name = engine.value
        try:
            path = alert.source_path
            if not isinstance(path, str) or not path.strip():
                raise ValueError("RECORDED_SOURCE_REQUIRED")
            if path not in source_ok:
                info = Path(path).lstat()
                source_ok[path] = stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode)
            if not source_ok[path]:
                raise ValueError("REGULAR_RECORDED_SOURCE_REQUIRED")
            key = _native_hit_identity(alert)
            counts[key] += 1
            if key not in latest or alert.timestamp > latest[key]:
                latest[key] = alert.timestamp
            available.add(name)
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            # Do not turn an unavailable or inconsistent engine source into zero.
            invalid.add(name)
    return counts, latest, available, invalid


def get_all_detection_rules(repo_root: Path | None = None) -> dict[str, Any]:
    root = repo_root or REPO_ROOT
    suri_rules = _parse_suricata_rules(root)
    snort_rules = _parse_snort_rules(root)
    wazuh_rules = _parse_wazuh_rules(root)

    # Only the explicitly labelled loaded subset is counted. A repository rule
    # and a Suricata hit do not establish deployment or a Wazuh rule match.
    from dashboard.telemetry import load_normalized_alerts

    try:
        alerts = load_normalized_alerts()
        counts, latest, available, invalid = _loaded_hit_statistics(alerts)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
        counts, latest, available, invalid = Counter(), {}, set(), set()

    all_rules = suri_rules + snort_rules + wazuh_rules
    for r in all_rules:
        engine = r["engine"].upper()
        key = engine, r["gid"], r["sid"], r["rev"]
        unknown_revision = (key[3] is not None and (engine, key[1], key[2], None) in counts)
        if key[3] is None:
            unknown_revision = any(k[:3] == key[:3] and k[3] is not None for k in counts)
        observed = engine in available and engine not in invalid and not unknown_revision
        r["hits"] = counts[key] if observed else None
        r["last_hit"] = latest[key].isoformat() if observed and key in latest else None
        r["hits_scope"] = "LOADED_SUBSET_NOT_GLOBAL" if observed else "NOT VERIFIED"
        r["hits_verification_status"] = "SOURCE_RECORDS_ONLY" if observed else "NOT VERIFIED"

    # Aggregates
    severity_breakdown = Counter(r["severity"] for r in all_rules)
    stage_breakdown = Counter(r["stage"] for r in all_rules)

    return {
        "catalog_scope": "REPOSITORY_SOURCE_ONLY",
        "runtime_status": "NOT VERIFIED",
        "hit_statistics_scope": "LOADED_SUBSET_NOT_GLOBAL",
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

