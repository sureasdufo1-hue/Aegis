"""Aggregates live alerts and auto-correlated incidents for publicly exposed Azure web assets.

Links:
- Highpass Production Web Server (`aegis-highpass-soc.japaneast.cloudapp.azure.com` / `20.222.125.133`)
- Azure Cloud Honeypot (`20.78.202.196`)
- Active EDL Kernel Firewall Containment (`table inet aegis_edl`)
"""
from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _safe_load_json(path: Path) -> dict[str, Any]:
    if not path.exists() or path.is_symlink():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _severity_from_level(level: int) -> str:
    if level >= 12:
        return "CRITICAL"
    if level >= 8:
        return "HIGH"
    if level >= 5:
        return "MEDIUM"
    return "LOW"


def build_public_assets_alerts_and_cases(runtime_dir: Path) -> dict[str, Any]:
    """Build unified live alerts & correlated incidents across public Azure resources."""
    hp = _safe_load_json(runtime_dir / "highpass_prod_status.json")
    hp_connected = bool(hp.get("connected"))
    hp_fqdn = str(hp.get("fqdn") or "aegis-highpass-soc.japaneast.cloudapp.azure.com")
    hp_ip = str(hp.get("host_ip") or "20.222.125.133")
    hp_edl = hp.get("edl_firewall") if isinstance(hp.get("edl_firewall"), dict) else {}
    edl_blocked_set = {str(ip) for ip in (hp_edl.get("blocked_ips") or [])}

    cloud = _safe_load_json(runtime_dir / "cloud_honeypot_status.json")
    cloud_connected = bool(cloud.get("connected"))
    cloud_ip = str(cloud.get("sensor_host") or "20.78.202.196")

    watchlist = _safe_load_json(runtime_dir / "deception_watchlist.json")
    wl_entries = watchlist.get("entries") if isinstance(watchlist.get("entries"), list) else []

    alerts: list[dict[str, Any]] = []
    incidents_by_ip: dict[str, dict[str, Any]] = {}

    def _ensure_incident(ip: str, first_ts: str) -> dict[str, Any]:
        if ip not in incidents_by_ip:
            incidents_by_ip[ip] = {
                "case_id": f"CASE-PUB-{ip.replace('.', '-')}",
                "attacker_ip": ip,
                "first_seen_utc": first_ts,
                "last_seen_utc": first_ts,
                "assets": set(),
                "rule_ids": set(),
                "max_level": 0,
                "event_count": 0,
                "edl_blocked_on_highpass": ip in edl_blocked_set,
                "sample_targets": [],
            }
        return incidents_by_ip[ip]

    # 1. Highpass Production suspicious & notable events
    for ev in (hp.get("recent_suspicious") or []):
        ip = str(ev.get("ip") or "unknown")
        ts = str(ev.get("timestamp") or "")
        cat = str(ev.get("category") or "scanner_4xx")
        method = str(ev.get("method") or "GET")
        uri = str(ev.get("uri") or "/")
        status = int(ev.get("status") or 0)
        if cat == "injection_attack":
            rule_id, level, title = "100162", 12, f"Highpass 웹 인젝션·경로탐색 시도 ({method} {uri})"
        elif cat == "sensitive_probe":
            rule_id, level, title = "100161", 8, f"Highpass 민감 경로 탐침 ({method} {uri})"
        else:
            rule_id, level, title = "100163", 6, f"Highpass 외부 4xx 스캔 탐지 ({method} {uri} · HTTP {status})"

        alerts.append({
            "severity": _severity_from_level(level),
            "level": level,
            "timestamp_utc": ts,
            "asset_name": "Highpass Production",
            "asset_target": f"{hp_fqdn} ({hp_ip})",
            "src_ip": ip,
            "title": title,
            "rule_id": f"Wazuh {rule_id}",
            "containment": "EDL_BLOCKED" if ip in edl_blocked_set else "MONITORING",
        })
        inc = _ensure_incident(ip, ts)
        inc["assets"].add(f"Highpass Prod ({hp_ip})")
        inc["rule_ids"].add(rule_id)
        inc["max_level"] = max(inc["max_level"], level)
        inc["event_count"] += 1
        if ts > inc["last_seen_utc"]:
            inc["last_seen_utc"] = ts
        if len(inc["sample_targets"]) < 3 and f"{method} {uri}" not in inc["sample_targets"]:
            inc["sample_targets"].append(f"{method} {uri}")

    # 2. Azure Honeypot live attacker events
    for ev in (cloud.get("recent_events") or []):
        ip = str(ev.get("src_ip") or "unknown")
        ts = str(ev.get("timestamp") or "")
        sensor = str(ev.get("sensor") or "cowrie")
        event_name = str(ev.get("event") or "probe")
        detail = str(ev.get("detail") or "")
        level = 12 if ip in edl_blocked_set else (10 if sensor == "cowrie" else 8)
        rule_id = "100143" if sensor == "cowrie" else "100142"

        alerts.append({
            "severity": _severity_from_level(level),
            "level": level,
            "timestamp_utc": ts,
            "asset_name": "Azure Honeypot",
            "asset_target": f"vm-aegis-honeypot ({cloud_ip})",
            "src_ip": ip,
            "title": f"[{sensor}] {event_name} {detail[:48]}".strip(),
            "rule_id": f"Deception {rule_id}",
            "containment": "EDL_BLOCKED" if ip in edl_blocked_set else "WATCHING",
        })
        inc = _ensure_incident(ip, ts)
        inc["assets"].add(f"Azure Honeypot ({cloud_ip})")
        if ip in edl_blocked_set:
            inc["assets"].add(f"Highpass EDL Firewall ({hp_ip})")
        inc["rule_ids"].add(rule_id)
        inc["max_level"] = max(inc["max_level"], level)
        inc["event_count"] += 1
        if ts > inc["last_seen_utc"]:
            inc["last_seen_utc"] = ts
        if len(inc["sample_targets"]) < 3 and event_name not in inc["sample_targets"]:
            inc["sample_targets"].append(event_name)

    # 3. Active Watchlist / EDL Containment entries (ensure blocked attackers always have a linked case)
    for entry in wl_entries:
        if entry.get("status") != "BLOCKED":
            continue
        ip = str(entry.get("ip") or "")
        if not ip:
            continue
        ts = str(entry.get("first_seen_utc") or "")
        rule_id = str(entry.get("trigger_rule_id") or "100142")
        inc = _ensure_incident(ip, ts)
        inc["assets"].add(f"Azure Honeypot ({cloud_ip})")
        if ip in edl_blocked_set:
            inc["assets"].add(f"Highpass EDL Firewall ({hp_ip})")
        inc["rule_ids"].add(rule_id)
        inc["max_level"] = max(inc["max_level"], 12)
        inc["edl_blocked_on_highpass"] = ip in edl_blocked_set

    alerts.sort(key=lambda x: (x.get("timestamp_utc", ""), x.get("level", 0)), reverse=True)

    cases: list[dict[str, Any]] = []
    for inc in incidents_by_ip.values():
        blocked = inc["edl_blocked_on_highpass"]
        assets_list = sorted(inc["assets"])
        sev = _severity_from_level(inc["max_level"])
        summary = (
            f"외부 공격자 {inc['attacker_ip']} — 허니팟 선행 탐지 후 Highpass 운영 서버 커널 방화벽(table inet aegis_edl)에 자동 선제 차단 완료"
            if blocked
            else f"외부 IP {inc['attacker_ip']} — 공개 웹 자산({', '.join(assets_list)}) 대상 의심 요청 {inc['event_count']}건 관측 중"
        )
        recommendation = (
            "커널 EDL 자동 차단이 유지 중입니다. 추가 페이로드 유입 여부를 모니터링하고 필요 시 영구 차단 목록으로 승격하세요."
            if blocked
            else "반복 탐침·인젝션 패턴이 증가하면 Deception EDL 차단 목록에 등록하고 Wazuh 100161~100163 경보와 교차 검증하세요."
        )
        cases.append({
            "case_id": inc["case_id"],
            "severity": sev,
            "attacker_ip": inc["attacker_ip"],
            "assets": assets_list,
            "rule_ids": sorted(inc["rule_ids"]),
            "event_count": inc["event_count"],
            "edl_blocked_on_highpass": blocked,
            "status": "CONTAINED (EDL BLOCKED)" if blocked else "OPEN (MONITORING)",
            "last_seen_utc": inc["last_seen_utc"],
            "sample_targets": inc["sample_targets"],
            "summary": summary,
            "recommendation": recommendation,
        })

    cases.sort(key=lambda c: (1 if c["edl_blocked_on_highpass"] else 0, c["event_count"]), reverse=True)

    return {
        "schema_version": 1,
        "scope": "AEGIS_PUBLIC_ASSETS_ALERTS_AND_CASES",
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "assets": [
            {
                "name": "Highpass Production Web",
                "fqdn": hp_fqdn,
                "ip": hp_ip,
                "connected": hp_connected,
                "edl_blocked_count": len(edl_blocked_set),
            },
            {
                "name": "Azure Cloud Honeypot",
                "fqdn": "vm-aegis-honeypot (japaneast)",
                "ip": cloud_ip,
                "connected": cloud_connected,
                "edl_blocked_count": len(edl_blocked_set),
            },
        ],
        "alert_count": len(alerts),
        "case_count": len(cases),
        "contained_case_count": sum(1 for c in cases if c["edl_blocked_on_highpass"]),
        "alerts": alerts[:40],
        "cases": cases[:12],
    }
