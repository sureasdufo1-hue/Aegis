"""Parser and threat-telemetry aggregator for Highpass production Caddy JSON logs & nftables EDL."""
from __future__ import annotations

import json
import re
from collections import Counter
from datetime import UTC, datetime
from typing import Any

_INJECTION_RE = re.compile(
    r"(?:\.\./|%2e%2e|<script|union\s+select|or\s+1=1|select%20|jndi:|/etc/passwd|cmd=|exec\(|;cat\s)",
    re.IGNORECASE,
)
_SENSITIVE_PROBE_RE = re.compile(
    r"(?:/\.env|/\.git|/wp-login|/wp-config|/wp-admin|/phpmyadmin|/actuator|/credentials|/backup|/config\.|/admin|/cgi-bin|/\.aws|/\.ssh)",
    re.IGNORECASE,
)
_COUNTER_RE = re.compile(r"counter\s+packets\s+(\d+)\s+bytes\s+(\d+)")
_ELEMENTS_RE = re.compile(r"elements\s*=\s*\{([^}]*)\}", re.DOTALL)


def classify_highpass_request(method: str, uri: str, status: int, user_agent: str = "") -> str:
    """Classify a single Highpass HTTP access event into SOC telemetry categories."""
    uri_s = str(uri or "")
    ua_s = str(user_agent or "").lower()
    if _INJECTION_RE.search(uri_s):
        return "injection_attack"
    if _SENSITIVE_PROBE_RE.search(uri_s):
        return "sensitive_probe"
    if status >= 400 or any(tok in ua_s for tok in ("sqlmap", "nikto", "nmap", "masscan", "zgrab", "nuclei", "gobuster")):
        return "scanner_4xx"
    if uri_s.startswith("/api/"):
        return "api_health"
    return "normal_web"


def parse_nftables_edl_stats(nft_output: str) -> dict[str, Any]:
    """Parse `nft list table inet aegis_edl` output for active blocked IPs and drop counters."""
    blocked_ips: list[str] = []
    elem_match = _ELEMENTS_RE.search(nft_output or "")
    if elem_match:
        for tok in elem_match.group(1).split(","):
            ip = tok.strip()
            if ip:
                blocked_ips.append(ip)

    total_packets = 0
    total_bytes = 0
    for m in _COUNTER_RE.finditer(nft_output or ""):
        total_packets += int(m.group(1))
        total_bytes += int(m.group(2))

    return {
        "table_active": "table inet aegis_edl" in (nft_output or ""),
        "blocked_ip_count": len(blocked_ips),
        "blocked_ips": blocked_ips,
        "drop_packets": total_packets,
        "drop_bytes": total_bytes,
    }


def _extract_iso_ts(raw_ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(raw_ts), tz=UTC).isoformat()
    except (TypeError, ValueError, OSError):
        return datetime.now(UTC).isoformat()


def summarize_caddy_access_logs(
    lines: list[str],
    *,
    edl_stats: dict[str, Any] | None = None,
    fqdn: str = "aegis-highpass-soc.japaneast.cloudapp.azure.com",
    host_ip: str = "20.222.125.133",
    poll_seconds: float = 30.0,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Aggregate Caddy JSON access logs into a bounded SOC dashboard telemetry snapshot."""
    status_buckets = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
    categories = {
        "injection_attack": 0,
        "sensitive_probe": 0,
        "scanner_4xx": 0,
        "api_health": 0,
        "normal_web": 0,
    }
    ip_counts: Counter[str] = Counter()
    ip_suspicious: Counter[str] = Counter()
    uri_counts: Counter[str] = Counter()
    recent_suspicious: list[dict[str, Any]] = []
    parsed_count = 0

    for raw in lines:
        raw = raw.strip()
        if not raw or not raw.startswith("{"):
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        req = obj.get("request")
        if not isinstance(req, dict):
            continue

        parsed_count += 1
        ip = str(req.get("client_ip") or req.get("remote_ip") or "unknown").split(":", 1)[0] if "." in str(req.get("client_ip") or req.get("remote_ip") or "") else str(req.get("client_ip") or req.get("remote_ip") or "unknown")
        method = str(req.get("method") or "GET")[:12]
        uri = str(req.get("uri") or "/")[:160]
        status = int(obj.get("status") or 0)
        headers = req.get("headers") if isinstance(req.get("headers"), dict) else {}
        ua_vals = headers.get("User-Agent") if isinstance(headers.get("User-Agent"), list) else []
        ua = str(ua_vals[0])[:120] if ua_vals else ""

        if 200 <= status < 300:
            status_buckets["2xx"] += 1
        elif 300 <= status < 400:
            status_buckets["3xx"] += 1
        elif 400 <= status < 500:
            status_buckets["4xx"] += 1
        elif status >= 500:
            status_buckets["5xx"] += 1

        cat = classify_highpass_request(method, uri, status, ua)
        categories[cat] += 1
        ip_counts[ip] += 1
        uri_counts[f"{method} {uri}"] += 1

        if cat in ("injection_attack", "sensitive_probe", "scanner_4xx"):
            ip_suspicious[ip] += 1
            recent_suspicious.append({
                "timestamp": _extract_iso_ts(obj.get("ts")),
                "ip": ip,
                "method": method,
                "uri": uri,
                "status": status,
                "category": cat,
                "user_agent": ua,
            })

    suspicious_total = (
        categories["injection_attack"]
        + categories["sensitive_probe"]
        + categories["scanner_4xx"]
    )
    risk_score = min(
        100,
        categories["injection_attack"] * 25
        + categories["sensitive_probe"] * 12
        + min(30, categories["scanner_4xx"] * 2)
        + min(20, status_buckets["5xx"] * 5),
    )
    risk_level = (
        "CRITICAL" if risk_score >= 70
        else "HIGH" if risk_score >= 40
        else "ELEVATED" if risk_score >= 15
        else "NORMAL"
    )

    top_ips = [
        {
            "ip": ip,
            "requests": cnt,
            "suspicious": ip_suspicious.get(ip, 0),
        }
        for ip, cnt in ip_counts.most_common(6)
    ]
    top_uris = [
        {"target": uri, "count": cnt}
        for uri, cnt in uri_counts.most_common(6)
    ]

    return {
        "schema_version": 1,
        "scope": "AEGIS_HIGHPASS_PROD_TELEMETRY",
        "connected": True,
        "provider": "Azure (japaneast · Production)",
        "fqdn": fqdn,
        "host_ip": host_ip,
        "last_poll_utc": now_iso or datetime.now(UTC).isoformat(),
        "poll_interval_seconds": poll_seconds,
        "lines_analyzed": parsed_count,
        "unique_ips": len(ip_counts),
        "suspicious_total": suspicious_total,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "status_buckets": status_buckets,
        "categories": categories,
        "top_ips": top_ips,
        "top_uris": top_uris,
        "edl_firewall": edl_stats or {
            "table_active": False,
            "blocked_ip_count": 0,
            "blocked_ips": [],
            "drop_packets": 0,
            "drop_bytes": 0,
        },
        "recent_suspicious": recent_suspicious[-10:][::-1],
    }
