"""Parser, FP-tuned threat classifier, and SRE health aggregator for Highpass Production SOC."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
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
_BENIGN_STATIC_404_RE = re.compile(
    r"^(?:/favicon\.ico|/robots\.txt|/apple-touch-icon[^/]*|/manifest\.json|/site\.webmanifest)(?:\?.*)?$",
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
    if status == 404 and _BENIGN_STATIC_404_RE.match(uri_s):
        return "normal_web"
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


def parse_host_metrics(raw: str) -> dict[str, Any]:
    """Parse compact host resource snapshot (LOAD, MEM, DISK, UPTIME)."""
    metrics: dict[str, Any] = {
        "load_1m": None,
        "mem_used_mb": None,
        "mem_total_mb": None,
        "mem_pct": None,
        "disk_pct": None,
        "disk_avail_gb": None,
        "uptime": "",
    }
    for line in (raw or "").splitlines():
        line = line.strip()
        if line.startswith("LOAD="):
            parts = line[5:].split()
            if parts:
                try:
                    metrics["load_1m"] = round(float(parts[0]), 2)
                except ValueError:
                    pass
        elif line.startswith("MEM="):
            parts = line[4:].split()
            if len(parts) >= 2:
                try:
                    total = int(parts[0])
                    used = int(parts[1])
                    metrics["mem_total_mb"] = total
                    metrics["mem_used_mb"] = used
                    metrics["mem_pct"] = round((used / total) * 100, 1) if total > 0 else 0.0
                except ValueError:
                    pass
        elif line.startswith("DISK="):
            parts = line[5:].split()
            if len(parts) >= 2:
                try:
                    metrics["disk_pct"] = int(parts[0].rstrip("%"))
                except ValueError:
                    pass
                metrics["disk_avail_gb"] = parts[1]
        elif line.startswith("UPTIME="):
            metrics["uptime"] = line[7:].strip()[:60]
    return metrics


def parse_docker_ps(raw: str) -> dict[str, Any]:
    """Parse `docker ps --format '{{.Names}}\t{{.Status}}'` into container health summary."""
    containers: list[dict[str, Any]] = []
    healthy = 0
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line or "\t" not in line:
            continue
        name, status = line.split("\t", 1)
        st_lower = status.lower()
        is_up = st_lower.startswith("up") and "unhealthy" not in st_lower
        if is_up:
            healthy += 1
        containers.append({"name": name.strip(), "status": status.strip(), "healthy": is_up})
    return {
        "healthy_count": healthy,
        "total_count": len(containers),
        "containers": containers,
    }


def parse_auth_events(raw: str, *, limit: int = 8) -> list[str]:
    """Extract compact recent SSH/sudo host audit lines."""
    events = [line.strip()[:180] for line in (raw or "").splitlines() if line.strip()]
    return events[-limit:][::-1]


def probe_https_health(fqdn: str, *, timeout: float = 4.0) -> dict[str, Any]:
    """Live HTTPS `/api/health` latency + TLS certificate expiration probe."""
    result: dict[str, Any] = {
        "http_status": 0,
        "service_up": False,
        "database_up": False,
        "latency_ms": None,
        "tls_days_remaining": None,
        "tls_not_after": None,
    }
    url = f"https://{fqdn}/api/health"
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Aegis-SOC-HealthProbe/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            latency_ms = round((time.perf_counter() - t0) * 1000, 1)
            body = json.loads(resp.read(4096).decode("utf-8", errors="ignore"))
            result["http_status"] = int(resp.status)
            result["latency_ms"] = latency_ms
            result["service_up"] = resp.status == 200 and str(body.get("status", "")).upper() == "UP"
            result["database_up"] = str(body.get("database", "")).upper() == "UP"
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError):
        pass

    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((fqdn, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=fqdn) as ssock:
                cert = ssock.getpeercert()
                not_after = cert.get("notAfter") if isinstance(cert, dict) else None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
                    result["tls_not_after"] = exp.isoformat()
                    result["tls_days_remaining"] = max(0, (exp - datetime.now(UTC)).days)
    except (OSError, ssl.SSLError, ValueError):
        pass

    return result


def _extract_iso_ts(raw_ts: Any) -> str:
    try:
        return datetime.fromtimestamp(float(raw_ts), tz=UTC).isoformat()
    except (TypeError, ValueError, OSError):
        return datetime.now(UTC).isoformat()


def summarize_caddy_access_logs(
    lines: list[str],
    *,
    edl_stats: dict[str, Any] | None = None,
    host_metrics: dict[str, Any] | None = None,
    docker_status: dict[str, Any] | None = None,
    https_probe: dict[str, Any] | None = None,
    host_audit: list[str] | None = None,
    operator_ips: set[str] | tuple[str, ...] = (),
    fqdn: str = "aegis-highpass-soc.japaneast.cloudapp.azure.com",
    host_ip: str = "20.222.125.133",
    poll_seconds: float = 30.0,
    now_iso: str | None = None,
) -> dict[str, Any]:
    """Aggregate Caddy JSON access logs + SRE health into a bounded SOC dashboard snapshot."""
    op_set = {str(ip).strip() for ip in operator_ips if str(ip).strip()}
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
    recent_events: list[dict[str, Any]] = []
    parsed_count = 0
    operator_filtered_count = 0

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
        raw_ip = str(req.get("client_ip") or req.get("remote_ip") or "unknown")
        ip = raw_ip.split(":", 1)[0] if "." in raw_ip else raw_ip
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

        is_operator = ip in op_set
        cat = classify_highpass_request(method, uri, status, ua)
        if is_operator and cat in ("scanner_4xx", "sensitive_probe", "injection_attack"):
            operator_filtered_count += 1
            cat = "normal_web"

        categories[cat] += 1
        if not is_operator:
            ip_counts[ip] += 1
        uri_counts[f"{method} {uri}"] += 1

        ev_ts = _extract_iso_ts(obj.get("ts"))
        if status >= 500:
            r_id, r_lvl = "100164", 9
        elif cat == "injection_attack":
            r_id, r_lvl = "100162", 12
        elif cat == "sensitive_probe":
            r_id, r_lvl = "100161", 8
        elif cat == "scanner_4xx":
            r_id, r_lvl = "100163", 6
        else:
            r_id, r_lvl = "100160", 3

        recent_events.append({
            "timestamp": ev_ts,
            "ip": ip,
            "method": method,
            "uri": uri,
            "status": status,
            "category": cat,
            "rule_id": r_id,
            "rule_level": r_lvl,
            "agent": "prod-highpass-01",
            "message": f"[Highpass] {method} {uri} ({status}) · {ip}",
        })

        if not is_operator and cat in ("injection_attack", "sensitive_probe", "scanner_4xx"):
            ip_suspicious[ip] += 1
            recent_suspicious.append({
                "timestamp": ev_ts,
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
        "provider": "Azure (japaneast · Primary Production)",
        "fqdn": fqdn,
        "host_ip": host_ip,
        "last_poll_utc": now_iso or datetime.now(UTC).isoformat(),
        "poll_interval_seconds": poll_seconds,
        "lines_analyzed": parsed_count,
        "unique_ips": len(ip_counts),
        "operator_filtered_count": operator_filtered_count,
        "suspicious_total": suspicious_total,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "status_buckets": status_buckets,
        "categories": categories,
        "top_ips": top_ips,
        "top_uris": top_uris,
        "sre_health": {
            "https": https_probe or {"http_status": 0, "service_up": False, "database_up": False, "latency_ms": None, "tls_days_remaining": None},
            "host": host_metrics or {},
            "docker": docker_status or {"healthy_count": 0, "total_count": 0, "containers": []},
        },
        "host_audit": list(host_audit or []),
        "edl_firewall": edl_stats or {
            "table_active": False,
            "blocked_ip_count": 0,
            "blocked_ips": [],
            "drop_packets": 0,
            "drop_bytes": 0,
        },
        "recent_suspicious": recent_suspicious[-10:][::-1],
        "recent_events": recent_events[-60:][::-1],
    }
