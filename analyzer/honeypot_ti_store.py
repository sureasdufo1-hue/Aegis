"""Persistent SQLite Threat Intelligence (TI) store for Cloud Honeypot events.

Stores deduplicated Cowrie SSH/Telnet and Nginx Web/AI/MCP decoy events in a
local SQLite WAL database, caches optional GeoIP/ASN enrichment per IPv4, and
provides bounded analytics (hourly trend, top countries, top attackers, top
targeted URIs/commands) for the Deception SOC console.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Iterable

from analyzer.cowrie_ingestor import _NON_PUBLIC_V4, _SENSITIVE_WEB_MARKERS

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS honeypot_events (
    event_hash TEXT PRIMARY KEY,
    timestamp_utc TEXT NOT NULL,
    hour_bucket TEXT NOT NULL,
    source TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    event_type TEXT NOT NULL,
    category TEXT NOT NULL,
    detail TEXT NOT NULL,
    payload TEXT NOT NULL,
    mitre_technique TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hp_events_ts ON honeypot_events(timestamp_utc DESC);
CREATE INDEX IF NOT EXISTS idx_hp_events_ip ON honeypot_events(src_ip);
CREATE INDEX IF NOT EXISTS idx_hp_events_hour ON honeypot_events(hour_bucket);

CREATE TABLE IF NOT EXISTS ip_enrichment (
    ip TEXT PRIMARY KEY,
    country_code TEXT NOT NULL,
    country_name TEXT NOT NULL,
    asn TEXT NOT NULL,
    org TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);
"""


def _is_public_ipv4(raw_ip: str) -> bool:
    try:
        ip_obj = ipaddress.IPv4Address(raw_ip.strip())
    except ValueError:
        return False
    return not (
        any(ip_obj in net for net in _NON_PUBLIC_V4)
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _classify_web(uri: str) -> tuple[str, str]:
    low = uri.lower()
    if "/mcp" in low or "/api/tags" in low or "/v1/models" in low or "/api/version" in low:
        return "mcp_ai", "T1595.002"
    if any(m in low for m in _SENSITIVE_WEB_MARKERS):
        return "credential", "T1552.001"
    return "recon", "T1595.003"


def _classify_cowrie(event_id: str) -> tuple[str, str]:
    if event_id in {"cowrie.login.failed", "cowrie.login.success"}:
        return "ssh", "T1110.001"
    if event_id == "cowrie.command.input":
        return "ssh", "T1059.004"
    if event_id == "cowrie.session.file_download":
        return "ssh", "T1105"
    return "ssh", "T1046"


def _default_geoip_lookup(ip: str) -> dict[str, str] | None:
    """Bounded read-only GeoIP/ASN lookup for public attacker IPv4; fails silently."""
    if not _is_public_ipv4(ip):
        return None
    url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,as,org"
    req = urllib.request.Request(url, headers={"User-Agent": "AegisSOC-TI/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=1.8) as resp:
            data = json.loads(resp.read(4096).decode("utf-8", errors="ignore"))
        if data.get("status") != "success":
            return None
        return {
            "country_code": str(data.get("countryCode") or "ZZ")[:8],
            "country_name": str(data.get("country") or "Unknown")[:64],
            "asn": str(data.get("as") or "UNKNOWN")[:80],
            "org": str(data.get("org") or "Unknown")[:80],
        }
    except Exception:
        return None


class HoneypotTiStore:
    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.row_factory = sqlite3.Row
        return conn

    def ingest_lines(
        self,
        cowrie_lines: Iterable[str],
        web_lines: Iterable[str],
        *,
        geoip_lookup: Callable[[str], dict[str, str] | None] | None = None,
        max_new_geoip: int = 5,
    ) -> dict[str, int]:
        rows: list[tuple[str, str, str, str, str, str, str, str, str, str]] = []
        candidate_ips: set[str] = set()

        for raw in cowrie_lines:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict) or not rec.get("eventid") or not rec.get("src_ip"):
                continue
            ip = str(rec["src_ip"]).strip()
            ts = str(rec.get("timestamp") or datetime.now(UTC).isoformat())[:26]
            hour = ts[:13] + ":00Z" if len(ts) >= 13 else ts
            ev = str(rec["eventid"])[:64]
            cat, mitre = _classify_cowrie(ev)
            payload = str(rec.get("input") or rec.get("username") or rec.get("url") or ev)[:140]
            detail = str(rec.get("message") or payload)[:160]
            h = hashlib.sha256(f"cowrie|{ts}|{ip}|{ev}|{payload}".encode()).hexdigest()
            rows.append((h, ts, hour, "cowrie-ssh", ip, ev, cat, detail, payload, mitre))
            if _is_public_ipv4(ip):
                candidate_ips.add(ip)

        for raw in web_lines:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if not isinstance(rec, dict) or not rec.get("src_ip") or not rec.get("uri"):
                continue
            ip = str(rec["src_ip"]).strip()
            ts = str(rec.get("timestamp") or datetime.now(UTC).isoformat())[:26]
            hour = ts[:13] + ":00Z" if len(ts) >= 13 else ts
            method = str(rec.get("method") or "GET")[:12]
            uri = str(rec.get("uri") or "/")[:120]
            ev = f"{method} {uri}"[:120]
            cat, mitre = _classify_web(uri)
            detail = f"HTTP {rec.get('status', '')} · {str(rec.get('user_agent') or '')[:100]}"
            h = hashlib.sha256(f"web|{ts}|{ip}|{ev}|{rec.get('status', '')}".encode()).hexdigest()
            rows.append((h, ts, hour, "web-decoy", ip, ev, cat, detail, uri, mitre))
            if _is_public_ipv4(ip):
                candidate_ips.add(ip)

        inserted = 0
        enriched = 0
        lookup = _default_geoip_lookup if geoip_lookup is None else geoip_lookup

        with self._connect() as conn:
            for row in rows:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO honeypot_events "
                    "(event_hash, timestamp_utc, hour_bucket, source, src_ip, event_type, category, detail, payload, mitre_technique) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    row,
                )
                if cur.rowcount == 1:
                    inserted += 1

            if candidate_ips and max_new_geoip > 0:
                existing = {
                    r["ip"]
                    for r in conn.execute("SELECT ip FROM ip_enrichment").fetchall()
                }
                for ip in sorted(candidate_ips - existing)[:max_new_geoip]:
                    info = lookup(ip)
                    if info:
                        conn.execute(
                            "INSERT OR REPLACE INTO ip_enrichment "
                            "(ip, country_code, country_name, asn, org, updated_at_utc) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (
                                ip,
                                info["country_code"],
                                info["country_name"],
                                info["asn"],
                                info["org"],
                                datetime.now(UTC).isoformat(),
                            ),
                        )
                        enriched += 1

        return {"inserted_events": inserted, "enriched_ips": enriched}

    def summary(self) -> dict[str, Any]:
        with self._connect() as conn:
            totals = conn.execute(
                "SELECT COUNT(*) AS total, COUNT(DISTINCT src_ip) AS unique_ips, "
                "SUM(CASE WHEN source='cowrie-ssh' THEN 1 ELSE 0 END) AS cowrie, "
                "SUM(CASE WHEN source='web-decoy' THEN 1 ELSE 0 END) AS web "
                "FROM honeypot_events"
            ).fetchone()

            hourly = [
                {"hour_utc": r["hour_bucket"], "count": r["cnt"]}
                for r in conn.execute(
                    "SELECT hour_bucket, COUNT(*) AS cnt FROM honeypot_events "
                    "GROUP BY hour_bucket ORDER BY hour_bucket DESC LIMIT 24"
                ).fetchall()
            ]
            hourly.reverse()

            countries = [
                {
                    "country_code": r["cc"],
                    "country_name": r["cname"],
                    "count": r["cnt"],
                }
                for r in conn.execute(
                    "SELECT COALESCE(e.country_code, 'ZZ') AS cc, "
                    "COALESCE(e.country_name, '미확인 (Unknown)') AS cname, "
                    "COUNT(*) AS cnt "
                    "FROM honeypot_events h LEFT JOIN ip_enrichment e ON h.src_ip = e.ip "
                    "GROUP BY cc, cname ORDER BY cnt DESC LIMIT 6"
                ).fetchall()
            ]

            attackers = [
                {
                    "ip": r["src_ip"],
                    "hits": r["cnt"],
                    "country_code": r["cc"],
                    "country_name": r["cname"],
                    "org": r["org"],
                }
                for r in conn.execute(
                    "SELECT h.src_ip, COUNT(*) AS cnt, "
                    "COALESCE(e.country_code, 'ZZ') AS cc, "
                    "COALESCE(e.country_name, 'Unknown') AS cname, "
                    "COALESCE(e.org, 'Unknown') AS org "
                    "FROM honeypot_events h LEFT JOIN ip_enrichment e ON h.src_ip = e.ip "
                    "GROUP BY h.src_ip ORDER BY cnt DESC LIMIT 8"
                ).fetchall()
            ]

            payloads = [
                {"payload": r["payload"], "source": r["source"], "hits": r["cnt"]}
                for r in conn.execute(
                    "SELECT payload, source, COUNT(*) AS cnt FROM honeypot_events "
                    "GROUP BY payload, source ORDER BY cnt DESC LIMIT 8"
                ).fetchall()
            ]

            categories = {
                r["category"]: r["cnt"]
                for r in conn.execute(
                    "SELECT category, COUNT(*) AS cnt FROM honeypot_events GROUP BY category"
                ).fetchall()
            }

        return {
            "schema_version": 1,
            "scope": "AEGIS_HONEYPOT_SQLITE_TI_ANALYTICS",
            "available": (totals["total"] or 0) > 0,
            "totals": {
                "total_events": int(totals["total"] or 0),
                "unique_ips": int(totals["unique_ips"] or 0),
                "cowrie_events": int(totals["cowrie"] or 0),
                "web_decoy_events": int(totals["web"] or 0),
            },
            "categories": categories,
            "hourly_trend": hourly,
            "top_countries": countries,
            "top_attackers": attackers,
            "top_payloads": payloads,
        }
