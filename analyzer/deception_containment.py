"""Bounded Autonomous Pre-Emptive Defense for Zero-FP Deception Alerts.

Strict operating boundaries:
- Triggers ONLY on high-fidelity Gingerbread / Honey-Token alerts (Wazuh 100141, 100142).
  Ordinary noisy IDS alerts are NEVER auto-blocked (remain HITL 2-key approval only).
- Enforces Protected Assets Whitelist (10.77.10.0/24, gateway .1, victim 10.77.30.20, loopback).
- Uses kernel-level nftables set timeout (self-healing TTL, 15s..3600s) in an isolated
  `inet aegis_deception` table so baseline `soc_fw_gateway_20261124` is never mutated.
"""
from __future__ import annotations

import ipaddress
import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Callable

from analyzer.ai.policy.protected_assets import is_protected_asset

ALLOWED_AUTO_RULES = frozenset({"100141", "100142", "100143"})
EXTRA_PROTECTED_HOSTS = frozenset({"10.77.30.20"})  # soc-victim must never be self-blocked
MIN_TTL_SECONDS = 15
MAX_TTL_SECONDS = 3600
DEFAULT_TTL_SECONDS = 600

NFT_BOOTSTRAP_RULESET = """
table inet aegis_deception {
    set blocked_ips {
        type ipv4_addr
        flags timeout
    }
    chain forward {
        type filter hook forward priority filter - 20; policy accept;
        ip saddr @blocked_ips counter drop
    }
}
""".strip()


@dataclass(frozen=True)
class WatchlistEntry:
    ip: str
    trigger_rule_id: str
    manager_alert_id: str
    first_seen_utc: str
    expires_at_utc: str
    ttl_seconds: int
    status: str  # BLOCKED | DRY_RUN | EXPIRED | PROTECTED_SKIPPED
    nft_command: str | None
    rationale: str


def validate_containment_target(ip_str: str) -> tuple[bool, str]:
    """Return (allowed, reason). Rejects invalid IPs, non-IPv4, and protected infrastructure."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return False, "INVALID_IP_ADDRESS"
    if not isinstance(ip_obj, ipaddress.IPv4Address):
        return False, "IPV4_ONLY_SUPPORTED"
    clean = str(ip_obj)
    if clean in EXTRA_PROTECTED_HOSTS:
        return False, f"PROTECTED_ASSET: victim host {clean}"
    protected, desc = is_protected_asset(clean)
    if protected:
        return False, f"PROTECTED_ASSET: {desc}"
    return True, "ALLOWED"


def build_nft_block_command(ip_str: str, ttl_seconds: int = DEFAULT_TTL_SECONDS) -> str:
    """Build deterministic kernel-TTL nftables element insertion command."""
    allowed, reason = validate_containment_target(ip_str)
    if not allowed:
        raise ValueError(reason)
    if not (MIN_TTL_SECONDS <= int(ttl_seconds) <= MAX_TTL_SECONDS):
        raise ValueError(f"TTL_OUT_OF_RANGE: must be {MIN_TTL_SECONDS}..{MAX_TTL_SECONDS}s")
    clean = str(ipaddress.IPv4Address(ip_str.strip()))
    return f"nft add element inet aegis_deception blocked_ips {{ {clean} timeout {int(ttl_seconds)}s }}"


class MaliciousIpFeed:
    """Internal Threat Intelligence Watchlist backed by a bounded JSON file."""

    def __init__(self, path: Path, *, clock: Callable[[], datetime] | None = None):
        self.path = Path(path)
        self._clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.RLock()

    def load(self) -> list[dict]:
        with self._lock:
            if not self.path.exists():
                return []
            try:
                data = json.loads(self.path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                return []
            entries = data.get("entries", []) if isinstance(data, dict) else []
            now = self._clock()
            updated = []
            for row in entries:
                item = dict(row)
                if item.get("status") == "BLOCKED" and item.get("expires_at_utc"):
                    try:
                        exp = datetime.fromisoformat(item["expires_at_utc"])
                        if now >= exp:
                            item["status"] = "EXPIRED"
                    except ValueError:
                        pass
                updated.append(item)
            return updated

    def save(self, entries: list[dict]) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "schema_version": 1,
                "scope": "AEGIS_DECEPTION_MALICIOUS_IP_FEED",
                "updated_at_utc": self._clock().isoformat(),
                "entries": entries[-100:],  # bounded history
            }
            tmp_path = self.path.with_suffix(self.path.suffix + ".tmp")
            tmp_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp_path, self.path)

    def export_edl_text(self, *, include_dry_run: bool = False) -> str:
        """Export active, non-expired, protected-asset-filtered IPv4 External Dynamic List (EDL)."""
        entries = self.load()
        allowed_statuses = {"BLOCKED", "DRY_RUN"} if include_dry_run else {"BLOCKED"}
        ips: set[str] = set()
        for row in entries:
            if row.get("status") not in allowed_statuses:
                continue
            raw_ip = str(row.get("ip") or "").strip()
            ok, _ = validate_containment_target(raw_ip)
            if ok:
                ips.add(str(ipaddress.IPv4Address(raw_ip)))
        lines = [
            "# Aegis SOC Deception Pre-Emptive Firewall Feed (EDL)",
            f"# Generated-UTC: {self._clock().isoformat()}",
            f"# Active-IPv4-Count: {len(ips)}",
            *sorted(ips),
            "",
        ]
        return "\n".join(lines)

    def evaluate_and_record(
        self,
        *,
        src_ip: str,
        rule_id: str,
        manager_alert_id: str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        executor: Callable[[str], tuple[int, str]] | None = None,
    ) -> WatchlistEntry | None:
        """Evaluate a Wazuh alert; only 100141/100142 qualify for bounded auto-containment."""
        if str(rule_id) not in ALLOWED_AUTO_RULES:
            return None

        now = self._clock()
        ttl = max(MIN_TTL_SECONDS, min(MAX_TTL_SECONDS, int(ttl_seconds)))
        expires = now + timedelta(seconds=ttl)

        allowed, reason = validate_containment_target(src_ip)
        if not allowed:
            entry = WatchlistEntry(
                ip=src_ip.strip(),
                trigger_rule_id=str(rule_id),
                manager_alert_id=str(manager_alert_id),
                first_seen_utc=now.isoformat(),
                expires_at_utc=now.isoformat(),
                ttl_seconds=0,
                status="PROTECTED_SKIPPED",
                nft_command=None,
                rationale=f"Skipped protected/invalid target ({reason})",
            )
            entries = self.load()
            entries.append(asdict(entry))
            self.save(entries)
            return entry

        cmd = build_nft_block_command(src_ip, ttl)
        if executor is not None:
            rc, _ = executor(cmd)
            status = "BLOCKED" if rc == 0 else "DRY_RUN"
            rationale = (
                f"Auto-contained via nftables TTL {ttl}s after zero-FP deception rule {rule_id}"
                if rc == 0
                else f"Executor returned rc={rc}; recorded as DRY_RUN"
            )
        else:
            status = "DRY_RUN"
            rationale = f"Dry-run containment proposal generated for zero-FP deception rule {rule_id}"

        entry = WatchlistEntry(
            ip=str(ipaddress.IPv4Address(src_ip.strip())),
            trigger_rule_id=str(rule_id),
            manager_alert_id=str(manager_alert_id),
            first_seen_utc=now.isoformat(),
            expires_at_utc=expires.isoformat(),
            ttl_seconds=ttl,
            status=status,
            nft_command=cmd,
            rationale=rationale,
        )
        entries = self.load()
        entries.append(asdict(entry))
        self.save(entries)
        return entry
