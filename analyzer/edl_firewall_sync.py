"""EDL -> soc-gateway nftables atomic firewall synchronization engine.

Reads active blocked IPs from the Deception SOC EDL feed (or local watchlist),
enforces the canonical protected-asset guard (`is_protected_asset`), renders an
isolated atomic `nftables` table (`table inet aegis_edl`) that never clobbers
`table inet filter`, and optionally pushes & verifies the ruleset on
`soc-gateway` over SSH (`sudo nft -c -f -` followed by `sudo nft -f -`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import subprocess
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from analyzer.ai.policy.protected_assets import is_protected_asset
from analyzer.deception_containment import MaliciousIpFeed

_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\Z")
_TABLE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}\Z")
MAX_EDL_BYTES = 256 * 1024
DEFAULT_GATEWAY_HOST = "10.77.10.1"
DEFAULT_TABLE_NAME = "aegis_edl"


@dataclass(frozen=True)
class FilteredEdl:
    v4_ips: list[str]
    v6_ips: list[str]
    skipped_protected: list[dict[str, str]]
    skipped_invalid: list[str]


@dataclass(frozen=True)
class EdlSyncStatus:
    synced_at: str
    mode: str  # "applied" | "dry_run_ready" | "gateway_offline" | "apply_failed"
    source: str
    gateway_target: str
    table_name: str
    active_v4_count: int
    active_v6_count: int
    total_active_ips: int
    active_ips: list[str]
    added_ips: list[str]
    removed_ips: list[str]
    skipped_protected: list[dict[str, str]]
    skipped_invalid_count: int
    ruleset_sha256: str
    nft_output_path: str
    message: str
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_edl_text(text: str) -> FilteredEdl:
    """Parse newline-delimited EDL text, validating IPs and blocking protected assets."""
    v4_seen: dict[str, None] = {}
    v6_seen: dict[str, None] = {}
    skipped_protected: list[dict[str, str]] = []
    skipped_invalid: list[str] = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        # Strip inline comments if any
        if "#" in line:
            line = line.split("#", 1)[0].strip()
        if not line:
            continue

        try:
            ip_obj = ipaddress.ip_address(line)
        except ValueError:
            skipped_invalid.append(line)
            continue

        canonical = str(ip_obj)
        protected, reason = is_protected_asset(canonical)
        if protected:
            skipped_protected.append({"ip": canonical, "reason": reason or "Protected asset"})
            continue

        if ip_obj.version == 4:
            v4_seen[canonical] = None
        else:
            v6_seen[canonical] = None

    return FilteredEdl(
        v4_ips=sorted(v4_seen.keys()),
        v6_ips=sorted(v6_seen.keys()),
        skipped_protected=skipped_protected,
        skipped_invalid=skipped_invalid,
    )


def render_nftables_edl_ruleset(
    v4_ips: list[str],
    v6_ips: list[str] | None = None,
    *,
    manual_perm_v4: list[str] | None = None,
    manual_perm_v6: list[str] | None = None,
    table_name: str = DEFAULT_TABLE_NAME,
    generated_at: str | None = None,
) -> str:
    """Render an isolated, atomic, idempotent nftables ruleset for EDL + manual permanent blocking."""
    if _TABLE_NAME_RE.fullmatch(table_name) is None:
        raise ValueError(f"INVALID_TABLE_NAME: {table_name}")

    v6_list = list(v6_ips or [])
    perm_v4 = list(manual_perm_v4 or [])
    perm_v6 = list(manual_perm_v6 or [])
    ts = generated_at or datetime.now(UTC).isoformat()

    lines: list[str] = [
        "#!/usr/sbin/nft -f",
        "# ==============================================================================",
        f"# Aegis SOC EDL Gateway Sync (table inet {table_name})",
        f"# Generated: {ts}",
        "# Isolated table at priority -10; preserves existing table inet filter policy.",
        "# ==============================================================================",
        f"table inet {table_name}",
        f"flush table inet {table_name}",
        "",
        f"table inet {table_name} {{",
        "    set blocked_v4 {",
        "        type ipv4_addr",
        "        flags interval",
        "        auto-merge",
    ]
    if v4_ips:
        elements_v4 = ", ".join(v4_ips)
        lines.append(f"        elements = {{ {elements_v4} }}")
    lines.append("    }")

    if perm_v4:
        lines.extend([
            "",
            "    set manual_perm_v4 {",
            "        type ipv4_addr",
            "        flags interval",
            "        auto-merge",
            f"        elements = {{ {', '.join(perm_v4)} }}",
            "    }",
        ])

    if v6_list:
        lines.extend([
            "",
            "    set blocked_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        auto-merge",
            f"        elements = {{ {', '.join(v6_list)} }}",
            "    }",
        ])

    if perm_v6:
        lines.extend([
            "",
            "    set manual_perm_v6 {",
            "        type ipv6_addr",
            "        flags interval",
            "        auto-merge",
            f"        elements = {{ {', '.join(perm_v6)} }}",
            "    }",
        ])

    lines.extend([
        "",
        "    chain input {",
        "        type filter hook input priority -10; policy accept;",
        '        ip saddr @blocked_v4 log prefix "AEGIS-EDL-IN-DROP: " counter drop',
    ])
    if perm_v4:
        lines.append('        ip saddr @manual_perm_v4 log prefix "AEGIS-MANUAL-PERM-IN-DROP: " counter drop')
    if v6_list:
        lines.append('        ip6 saddr @blocked_v6 log prefix "AEGIS-EDL-IN6-DROP: " counter drop')
    if perm_v6:
        lines.append('        ip6 saddr @manual_perm_v6 log prefix "AEGIS-MANUAL-PERM-IN6-DROP: " counter drop')
    lines.extend([
        "    }",
        "",
        "    chain forward {",
        "        type filter hook forward priority -10; policy accept;",
        '        ip saddr @blocked_v4 log prefix "AEGIS-EDL-FWD-IN-DROP: " counter drop',
        '        ip daddr @blocked_v4 log prefix "AEGIS-EDL-FWD-OUT-DROP: " counter drop',
    ])
    if perm_v4:
        lines.append('        ip saddr @manual_perm_v4 log prefix "AEGIS-MANUAL-PERM-FWD-IN-DROP: " counter drop')
        lines.append('        ip daddr @manual_perm_v4 log prefix "AEGIS-MANUAL-PERM-FWD-OUT-DROP: " counter drop')
    if v6_list:
        lines.append('        ip6 saddr @blocked_v6 log prefix "AEGIS-EDL-FWD6-IN-DROP: " counter drop')
        lines.append('        ip6 daddr @blocked_v6 log prefix "AEGIS-EDL-FWD6-OUT-DROP: " counter drop')
    if perm_v6:
        lines.append('        ip6 saddr @manual_perm_v6 log prefix "AEGIS-MANUAL-PERM-FWD6-IN-DROP: " counter drop')
        lines.append('        ip6 daddr @manual_perm_v6 log prefix "AEGIS-MANUAL-PERM-FWD6-OUT-DROP: " counter drop')
    lines.extend([
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def fetch_edl_from_url(edl_url: str, *, timeout: float = 4.0) -> str:
    """Fetch EDL plaintext from a local or trusted console HTTP URL."""
    req = urllib.request.Request(
        edl_url,
        headers={"User-Agent": "Aegis-SOC-EDL-Sync/1.0", "Accept": "text/plain"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(MAX_EDL_BYTES + 1)
    if len(data) > MAX_EDL_BYTES:
        raise ValueError("EDL_PAYLOAD_TOO_LARGE")
    return data.decode("utf-8", errors="replace")


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _load_previous_ips(status_path: Path) -> set[str]:
    if not status_path.exists():
        return set()
    try:
        data = json.loads(status_path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("active_ips"), list):
            return {str(ip) for ip in data["active_ips"] if isinstance(ip, str)}
    except (OSError, json.JSONDecodeError):
        pass
    return set()


def _push_nftables_over_ssh(
    ruleset_text: str,
    *,
    ssh_target: str,
    ssh_port: int = 22,
    ssh_key: Path | None = None,
    use_sudo: bool = True,
) -> tuple[bool, str, bool]:
    """Validate (`nft -c -f -`) then atomically apply (`nft -f -`) over SSH.

    Returns `(applied_ok, detail_message, is_offline)`.
    """
    if _SSH_TARGET_RE.fullmatch(ssh_target) is None:
        raise ValueError("INVALID_SSH_TARGET")
    if not 1 <= int(ssh_port) <= 65535:
        raise ValueError("INVALID_SSH_PORT")

    base_cmd = ["ssh", "-p", str(int(ssh_port))]
    if ssh_key is not None:
        key_path = Path(ssh_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise ValueError("INVALID_SSH_KEY")
        base_cmd.extend(["-i", str(key_path)])
    base_cmd.extend([
        "-o", "BatchMode=yes",
        "-o", "ConnectTimeout=4",
        ssh_target,
    ])

    nft_prefix = "sudo -n /usr/sbin/nft" if use_sudo else "/usr/sbin/nft"
    payload = ruleset_text.encode("utf-8")

    # Step 1: Remote syntax check before applying
    try:
        check_res = subprocess.run(
            [*base_cmd, f"{nft_prefix} -c -f -"],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Gateway SSH unreachable ({exc})", True

    if check_res.returncode == 255:
        stderr_msg = check_res.stderr.decode("utf-8", errors="ignore").strip()
        return False, f"Gateway SSH offline/unreachable: {stderr_msg or 'exit 255'}", True
    if check_res.returncode != 0:
        stderr_msg = check_res.stderr.decode("utf-8", errors="ignore").strip()
        return False, f"Remote nftables syntax check failed: {stderr_msg or check_res.returncode}", False

    # Step 2: Atomic apply
    try:
        apply_res = subprocess.run(
            [*base_cmd, f"{nft_prefix} -f -"],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
            shell=False,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Gateway SSH lost during apply ({exc})", True

    if apply_res.returncode != 0:
        stderr_msg = apply_res.stderr.decode("utf-8", errors="ignore").strip()
        return False, f"Remote nftables apply failed: {stderr_msg or apply_res.returncode}", False

    return True, "Validated (nft -c) and atomically applied to soc-gateway", False


def sync_edl_to_gateway(
    *,
    watchlist_path: Path | None = None,
    edl_url: str | None = None,
    manual_policy_path: Path | None = None,
    nft_output_path: Path,
    status_path: Path,
    ssh_target: str | None = None,
    ssh_port: int = 22,
    ssh_key: Path | None = None,
    apply: bool = False,
    table_name: str = DEFAULT_TABLE_NAME,
    clock=None,
) -> EdlSyncStatus:
    """Sync active EDL IPs + operator manual policies into an atomic nftables artifact and optionally apply."""
    now_iso = (clock() if clock else datetime.now(UTC)).isoformat()

    if edl_url:
        edl_text = fetch_edl_from_url(edl_url)
        source_label = edl_url
    elif watchlist_path is not None:
        feed = MaliciousIpFeed(watchlist_path, clock=clock)
        edl_text = feed.export_edl_text()
        source_label = str(watchlist_path.name)
    else:
        raise ValueError("Either watchlist_path or edl_url must be provided")

    filtered = parse_edl_text(edl_text)

    # Merge operator manual policies (permanent + TTL) so 30s EDL sync never overwrites human bans
    resolved_manual_path = (
        manual_policy_path
        if manual_policy_path is not None
        else (status_path.parent / "manual_firewall_policy.json")
    )
    manual_perm_v4: list[str] = []
    manual_perm_v6: list[str] = []
    manual_ttl_v4: list[str] = []
    manual_ttl_v6: list[str] = []
    if resolved_manual_path.exists() and not resolved_manual_path.is_symlink():
        from analyzer.firewall_cli import ManualFirewallPolicyStore
        split = ManualFirewallPolicyStore(resolved_manual_path, clock=clock).split_active_targets()
        manual_perm_v4 = [ip for ip in split["perm_v4"] if not is_protected_asset(ip)[0]]
        manual_perm_v6 = [ip for ip in split["perm_v6"] if not is_protected_asset(ip)[0]]
        manual_ttl_v4 = [ip for ip in split["ttl_v4"] if not is_protected_asset(ip)[0]]
        manual_ttl_v6 = [ip for ip in split["ttl_v6"] if not is_protected_asset(ip)[0]]

    merged_v4 = sorted(set(filtered.v4_ips) | set(manual_ttl_v4))
    merged_v6 = sorted(set(filtered.v6_ips) | set(manual_ttl_v6))

    ruleset = render_nftables_edl_ruleset(
        merged_v4,
        merged_v6,
        manual_perm_v4=manual_perm_v4,
        manual_perm_v6=manual_perm_v6,
        table_name=table_name,
        generated_at=now_iso,
    )
    ruleset_sha = hashlib.sha256(ruleset.encode("utf-8")).hexdigest()
    _atomic_write_text(nft_output_path, ruleset)

    prev_ips = _load_previous_ips(status_path)
    curr_v4 = set(merged_v4) | set(manual_perm_v4)
    curr_v6 = set(merged_v6) | set(manual_perm_v6)
    curr_ips = curr_v4 | curr_v6
    added = sorted(curr_ips - prev_ips)
    removed = sorted(prev_ips - curr_ips)

    gateway_label = ssh_target or DEFAULT_GATEWAY_HOST
    mode = "dry_run_ready"
    message = (
        f"Atomic nftables artifact generated ({len(curr_ips)} IPs, "
        f"{len(filtered.skipped_protected)} protected skipped). Ready for soc-gateway apply."
    )
    error: str | None = None

    if apply:
        if not ssh_target:
            mode = "apply_failed"
            error = "APPLY_REQUIRES_SSH_TARGET"
            message = "Apply requested without --ssh-target; nftables artifact saved locally."
        else:
            ok, detail, is_offline = _push_nftables_over_ssh(
                ruleset,
                ssh_target=ssh_target,
                ssh_port=ssh_port,
                ssh_key=ssh_key,
            )
            if ok:
                mode = "applied"
                message = detail
            elif is_offline:
                mode = "gateway_offline"
                error = detail
                message = "soc-gateway is currently offline; atomic nftables artifact queued locally."
            else:
                mode = "apply_failed"
                error = detail
                message = detail

    status = EdlSyncStatus(
        synced_at=now_iso,
        mode=mode,
        source=source_label,
        gateway_target=gateway_label,
        table_name=table_name,
        active_v4_count=len(curr_v4),
        active_v6_count=len(curr_v6),
        total_active_ips=len(curr_ips),
        active_ips=sorted(curr_ips),
        added_ips=added,
        removed_ips=removed,
        skipped_protected=filtered.skipped_protected,
        skipped_invalid_count=len(filtered.skipped_invalid),
        ruleset_sha256=ruleset_sha,
        nft_output_path=str(nft_output_path),
        message=message,
        error=error,
    )
    _atomic_write_text(status_path, json.dumps(status.to_dict(), indent=2, ensure_ascii=False))
    return status
