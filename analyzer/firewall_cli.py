"""Restricted Linux iptables/nftables-style Firewall CLI engine for Aegis SOC.

Provides an authentic Linux firewall terminal experience in the SOC console
WITHOUT ever passing user input to an OS shell (zero CWE-78 command injection):
- Strict allowlist parser (`iptables`, `nft`, `ban`, `unban`, `status`, `audit`, `help`)
- Persistent manual policy ledger (`permanent` + `ttl` rules) merged atomically
  into `table inet aegis_edl` alongside the 30s Honeypot EDL sync
- Canonical Self-DoS protected-asset guard (`is_protected_asset` + runtime operator/cloud IPs
  + broad CIDR rejection)
- Append-only operator audit trail (`runtime/firewall_cli_audit.jsonl`)
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from analyzer.ai.policy.protected_assets import is_protected_asset

_SHELL_META_RE = re.compile(r"[;&|`$><\r\n]")
_TTL_RE = re.compile(r"^(\d+)([mhd])\Z", re.IGNORECASE)
_MAX_CMD_LEN = 400
_MAX_REASON_LEN = 120
_MIN_V4_PREFIX = 24
_MIN_V6_PREFIX = 64


@dataclass(frozen=True)
class ManualBlockRule:
    target: str
    ip_version: int
    policy_type: str  # "permanent" | "ttl"
    created_at: str
    expires_at: str | None
    reason: str
    command: str
    created_by: str = "operator-cli"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ParsedFirewallCommand:
    action: str  # "ban" | "unban" | "list" | "nft_list" | "audit" | "help"
    target: str | None = None
    ip_version: int | None = None
    policy_type: str = "permanent"
    ttl_seconds: int | None = None
    reason: str = ""
    verbose: bool = False
    raw_command: str = ""


class FirewallCliPolicyError(ValueError):
    """Raised when a command violates syntax, security, or protected-asset policy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + f".{os.getpid()}.tmp")
    tmp.write_text(content, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def _parse_ttl_seconds(ttl_str: str) -> int:
    m = _TTL_RE.fullmatch(ttl_str.strip())
    if not m:
        raise FirewallCliPolicyError(
            "INVALID_TTL",
            f"Invalid TTL '{ttl_str}'. Use formats like 30m, 24h, or 7d.",
        )
    qty = int(m.group(1))
    unit = m.group(2).lower()
    if qty <= 0:
        raise FirewallCliPolicyError("INVALID_TTL", "TTL duration must be greater than zero.")
    mult = {"m": 60, "h": 3600, "d": 86400}[unit]
    secs = qty * mult
    if secs > 365 * 86400:
        raise FirewallCliPolicyError(
            "INVALID_TTL",
            "TTL exceeds 365d. Omit --ttl (or use 'perm') for a permanent block.",
        )
    return secs


def normalize_and_validate_target(
    raw_target: str,
    *,
    extra_protected_ips: dict[str, str] | None = None,
) -> tuple[str, int]:
    """Validate IP/CIDR syntax, reject broad ranges, and enforce protected-asset guardrails."""
    clean = raw_target.strip()
    if not clean:
        raise FirewallCliPolicyError("INVALID_TARGET", "Target IP or CIDR is required.")

    if "/" in clean:
        try:
            net = ipaddress.ip_network(clean, strict=False)
        except ValueError:
            raise FirewallCliPolicyError(
                "INVALID_TARGET", f"Invalid CIDR target: '{clean}'"
            ) from None
        if net.version == 4 and net.prefixlen < _MIN_V4_PREFIX:
            raise FirewallCliPolicyError(
                "CIDR_TOO_BROAD",
                f"[GUARDRAIL BLOCKED] IPv4 CIDR /{net.prefixlen} is too broad (minimum allowed: /24).",
            )
        if net.version == 6 and net.prefixlen < _MIN_V6_PREFIX:
            raise FirewallCliPolicyError(
                "CIDR_TOO_BROAD",
                f"[GUARDRAIL BLOCKED] IPv6 CIDR /{net.prefixlen} is too broad (minimum allowed: /64).",
            )
        canonical = str(net.network_address) if (
            (net.version == 4 and net.prefixlen == 32)
            or (net.version == 6 and net.prefixlen == 128)
        ) else str(net)
        version = net.version
    else:
        try:
            ip_obj = ipaddress.ip_address(clean)
        except ValueError:
            raise FirewallCliPolicyError(
                "INVALID_TARGET", f"Invalid IP address: '{clean}'"
            ) from None
        canonical = str(ip_obj)
        version = ip_obj.version

    # 1. Canonical protected-asset check (loopback, gateways, management CIDR, DNS)
    protected, reason = is_protected_asset(canonical)
    if protected:
        raise FirewallCliPolicyError(
            "PROTECTED_ASSET",
            f"[GUARDRAIL BLOCKED] {canonical} cannot be banned ({reason}).",
        )

    # 2. Dynamic runtime protected IPs (operator IP, Highpass Prod IP, Azure Honeypot IP)
    if extra_protected_ips:
        target_net = ipaddress.ip_network(canonical, strict=False)
        for p_ip_str, p_desc in extra_protected_ips.items():
            try:
                p_ip = ipaddress.ip_address(p_ip_str)
            except ValueError:
                continue
            if p_ip.version == target_net.version and p_ip in target_net:
                raise FirewallCliPolicyError(
                    "PROTECTED_ASSET",
                    f"[GUARDRAIL BLOCKED] {canonical} overlaps protected runtime host {p_ip} ({p_desc}).",
                )

    return canonical, version


def parse_firewall_command(
    raw_command: str,
    *,
    extra_protected_ips: dict[str, str] | None = None,
) -> ParsedFirewallCommand:
    """Parse Linux iptables/nftables/alias command into a strict AST without shell execution."""
    cmd = (raw_command or "").strip()
    if not cmd:
        raise FirewallCliPolicyError("EMPTY_COMMAND", "Empty command. Type 'help' for usage.")
    if len(cmd) > _MAX_CMD_LEN:
        raise FirewallCliPolicyError(
            "COMMAND_TOO_LONG", f"Command exceeds maximum length ({_MAX_CMD_LEN} chars)."
        )
    if _SHELL_META_RE.search(cmd):
        raise FirewallCliPolicyError(
            "SHELL_METACHAR_DENIED",
            "[POLICY DENIED] Shell metacharacters (; & | ` $ > <) are strictly forbidden.",
        )

    try:
        tokens = shlex.split(cmd)
    except ValueError as exc:
        raise FirewallCliPolicyError("SYNTAX_ERROR", f"Quote parsing error: {exc}") from None

    if not tokens:
        raise FirewallCliPolicyError("EMPTY_COMMAND", "Empty command. Type 'help' for usage.")

    # Allow optional leading 'sudo' for authentic Linux muscle memory
    if tokens[0] == "sudo":
        tokens = tokens[1:]
        if not tokens:
            raise FirewallCliPolicyError("SYNTAX_ERROR", "Missing command after sudo.")

    head = tokens[0].lower()

    if head in ("help", "?"):
        return ParsedFirewallCommand(action="help", raw_command=cmd)
    if head in ("audit", "history"):
        return ParsedFirewallCommand(action="audit", raw_command=cmd)
    if head == "status":
        return ParsedFirewallCommand(action="list", verbose=True, raw_command=cmd)

    if head == "nft":
        rest = [t.lower() for t in tokens[1:]]
        if rest in (
            ["list", "table", "inet", "aegis_edl"],
            ["list", "ruleset"],
            ["list", "set", "inet", "aegis_edl", "blocked_v4"],
            ["list", "set", "inet", "aegis_edl", "manual_perm_v4"],
        ):
            return ParsedFirewallCommand(action="nft_list", raw_command=cmd)
        raise FirewallCliPolicyError(
            "UNSUPPORTED_NFT_CMD",
            "[POLICY DENIED] Supported nft read command: 'nft list table inet aegis_edl'. "
            "Use iptables -A/-D INPUT -s <IP> -j DROP to modify rules.",
        )

    if head == "ban":
        if len(tokens) < 2:
            raise FirewallCliPolicyError(
                "SYNTAX_ERROR", "Usage: ban <IP|CIDR> [perm|24h|7d] [reason...]"
            )
        canonical, version = normalize_and_validate_target(
            tokens[1], extra_protected_ips=extra_protected_ips
        )
        policy_type = "permanent"
        ttl_seconds: int | None = None
        reason_start = 2
        if len(tokens) >= 3:
            mode_tok = tokens[2].lower()
            if mode_tok in ("perm", "permanent"):
                policy_type = "permanent"
                reason_start = 3
            elif _TTL_RE.fullmatch(mode_tok):
                policy_type = "ttl"
                ttl_seconds = _parse_ttl_seconds(mode_tok)
                reason_start = 3
        reason = " ".join(tokens[reason_start:]).strip()[:_MAX_REASON_LEN] or "manual operator ban"
        return ParsedFirewallCommand(
            action="ban",
            target=canonical,
            ip_version=version,
            policy_type=policy_type,
            ttl_seconds=ttl_seconds,
            reason=reason,
            raw_command=cmd,
        )

    if head == "unban":
        if len(tokens) != 2:
            raise FirewallCliPolicyError("SYNTAX_ERROR", "Usage: unban <IP|CIDR>")
        # For unban, validate IP syntax (allow unbanning even if somehow listed)
        clean = tokens[1].strip()
        try:
            net = ipaddress.ip_network(clean, strict=False)
            canonical = str(net.network_address) if (
                (net.version == 4 and net.prefixlen == 32)
                or (net.version == 6 and net.prefixlen == 128)
            ) else str(net)
            version = net.version
        except ValueError:
            raise FirewallCliPolicyError("INVALID_TARGET", f"Invalid IP/CIDR: '{clean}'") from None
        return ParsedFirewallCommand(
            action="unban", target=canonical, ip_version=version, raw_command=cmd
        )

    if head in ("iptables", "ip6tables"):
        return _parse_iptables_tokens(tokens[1:], cmd, extra_protected_ips=extra_protected_ips)

    raise FirewallCliPolicyError(
        "UNKNOWN_COMMAND",
        f"Command '{tokens[0]}' is not permitted in Aegis Firewall CLI. Type 'help' for allowed commands.",
    )


def _parse_iptables_tokens(
    args: list[str],
    raw_cmd: str,
    *,
    extra_protected_ips: dict[str, str] | None = None,
) -> ParsedFirewallCommand:
    if not args:
        raise FirewallCliPolicyError(
            "SYNTAX_ERROR",
            "iptables requires flags. Example: iptables -A INPUT -s 1.2.3.4 -j DROP",
        )

    mode: str | None = None  # "ban" | "unban" | "list"
    chain: str | None = None
    source_raw: str | None = None
    jump: str | None = None
    ttl_seconds: int | None = None
    policy_type = "permanent"
    comment = ""
    verbose = False

    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-L", "--list"):
            mode = "list"
            if i + 1 < len(args) and not args[i + 1].startswith("-"):
                chain = args[i + 1].upper()
                i += 1
        elif tok in ("-n", "-v", "-nv", "-vn", "--line-numbers", "--numeric", "--verbose"):
            verbose = True
        elif tok in ("-A", "--append", "-I", "--insert"):
            mode = "ban"
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", f"Missing chain name after {tok}.")
            chain = args[i + 1].upper()
            i += 1
            # Optional rule number after -I INPUT 1
            if tok in ("-I", "--insert") and i + 1 < len(args) and args[i + 1].isdigit():
                i += 1
        elif tok in ("-D", "--delete"):
            mode = "unban"
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", f"Missing chain name after {tok}.")
            chain = args[i + 1].upper()
            i += 1
        elif tok in ("-s", "--source", "--src"):
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", f"Missing IP/CIDR after {tok}.")
            source_raw = args[i + 1]
            i += 1
        elif tok in ("-j", "--jump"):
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", f"Missing target after {tok}.")
            jump = args[i + 1].upper()
            i += 1
        elif tok == "--ttl":
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", "Missing duration after --ttl (e.g. 24h).")
            ttl_seconds = _parse_ttl_seconds(args[i + 1])
            policy_type = "ttl"
            i += 1
        elif tok in ("-m", "--match"):
            if i + 1 >= len(args) or args[i + 1].lower() != "comment":
                raise FirewallCliPolicyError(
                    "UNSUPPORTED_FLAG", "Only '-m comment --comment \"...\"' match extension is supported."
                )
            i += 1
        elif tok == "--comment":
            if i + 1 >= len(args):
                raise FirewallCliPolicyError("SYNTAX_ERROR", "Missing text after --comment.")
            comment = args[i + 1].strip()[:_MAX_REASON_LEN]
            i += 1
        elif tok in ("-F", "--flush"):
            raise FirewallCliPolicyError(
                "FLUSH_DENIED",
                "[POLICY DENIED] Global flush (-F) is disabled to protect active Honeypot EDL defenses. "
                "Remove specific entries with 'iptables -D INPUT -s <IP> -j DROP'.",
            )
        else:
            raise FirewallCliPolicyError(
                "UNSUPPORTED_FLAG",
                f"Unsupported iptables argument: '{tok}'. Type 'help' for supported syntax.",
            )
        i += 1

    if mode == "list":
        return ParsedFirewallCommand(action="list", verbose=verbose, raw_command=raw_cmd)

    if mode not in ("ban", "unban"):
        raise FirewallCliPolicyError(
            "SYNTAX_ERROR",
            "Specify -A/-I (block), -D (unblock), or -L (list). Type 'help' for examples.",
        )

    if chain not in ("INPUT", "FORWARD"):
        raise FirewallCliPolicyError(
            "INVALID_CHAIN",
            f"Unsupported chain '{chain}'. Use INPUT (or FORWARD) for Aegis EDL blocking.",
        )

    if not source_raw:
        raise FirewallCliPolicyError(
            "MISSING_SOURCE", "Source IP/CIDR (-s <IP>) is required."
        )

    if jump not in (None, "DROP", "REJECT"):
        raise FirewallCliPolicyError(
            "INVALID_JUMP",
            f"Unsupported jump target '-j {jump}'. Use '-j DROP'.",
        )
    if mode == "ban" and jump is None:
        raise FirewallCliPolicyError("MISSING_JUMP", "Specify '-j DROP' to block traffic.")

    if mode == "ban":
        canonical, version = normalize_and_validate_target(
            source_raw, extra_protected_ips=extra_protected_ips
        )
        return ParsedFirewallCommand(
            action="ban",
            target=canonical,
            ip_version=version,
            policy_type=policy_type,
            ttl_seconds=ttl_seconds,
            reason=comment or "iptables operator rule",
            raw_command=raw_cmd,
        )

    # unban
    try:
        net = ipaddress.ip_network(source_raw.strip(), strict=False)
        canonical = str(net.network_address) if (
            (net.version == 4 and net.prefixlen == 32)
            or (net.version == 6 and net.prefixlen == 128)
        ) else str(net)
        version = net.version
    except ValueError:
        raise FirewallCliPolicyError("INVALID_TARGET", f"Invalid IP/CIDR: '{source_raw}'") from None

    return ParsedFirewallCommand(
        action="unban", target=canonical, ip_version=version, raw_command=raw_cmd
    )


class ManualFirewallPolicyStore:
    """Persistent JSON ledger of operator manual permanent and TTL block rules."""

    def __init__(self, policy_path: Path, audit_path: Path | None = None, *, clock=None) -> None:
        self.policy_path = Path(policy_path)
        self.audit_path = Path(audit_path) if audit_path else self.policy_path.with_name("firewall_cli_audit.jsonl")
        self._clock = clock or (lambda: datetime.now(UTC))

    def _now(self) -> datetime:
        return self._clock()

    def load_rules(self, *, prune_expired: bool = True) -> list[ManualBlockRule]:
        if not self.policy_path.exists() or self.policy_path.is_symlink():
            return []
        try:
            raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        entries = raw.get("rules", []) if isinstance(raw, dict) else []
        now = self._now()
        active: list[ManualBlockRule] = []
        changed = False
        for item in entries:
            if not isinstance(item, dict) or not item.get("target"):
                continue
            policy_type = str(item.get("policy_type", "permanent"))
            expires_at = item.get("expires_at")
            if prune_expired and policy_type == "ttl" and isinstance(expires_at, str):
                try:
                    exp_dt = datetime.fromisoformat(expires_at)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=UTC)
                    if exp_dt <= now:
                        changed = True
                        continue
                except ValueError:
                    pass
            active.append(
                ManualBlockRule(
                    target=str(item["target"]),
                    ip_version=int(item.get("ip_version", 4)),
                    policy_type=policy_type,
                    created_at=str(item.get("created_at", now.isoformat())),
                    expires_at=expires_at if isinstance(expires_at, str) else None,
                    reason=str(item.get("reason", "")),
                    command=str(item.get("command", "")),
                    created_by=str(item.get("created_by", "operator-cli")),
                )
            )
        if changed:
            self.save_rules(active)
        return active

    def save_rules(self, rules: list[ManualBlockRule]) -> None:
        payload = {
            "schema_version": 1,
            "updated_at": self._now().isoformat(),
            "rules": [r.to_dict() for r in rules],
        }
        _atomic_write_text(self.policy_path, json.dumps(payload, indent=2, ensure_ascii=False))

    def upsert_rule(
        self,
        *,
        target: str,
        ip_version: int,
        policy_type: str,
        ttl_seconds: int | None,
        reason: str,
        command: str,
    ) -> tuple[ManualBlockRule, bool]:
        now = self._now()
        expires_at = (
            (now + timedelta(seconds=ttl_seconds)).isoformat()
            if policy_type == "ttl" and ttl_seconds
            else None
        )
        rule = ManualBlockRule(
            target=target,
            ip_version=ip_version,
            policy_type=policy_type,
            created_at=now.isoformat(),
            expires_at=expires_at,
            reason=reason,
            command=command,
        )
        rules = self.load_rules(prune_expired=True)
        existed = any(r.target == target for r in rules)
        rules = [r for r in rules if r.target != target]
        rules.append(rule)
        rules.sort(key=lambda r: (0 if r.policy_type == "permanent" else 1, r.target))
        self.save_rules(rules)
        return rule, existed

    def remove_rule(self, target: str) -> ManualBlockRule | None:
        rules = self.load_rules(prune_expired=True)
        removed: ManualBlockRule | None = None
        kept: list[ManualBlockRule] = []
        for r in rules:
            if r.target == target:
                removed = r
            else:
                kept.append(r)
        if removed is not None:
            self.save_rules(kept)
        return removed

    def split_active_targets(self) -> dict[str, list[str]]:
        rules = self.load_rules(prune_expired=True)
        perm_v4 = sorted({r.target for r in rules if r.policy_type == "permanent" and r.ip_version == 4})
        perm_v6 = sorted({r.target for r in rules if r.policy_type == "permanent" and r.ip_version == 6})
        ttl_v4 = sorted({r.target for r in rules if r.policy_type != "permanent" and r.ip_version == 4})
        ttl_v6 = sorted({r.target for r in rules if r.policy_type != "permanent" and r.ip_version == 6})
        return {
            "perm_v4": perm_v4,
            "perm_v6": perm_v6,
            "ttl_v4": ttl_v4,
            "ttl_v6": ttl_v6,
        }

    def append_audit(self, entry: dict[str, Any]) -> None:
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        with self.audit_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    def recent_audit(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self.audit_path.exists() or self.audit_path.is_symlink():
            return []
        try:
            lines = self.audit_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                obj = json.loads(line)
                if isinstance(obj, dict):
                    out.append(obj)
            except json.JSONDecodeError:
                continue
        return list(reversed(out))


def load_runtime_protected_ips(runtime_dir: Path) -> dict[str, str]:
    """Build dynamic protected host map from live Highpass/Honeypot telemetry and operator IP."""
    protected: dict[str, str] = {
        "20.222.125.133": "Azure Highpass Production Server (prod-highpass-01)",
        "20.78.202.196": "Azure Aegis Honeypot Sensor (vm-aegis-honeypot)",
        "112.76.111.121": "SOC Operator Management Public IP (Self-DoS Guard)",
    }
    hp_path = runtime_dir / "highpass_prod_status.json"
    if hp_path.exists() and not hp_path.is_symlink():
        try:
            hp = json.loads(hp_path.read_text(encoding="utf-8"))
            for key in ("operator_ip", "host_ip"):
                val = str(hp.get(key) or "").strip()
                if val:
                    protected[val] = f"Azure Runtime Host ({key})"
            fp = hp.get("fp_tuning") or {}
            for op in (fp.get("operator_ips") or []):
                val = str(op or "").strip()
                if val:
                    protected[val] = "Current SOC Operator Public IP (Self-DoS Guard)"
        except (OSError, json.JSONDecodeError):
            pass
    return protected


def _format_iptables_list(
    manual_rules: list[ManualBlockRule],
    runtime_dir: Path,
) -> str:
    edl_ips: list[str] = []
    edl_mode = "dry_run_ready"
    edl_sha = "-"
    drop_pkts = 0
    drop_bytes = 0
    edl_path = runtime_dir / "edl_sync_status.json"
    if edl_path.exists() and not edl_path.is_symlink():
        try:
            edl = json.loads(edl_path.read_text(encoding="utf-8"))
            edl_ips = list(edl.get("active_ips") or [])
            edl_mode = str(edl.get("mode") or "unknown")
            edl_sha = str(edl.get("ruleset_sha256") or "-")[:12]
        except (OSError, json.JSONDecodeError):
            pass
    hp_path = runtime_dir / "highpass_prod_status.json"
    if hp_path.exists() and not hp_path.is_symlink():
        try:
            hp = json.loads(hp_path.read_text(encoding="utf-8"))
            fw = hp.get("edl_firewall") or {}
            drop_pkts = int(fw.get("drop_packets") or 0)
            drop_bytes = int(fw.get("drop_bytes") or 0)
        except (OSError, json.JSONDecodeError):
            pass

    manual_targets = {r.target for r in manual_rules}
    auto_only = [ip for ip in edl_ips if ip not in manual_targets]

    lines = [
        f"Chain INPUT (policy ACCEPT)  [backend: nftables table inet aegis_edl | mode={edl_mode} | sha256={edl_sha}]",
        f"Kernel DROP counters: packets={drop_pkts}  bytes={drop_bytes}",
        f"{'num':<4} {'target':<8} {'policy':<12} {'source':<20} {'expires / info'}",
        "-" * 78,
    ]
    idx = 1
    for r in manual_rules:
        pol = "MANUAL_PERM" if r.policy_type == "permanent" else "MANUAL_TTL"
        exp = "NEVER (permanent)" if r.policy_type == "permanent" else f"until {r.expires_at}"
        note = f" /* {r.reason} */" if r.reason else ""
        lines.append(f"{idx:<4} {'DROP':<8} {pol:<12} {r.target:<20} {exp}{note}")
        idx += 1
    for ip in auto_only:
        lines.append(f"{idx:<4} {'DROP':<8} {'AUTO_EDL':<12} {ip:<20} Honeypot Deception Feed (30s sync)")
        idx += 1
    if idx == 1:
        lines.append("(no active DROP entries in table inet aegis_edl)")
    return "\n".join(lines)


HELP_TEXT = """Aegis SOC Firewall CLI (Restricted iptables/nftables Emulation)
====================================================================
[차단 / 영구차단]
  iptables -A INPUT -s <IP|CIDR> -j DROP                        영구 차단 (재부팅·EDL 동기화 유지)
  iptables -A INPUT -s <IP|CIDR> -j DROP -m comment --comment "사유"
  iptables -A INPUT -s <IP|CIDR> -j DROP --ttl 24h              임시 차단 (30m / 24h / 7d)
  ban <IP|CIDR> [perm|24h] [사유]                               단축 차단 명령

[차단 해제]
  iptables -D INPUT -s <IP|CIDR> -j DROP                        수동 차단 정책 해제
  unban <IP|CIDR>                                               단축 해제 명령

[조회 / 감사]
  iptables -L -n -v                                             활성 정책 및 커널 DROP 카운터 조회
  nft list table inet aegis_edl                                 실제 적용 nftables 룰셋 미리보기
  audit                                                         최근 운영자 수동 차단 감사 로그
  clear                                                         터미널 화면 지우기

[보안 가드레일]
  - OS 셸 미사용 (화이트리스트 파서 + nft -c -f - 문법 검증 후 원자적 적용)
  - 운영자 IP · 내부망(10.77.10.0/24) · 127.0.0.1 · Highpass/허니팟 IP · /23 이상 광역 CIDR 차단 불가"""


def execute_firewall_cli(
    command: str,
    *,
    runtime_dir: Path,
    apply_live: bool = True,
    ssh_target: str | None = "hpadmin@20.222.125.133",
    ssh_port: int = 22222,
    ssh_key: Path | None = None,
    clock=None,
) -> dict[str, Any]:
    """Parse, validate, persist, optionally apply to live Highpass nftables, and audit a CLI command."""
    from analyzer.edl_firewall_sync import sync_edl_to_gateway

    now_iso = (clock() if clock else datetime.now(UTC)).isoformat()
    policy_path = runtime_dir / "manual_firewall_policy.json"
    audit_path = runtime_dir / "firewall_cli_audit.jsonl"
    store = ManualFirewallPolicyStore(policy_path, audit_path, clock=clock)
    extra_protected = load_runtime_protected_ips(runtime_dir)

    try:
        parsed = parse_firewall_command(command, extra_protected_ips=extra_protected)
    except FirewallCliPolicyError as err:
        audit_entry = {
            "timestamp": now_iso,
            "command": command.strip()[:_MAX_CMD_LEN],
            "action": "rejected",
            "target": None,
            "status": err.code,
            "detail": err.message,
        }
        store.append_audit(audit_entry)
        return {
            "ok": False,
            "exit_code": 1,
            "code": err.code,
            "action": "rejected",
            "stdout": "",
            "stderr": err.message,
            "manual_rules": [r.to_dict() for r in store.load_rules()],
            "audit_entry": audit_entry,
        }

    if parsed.action == "help":
        return {
            "ok": True,
            "exit_code": 0,
            "action": "help",
            "stdout": HELP_TEXT,
            "stderr": "",
            "manual_rules": [r.to_dict() for r in store.load_rules()],
        }

    if parsed.action == "list":
        rules = store.load_rules()
        return {
            "ok": True,
            "exit_code": 0,
            "action": "list",
            "stdout": _format_iptables_list(rules, runtime_dir),
            "stderr": "",
            "manual_rules": [r.to_dict() for r in rules],
        }

    if parsed.action == "nft_list":
        nft_path = runtime_dir / "edl_gateway_sync.nft"
        if nft_path.exists() and not nft_path.is_symlink():
            text = nft_path.read_text(encoding="utf-8")[:16384]
        else:
            text = "# No generated nftables ruleset yet. Run a ban/sync first."
        return {
            "ok": True,
            "exit_code": 0,
            "action": "nft_list",
            "stdout": text,
            "stderr": "",
            "manual_rules": [r.to_dict() for r in store.load_rules()],
        }

    if parsed.action == "audit":
        entries = store.recent_audit(15)
        if not entries:
            out = "(no operator firewall CLI audit entries yet)"
        else:
            rows = [f"{'TIME (UTC)':<22} {'STATUS':<14} {'TARGET':<18} COMMAND"]
            rows.append("-" * 78)
            for e in entries:
                ts = str(e.get("timestamp", ""))[:19].replace("T", " ")
                st = str(e.get("status", ""))[:14]
                tg = str(e.get("target") or "-")[:18]
                cm = str(e.get("command", ""))
                rows.append(f"{ts:<22} {st:<14} {tg:<18} {cm}")
            out = "\n".join(rows)
        return {
            "ok": True,
            "exit_code": 0,
            "action": "audit",
            "stdout": out,
            "stderr": "",
            "manual_rules": [r.to_dict() for r in store.load_rules()],
        }

    # Mutation actions: ban | unban
    if parsed.action == "ban":
        assert parsed.target is not None and parsed.ip_version is not None
        rule, existed = store.upsert_rule(
            target=parsed.target,
            ip_version=parsed.ip_version,
            policy_type=parsed.policy_type,
            ttl_seconds=parsed.ttl_seconds,
            reason=parsed.reason,
            command=parsed.raw_command,
        )
        action_verb = "UPDATED" if existed else "ADDED"
        pol_label = "PERMANENT" if rule.policy_type == "permanent" else f"TTL (until {rule.expires_at})"
        summary_line = f"[{action_verb}] DROP {rule.target} ({pol_label}) — {rule.reason}"
    else:
        assert parsed.target is not None
        removed = store.remove_rule(parsed.target)
        if removed is None:
            audit_entry = {
                "timestamp": now_iso,
                "command": parsed.raw_command,
                "action": "unban",
                "target": parsed.target,
                "status": "NOT_FOUND",
                "detail": f"No manual block rule found for {parsed.target}.",
            }
            store.append_audit(audit_entry)
            return {
                "ok": False,
                "exit_code": 1,
                "code": "RULE_NOT_FOUND",
                "action": "unban",
                "target": parsed.target,
                "stdout": "",
                "stderr": f"iptables: Bad rule (does a matching manual rule exist for {parsed.target}? "
                          f"Auto-EDL honeypot entries expire automatically or via watchlist).",
                "manual_rules": [r.to_dict() for r in store.load_rules()],
                "audit_entry": audit_entry,
            }
        summary_line = f"[DELETED] Removed manual DROP rule for {removed.target} (was {removed.policy_type})"

    # Sync merged ruleset (auto EDL + manual perm + manual ttl) into nftables artifact & live Highpass
    resolved_key = ssh_key if ssh_key is not None else (runtime_dir / "highpass-prod" / "highpass_prod_rsa")
    can_apply = bool(apply_live and ssh_target and resolved_key.exists() and not resolved_key.is_symlink())

    sync_status = sync_edl_to_gateway(
        watchlist_path=runtime_dir / "deception_watchlist.json",
        manual_policy_path=policy_path,
        nft_output_path=runtime_dir / "edl_gateway_sync.nft",
        status_path=runtime_dir / "edl_sync_status.json",
        ssh_target=ssh_target if can_apply else None,
        ssh_port=ssh_port,
        ssh_key=resolved_key if can_apply else None,
        apply=can_apply,
        clock=clock,
    )

    audit_entry = {
        "timestamp": now_iso,
        "command": parsed.raw_command,
        "action": parsed.action,
        "target": parsed.target,
        "policy_type": parsed.policy_type if parsed.action == "ban" else "removed",
        "status": sync_status.mode.upper(),
        "ruleset_sha256": sync_status.ruleset_sha256[:16],
        "detail": sync_status.message,
    }
    store.append_audit(audit_entry)

    out_lines = [
        summary_line,
        f"  -> nftables table inet {sync_status.table_name} | mode={sync_status.mode} | sha256={sync_status.ruleset_sha256[:16]}",
        f"  -> {sync_status.message}",
    ]
    return {
        "ok": sync_status.mode in ("applied", "dry_run_ready"),
        "exit_code": 0 if sync_status.mode in ("applied", "dry_run_ready") else 2,
        "action": parsed.action,
        "target": parsed.target,
        "policy_type": parsed.policy_type if parsed.action == "ban" else "removed",
        "apply_mode": sync_status.mode,
        "ruleset_sha256": sync_status.ruleset_sha256,
        "stdout": "\n".join(out_lines),
        "stderr": sync_status.error or "",
        "manual_rules": [r.to_dict() for r in store.load_rules()],
        "audit_entry": audit_entry,
    }
