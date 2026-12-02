"""Cowrie Cloud Honeypot JSONL parser and Threat Intelligence (TI) refiner.

Aggregates raw Cowrie events by attacker IPv4, filters out private/protected
infrastructure and optional research-scanner CIDRs, scores attacker intent
(brute-force, shell commands, malware downloads), maps MITRE ATT&CK 19.2,
and emits high-confidence Watchlist / EDL candidates.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from typing import Iterable

from analyzer.deception_containment import validate_containment_target

# Event weights and MITRE ATT&CK 19.2 mapping
COWRIE_EVENT_WEIGHTS: dict[str, tuple[int, str, str]] = {
    "cowrie.session.connect": (5, "T1046", "Network Service Discovery"),
    "cowrie.login.failed": (20, "T1110.001", "Brute Force: Password Guessing"),
    "cowrie.login.success": (35, "T1078", "Valid Accounts (Honeypot Decoy Login)"),
    "cowrie.command.input": (45, "T1059.004", "Command and Scripting Interpreter: Unix Shell"),
    "cowrie.session.file_download": (60, "T1105", "Ingress Tool Transfer (Malware Drop)"),
}

DEFAULT_BLOCK_SCORE_THRESHOLD = 40

_NON_PUBLIC_V4 = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


@dataclass
class CowrieAttackerProfile:
    ip: str
    score: int = 0
    event_count: int = 0
    login_attempts: int = 0
    event_ids: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    sample_usernames: list[str] = field(default_factory=list)
    sample_commands: list[str] = field(default_factory=list)
    download_urls: list[str] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""

    def to_summary(self) -> str:
        techs = ", ".join(self.mitre_techniques[:3]) or "T1046"
        cmds = f" · 명령어 {len(self.sample_commands)}건" if self.sample_commands else ""
        dls = f" · 악성코드 다운로드 시도 {len(self.download_urls)}건" if self.download_urls else ""
        return (
            f"[Cloud Cowrie TI] 외부 공격자 {self.ip} (위협점수 {self.score}, {techs}): "
            f"이벤트 {self.event_count}건, 로그인 시도 {self.login_attempts}건{cmds}{dls}."
        )


def _is_scanner_excluded(ip_obj: ipaddress.IPv4Address, scanner_cidrs: Iterable[str]) -> bool:
    for cidr in scanner_cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version == 4 and ip_obj in net:
                return True
        except ValueError:
            continue
    return False


def aggregate_cowrie_events(
    lines: Iterable[str],
    *,
    require_public_ip: bool = True,
    scanner_exclude_cidrs: Iterable[str] = (),
    min_score: int = DEFAULT_BLOCK_SCORE_THRESHOLD,
) -> tuple[list[CowrieAttackerProfile], dict[str, int]]:
    """Parse Cowrie JSONL lines into scored, filtered attacker profiles."""
    profiles: dict[str, CowrieAttackerProfile] = {}
    stats = {
        "lines_parsed": 0,
        "events_matched": 0,
        "skipped_protected_or_private": 0,
        "skipped_research_scanner": 0,
    }
    excluded_cidrs = tuple(scanner_exclude_cidrs)

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        stats["lines_parsed"] += 1

        event_id = str(rec.get("eventid") or "").strip()
        if event_id not in COWRIE_EVENT_WEIGHTS:
            continue
        raw_ip = str(rec.get("src_ip") or "").strip()
        if not raw_ip:
            continue

        allowed, _ = validate_containment_target(raw_ip)
        if not allowed:
            stats["skipped_protected_or_private"] += 1
            continue
        ip_obj = ipaddress.IPv4Address(raw_ip)
        if require_public_ip and (
            any(ip_obj in net for net in _NON_PUBLIC_V4)
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            stats["skipped_protected_or_private"] += 1
            continue
        if excluded_cidrs and _is_scanner_excluded(ip_obj, excluded_cidrs):
            stats["skipped_research_scanner"] += 1
            continue

        clean_ip = str(ip_obj)
        weight, technique, _ = COWRIE_EVENT_WEIGHTS[event_id]
        prof = profiles.setdefault(clean_ip, CowrieAttackerProfile(ip=clean_ip))
        prof.score += weight
        prof.event_count += 1
        stats["events_matched"] += 1

        if event_id not in prof.event_ids:
            prof.event_ids.append(event_id)
        if technique not in prof.mitre_techniques:
            prof.mitre_techniques.append(technique)

        ts = str(rec.get("timestamp") or "").strip()
        if ts:
            if not prof.first_seen or ts < prof.first_seen:
                prof.first_seen = ts
            if not prof.last_seen or ts > prof.last_seen:
                prof.last_seen = ts

        if event_id in {"cowrie.login.failed", "cowrie.login.success"}:
            prof.login_attempts += 1
            uname = str(rec.get("username") or "").strip()[:32]
            if uname and uname not in prof.sample_usernames and len(prof.sample_usernames) < 5:
                prof.sample_usernames.append(uname)
        elif event_id == "cowrie.command.input":
            cmd = str(rec.get("input") or "").strip()[:120]
            if cmd and cmd not in prof.sample_commands and len(prof.sample_commands) < 5:
                prof.sample_commands.append(cmd)
        elif event_id == "cowrie.session.file_download":
            url = str(rec.get("url") or "").strip()[:160]
            if url and url not in prof.download_urls and len(prof.download_urls) < 5:
                prof.download_urls.append(url)

    qualified = [p for p in profiles.values() if p.score >= min_score]
    qualified.sort(key=lambda p: (-p.score, p.ip))
    return qualified, stats


_SENSITIVE_WEB_MARKERS = (
    ".env", "%2eenv", "wp-config", "wp-login", "credentials", "web.config",
    "admin-config", "internal-keys", "/mcp", "phpinfo", ".git", "id_rsa",
)


def aggregate_web_decoy_events(
    lines: Iterable[str],
    *,
    require_public_ip: bool = True,
    scanner_exclude_cidrs: Iterable[str] = (),
    min_score: int = DEFAULT_BLOCK_SCORE_THRESHOLD,
) -> tuple[list[CowrieAttackerProfile], dict[str, int]]:
    """Score and filter Nginx Gingerbread Web Decoy JSON access logs."""
    profiles: dict[str, CowrieAttackerProfile] = {}
    stats = {
        "web_lines_parsed": 0,
        "web_events_matched": 0,
        "web_skipped_protected_or_private": 0,
        "web_skipped_research_scanner": 0,
    }
    excluded_cidrs = tuple(scanner_exclude_cidrs)

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if not isinstance(rec, dict):
            continue
        stats["web_lines_parsed"] += 1

        raw_ip = str(rec.get("src_ip") or "").strip()
        uri = str(rec.get("uri") or "").strip()
        if not raw_ip or not uri:
            continue

        allowed, _ = validate_containment_target(raw_ip)
        if not allowed:
            stats["web_skipped_protected_or_private"] += 1
            continue
        ip_obj = ipaddress.IPv4Address(raw_ip)
        if require_public_ip and (
            any(ip_obj in net for net in _NON_PUBLIC_V4)
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            stats["web_skipped_protected_or_private"] += 1
            continue
        if excluded_cidrs and _is_scanner_excluded(ip_obj, excluded_cidrs):
            stats["web_skipped_research_scanner"] += 1
            continue

        low_uri = uri.lower()
        is_sensitive = any(marker in low_uri for marker in _SENSITIVE_WEB_MARKERS)
        weight = 25 if is_sensitive else 5
        technique = "T1552.001" if is_sensitive else "T1595.003"

        clean_ip = str(ip_obj)
        prof = profiles.setdefault(clean_ip, CowrieAttackerProfile(ip=clean_ip))
        prof.score += weight
        prof.event_count += 1
        stats["web_events_matched"] += 1
        if technique not in prof.mitre_techniques:
            prof.mitre_techniques.append(technique)
        ts = str(rec.get("timestamp") or "").strip()
        if ts:
            if not prof.first_seen or ts < prof.first_seen:
                prof.first_seen = ts
            if not prof.last_seen or ts > prof.last_seen:
                prof.last_seen = ts
        sample = f"{rec.get('method', 'GET')} {uri}"[:120]
        if sample not in prof.sample_commands and len(prof.sample_commands) < 5:
            prof.sample_commands.append(sample)

    qualified = [p for p in profiles.values() if p.score >= min_score]
    qualified.sort(key=lambda p: (-p.score, p.ip))
    return qualified, stats
