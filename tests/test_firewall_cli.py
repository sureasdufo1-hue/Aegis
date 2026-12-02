"""Unit tests for the restricted Linux iptables/nftables Firewall CLI engine."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from analyzer.edl_firewall_sync import sync_edl_to_gateway
from analyzer.firewall_cli import (
    FirewallCliPolicyError,
    ManualFirewallPolicyStore,
    execute_firewall_cli,
    parse_firewall_command,
)


def test_parse_iptables_permanent_and_ttl_ban():
    p_perm = parse_firewall_command(
        'iptables -A INPUT -s 198.51.100.42 -j DROP -m comment --comment "scanner perm"'
    )
    assert p_perm.action == "ban"
    assert p_perm.target == "198.51.100.42"
    assert p_perm.policy_type == "permanent"
    assert p_perm.ttl_seconds is None
    assert p_perm.reason == "scanner perm"

    p_ttl = parse_firewall_command("sudo iptables -I INPUT 1 -s 203.0.113.7 -j DROP --ttl 24h")
    assert p_ttl.action == "ban"
    assert p_ttl.target == "203.0.113.7"
    assert p_ttl.policy_type == "ttl"
    assert p_ttl.ttl_seconds == 24 * 3600


def test_parse_short_aliases_and_list():
    p_ban = parse_firewall_command("ban 198.51.100.77 perm brute force")
    assert p_ban.action == "ban"
    assert p_ban.target == "198.51.100.77"
    assert p_ban.policy_type == "permanent"
    assert p_ban.reason == "brute force"

    p_unban = parse_firewall_command("iptables -D INPUT -s 198.51.100.77 -j DROP")
    assert p_unban.action == "unban"
    assert p_unban.target == "198.51.100.77"

    p_list = parse_firewall_command("iptables -L -n -v")
    assert p_list.action == "list"
    assert p_list.verbose is True


@pytest.mark.parametrize(
    "cmd,expected_code",
    [
        ("iptables -A INPUT -s 198.51.100.1 -j DROP; whoami", "SHELL_METACHAR_DENIED"),
        ("iptables -A INPUT -s 198.51.100.1 -j DROP && id", "SHELL_METACHAR_DENIED"),
        ("iptables -A INPUT -s $(id) -j DROP", "SHELL_METACHAR_DENIED"),
        ("bash -c 'id'", "UNKNOWN_COMMAND"),
        ("iptables -F", "FLUSH_DENIED"),
        ("iptables -A INPUT -s 127.0.0.1 -j DROP", "PROTECTED_ASSET"),
        ("iptables -A INPUT -s 10.77.10.10 -j DROP", "PROTECTED_ASSET"),
        ("iptables -A INPUT -s 8.8.8.8 -j DROP", "PROTECTED_ASSET"),
        ("iptables -A INPUT -s 0.0.0.0/0 -j DROP", "CIDR_TOO_BROAD"),
        ("iptables -A INPUT -s 198.51.0.0/16 -j DROP", "CIDR_TOO_BROAD"),
    ],
)
def test_security_guardrails_reject_dangerous_commands(cmd: str, expected_code: str):
    with pytest.raises(FirewallCliPolicyError) as exc:
        parse_firewall_command(cmd)
    assert exc.value.code == expected_code


def test_dynamic_operator_ip_self_dos_guard():
    extra = {"112.76.111.121": "Operator Public IP"}
    with pytest.raises(FirewallCliPolicyError) as exc:
        parse_firewall_command(
            "iptables -A INPUT -s 112.76.111.121 -j DROP",
            extra_protected_ips=extra,
        )
    assert exc.value.code == "PROTECTED_ASSET"


def test_manual_permanent_and_ttl_merge_survives_edl_sync(tmp_path: Path):
    now = datetime(2026, 12, 2, 12, 0, 0, tzinfo=UTC)
    clock = lambda: now

    # 1. Permanent ban + TTL ban via CLI
    res1 = execute_firewall_cli(
        'iptables -A INPUT -s 198.51.100.55 -j DROP -m comment --comment "perm attacker"',
        runtime_dir=tmp_path,
        apply_live=False,
        clock=clock,
    )
    assert res1["ok"] is True
    assert res1["policy_type"] == "permanent"

    res2 = execute_firewall_cli(
        "iptables -A INPUT -s 203.0.113.99 -j DROP --ttl 1h",
        runtime_dir=tmp_path,
        apply_live=False,
        clock=clock,
    )
    assert res2["ok"] is True
    assert res2["policy_type"] == "ttl"

    nft_text = (tmp_path / "edl_gateway_sync.nft").read_text(encoding="utf-8")
    assert "set manual_perm_v4" in nft_text
    assert "198.51.100.55" in nft_text
    assert "203.0.113.99" in nft_text
    assert 'AEGIS-MANUAL-PERM-IN-DROP: ' in nft_text

    # 2. Advance clock 2 hours -> TTL rule expires, permanent rule MUST survive 30s EDL sync!
    later = now + timedelta(hours=2)
    sync_status = sync_edl_to_gateway(
        watchlist_path=tmp_path / "deception_watchlist.json",
        nft_output_path=tmp_path / "edl_gateway_sync.nft",
        status_path=tmp_path / "edl_sync_status.json",
        apply=False,
        clock=lambda: later,
    )
    assert "198.51.100.55" in sync_status.active_ips
    assert "203.0.113.99" not in sync_status.active_ips

    # 3. Unban permanent rule cleanly
    res3 = execute_firewall_cli(
        "iptables -D INPUT -s 198.51.100.55 -j DROP",
        runtime_dir=tmp_path,
        apply_live=False,
        clock=lambda: later,
    )
    assert res3["ok"] is True
    assert res3["action"] == "unban"
    assert ManualFirewallPolicyStore(tmp_path / "manual_firewall_policy.json").load_rules() == []
