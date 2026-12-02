#!/usr/bin/env python3
"""Encrypted SSH Reverse Tunnel connecting Azure Highpass Wazuh Agent to local Wazuh Manager.

Exposes local Wazuh Manager ports (1514/TCP agent comms, 1515/TCP enrollment) ONLY
on `127.0.0.1` inside `vm-highpass-prod` (`20.222.125.133`), requiring zero public
NSG ports, zero home router port forwarding, and zero third-party VPN accounts.
"""
from __future__ import annotations

import argparse
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

_SSH_TARGET_RE = re.compile(r"^[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+\Z")


def check_local_manager_reachable(host: str = "127.0.0.1", port: int = 1514, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def build_tunnel_command(
    *,
    ssh_target: str,
    ssh_port: int = 22222,
    ssh_key: Path | None = None,
    local_host: str = "127.0.0.1",
    agent_port: int = 1514,
    enroll_port: int = 1515,
) -> list[str]:
    if _SSH_TARGET_RE.fullmatch(ssh_target) is None:
        raise ValueError("INVALID_SSH_TARGET")
    if not 1 <= int(ssh_port) <= 65535:
        raise ValueError("INVALID_SSH_PORT")

    cmd = ["ssh", "-N", "-p", str(int(ssh_port))]
    if ssh_key is not None:
        key_path = Path(ssh_key)
        if key_path.is_symlink() or not key_path.is_file():
            raise ValueError("INVALID_SSH_KEY")
        cmd.extend(["-i", str(key_path)])
    cmd.extend([
        "-o", "BatchMode=yes",
        "-o", "ExitOnForwardFailure=yes",
        "-o", "ServerAliveInterval=30",
        "-o", "ServerAliveCountMax=3",
        "-R", f"127.0.0.1:{int(agent_port)}:{local_host}:{int(agent_port)}",
        "-R", f"127.0.0.1:{int(enroll_port)}:{local_host}:{int(enroll_port)}",
        ssh_target,
    ])
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-target", default="hpadmin@20.222.125.133")
    parser.add_argument("--ssh-port", type=int, default=22222)
    parser.add_argument("--ssh-key", type=Path, default=Path("runtime/highpass-prod/highpass_prod_rsa"))
    parser.add_argument("--local-host", default="127.0.0.1")
    parser.add_argument("--agent-port", type=int, default=1514)
    parser.add_argument("--enroll-port", type=int, default=1515)
    parser.add_argument("--check-only", action="store_true")
    args = parser.parse_args(argv)

    if not check_local_manager_reachable(args.local_host, args.agent_port):
        print(
            f"[ERROR] Local Wazuh Manager not reachable at {args.local_host}:{args.agent_port}. "
            "Start Docker Desktop and Wazuh Manager first.",
            file=sys.stderr,
        )
        return 2

    cmd = build_tunnel_command(
        ssh_target=args.ssh_target,
        ssh_port=args.ssh_port,
        ssh_key=args.ssh_key,
        local_host=args.local_host,
        agent_port=args.agent_port,
        enroll_port=args.enroll_port,
    )
    if args.check_only:
        print("WAZUH_TUNNEL_READY:", " ".join(cmd))
        return 0

    while True:
        print(f"[INFO] Opening encrypted Wazuh reverse tunnel -> {args.ssh_target} (1514/1515)", flush=True)
        res = subprocess.run(cmd, stdin=subprocess.DEVNULL, shell=False, check=False)
        print(f"[WARN] Tunnel exited with code {res.returncode}; reconnecting in 5s...", flush=True)
        time.sleep(5)


if __name__ == "__main__":
    raise SystemExit(main())
