#!/usr/bin/env bash
# Lockdown firewall for an isolated Cloud Honeypot VPS (Ubuntu/Debian UFW).
# Usage: sudo ADMIN_IP="<your-static-ip>" ADMIN_SSH_PORT="22222" bash ufw_honeypot_lockdown.sh
set -euo pipefail

ADMIN_IP="${ADMIN_IP:?Set ADMIN_IP to your operator IP (e.g. 203.0.113.10)}"
ADMIN_SSH_PORT="${ADMIN_SSH_PORT:-22222}"

ufw --force reset
ufw default deny incoming
ufw default deny outgoing

# Allow operator SSH management only from explicit ADMIN_IP
ufw allow from "${ADMIN_IP}" to any port "${ADMIN_SSH_PORT}" proto tcp

# Allow public inbound honeypot traps only
ufw allow 2222/tcp comment "Cowrie SSH Honeypot"
ufw allow 2223/tcp comment "Cowrie Telnet Honeypot"
ufw allow 80/tcp comment "Gingerbread Web Decoy"

# Minimal outbound DNS/HTTPS for initial OS/image updates (disable after setup if desired)
ufw allow out 53/udp comment "DNS"
ufw allow out 443/tcp comment "HTTPS package/image pull"

ufw --force enable
ufw status verbose
