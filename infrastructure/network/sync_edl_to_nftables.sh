#!/usr/bin/env bash
# ==============================================================================
# soc-gateway Pull-Side EDL -> nftables Atomic Sync Script
# Install on soc-gateway (10.77.10.1) via cron or systemd timer every 1 minute:
#   * * * * * /usr/local/sbin/sync_edl_to_nftables.sh
# Pulls live EDL from Windows SOC Console (10.77.10.10:8878), filters protected
# management/DNS ranges, validates with `nft -c -f`, and atomically loads
# isolated `table inet aegis_edl` without modifying `table inet filter`.
# ==============================================================================
set -euo pipefail

EDL_URL="${AEGIS_EDL_URL:-http://10.77.10.10:8878/api/console/deception-feed.txt}"
TMP_EDL="$(mktemp /tmp/aegis-edl.XXXXXX)"
TMP_NFT="$(mktemp /tmp/aegis-edl-nft.XXXXXX)"
trap 'rm -f "$TMP_EDL" "$TMP_NFT"' EXIT

curl -fsS --max-time 5 "$EDL_URL" -o "$TMP_EDL"

# Extract valid IPv4 addresses and strictly exclude protected SOC/MGMT/loopback/DNS IPs
V4_LIST="$(
  grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' "$TMP_EDL" \
  | grep -Ev '^(10\.77\.10\.|127\.|172\.24\.|192\.168\.111\.(1|140)$|8\.8\.8\.8$|1\.1\.1\.1$)' \
  | sort -u \
  | paste -sd ',' - \
  || true
)"

{
  echo "#!/usr/sbin/nft -f"
  echo "table inet aegis_edl"
  echo "flush table inet aegis_edl"
  echo "table inet aegis_edl {"
  echo "    set blocked_v4 {"
  echo "        type ipv4_addr"
  echo "        flags interval"
  echo "        auto-merge"
  if [[ -n "$V4_LIST" ]]; then
    echo "        elements = { ${V4_LIST} }"
  fi
  echo "    }"
  echo "    chain input {"
  echo "        type filter hook input priority -10; policy accept;"
  echo '        ip saddr @blocked_v4 log prefix "AEGIS-EDL-IN-DROP: " counter drop'
  echo "    }"
  echo "    chain forward {"
  echo "        type filter hook forward priority -10; policy accept;"
  echo '        ip saddr @blocked_v4 log prefix "AEGIS-EDL-FWD-IN-DROP: " counter drop'
  echo '        ip daddr @blocked_v4 log prefix "AEGIS-EDL-FWD-OUT-DROP: " counter drop'
  echo "    }"
  echo "}"
} > "$TMP_NFT"

/usr/sbin/nft -c -f "$TMP_NFT"
/usr/sbin/nft -f "$TMP_NFT"
logger -t aegis-edl-sync "Synced EDL to table inet aegis_edl (elements: ${V4_LIST:-none})"
