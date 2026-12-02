# Red/Blue Live Defense Rehearsal & Verification Report (2026-12-02)

## 1. Rehearsal Scope & Live Infrastructure

| Asset | Role | Endpoint / IP | Verification Status |
|---|---|---|---|
| **`prod-highpass-01`** | Primary Production Web (Full-Stack) | `https://aegis-highpass-soc.japaneast.cloudapp.azure.com` (`20.222.125.133`) | **UP (`HTTP 200`, DB `UP`, 7/7 Healthy, `TLS D-89`)** |
| **`vm-aegis-honeypot`** | Isolated Deception Sensor (Outbound DENY) | `20.78.202.196` (Azure `japaneast`) | **LIVE (Cowrie SSH + Web/MCP/Ollama Decoys)** |
| **`soc-wazuh-manager`** | Local SIEM & Correlation Engine | `10.77.10.10:1514-1515` (Encrypted SSH Reverse Tunnel) | **ACTIVE (`ID 003 prod-highpass-01 Active`)** |
| **Aegis SOC Console** | 4-Pillar Unified Operations Dashboard | `http://127.0.0.1:8878/` | **LIVE (`#overview`, `#alerts`, `#collection`, `#assets`, `#deception`, `#work`, `#investigation`, `#evidence`, `#sec-for-ai`)** |

---

## 2. Stage 1 — L7 Web Attack Detection (Highpass Production → Wazuh SIEM)

Controlled synthetic probes were sent over the public internet to `https://aegis-highpass-soc.japaneast.cloudapp.azure.com` and ingested by `prod-highpass-01` → encrypted SSH reverse tunnel → `soc-wazuh-manager` (`/var/ossec/logs/alerts/alerts.json`):

| UTC Timestamp | Probe URI | HTTP Status | Wazuh Rule | Severity | MITRE ATT&CK | Result |
|---|---|---|---|---|---|---|
| `2026-12-02T05:26:56.103Z` | `/.env` | `404` | **Rule `100161`** | Level 8 (HIGH) | `T1595.003` | **DETECTED** |
| `2026-12-02T05:26:58.059Z` | `/wp-login.php` | `404` | **Rule `100161`** | Level 8 (HIGH) | `T1595.003` | **DETECTED** |
| `2026-12-02T05:27:04.060Z` | `/%2e%2e/etc/passwd` | `404` | **Rule `100162`** | Level 12 (CRITICAL) | `T1190` | **DETECTED** |

---

## 3. Stage 2 — Kernel Firewall EDL Packet Drop Proof (`table inet aegis_edl`)

- **Autonomous Honeypot → Highpass EDL Sync:** At rehearsal time, **8 real internet attackers** caught on Azure Honeypot (`20.78.202.196`) were automatically promoted and applied to `vm-highpass-prod`'s isolated kernel table `table inet aegis_edl`:
  - `35.206.141.5`, `35.210.141.155`, `80.94.92.179`, `85.155.14.61`, `92.118.39.77`, `129.126.204.123`, `195.178.110.227`, `216.180.246.202`
- **Safe Controlled Kernel Drop Test (Zero Operator Lockout):**
  - Ephemerally inserted `127.0.0.99` into `set blocked_v4`, executed `curl --interface 127.0.0.99 --max-time 2 http://127.0.0.1:80/`, confirmed immediate kernel drop (`curl: (28) Connection timed out`), verified `nft list table inet aegis_edl`, and immediately removed `127.0.0.99`.
  - **Measured Kernel Counter:** `ip saddr @blocked_v4 log prefix "AEGIS-EDL-IN-DROP: " counter packets 2 bytes 120 drop`
  - **Measured Console API (`GET /api/console/highpass-prod`):** `HIGHPASS_EDL_BLOCKED=8`, `DROP_PKTS=2`.

---

## 4. Stage 3 — Host Security Hardening Verification (Wazuh SCA)

Applied [cis_ubuntu24_highpass.sh](file:///C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/infrastructure/hardening/cis_ubuntu24_highpass.sh) without service interruption (`HTTP 200 UP` throughout):

| Metric | Before | After | Delta |
|---|---|---|---|
| **CIS Ubuntu 24.04 Score** | `50%` | **`75%`** | **`+25%p`** |
| **Passed Checks** | `120` | **`204`** | **`+84`** |
| **Failed Checks** | `117` | **`67`** | **`-50`** |
| **Invalid Checks** | `42` | **`8`** | `-34` |

---

## 5. Follow-Up Observation

- On Ubuntu 24.04 (`journald` default), kernel `AEGIS-EDL-IN-DROP:` messages are written to `journald` rather than `/var/log/kern.log`; `nftables` packet/byte counters are directly ingested into the SOC Dashboard (`DROP_PKTS=2`). Adding `<log_format>journald</log_format>` in Wazuh Agent `ossec.conf` can forward kernel drop lines directly to Wazuh Rule `100165` as well.
