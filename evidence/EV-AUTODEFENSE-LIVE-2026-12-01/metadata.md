# EV-AUTODEFENSE-LIVE-2026-12-01 — 기만(Gingerbread) 기반 악성 IP 피드 & 조건부 TTL 자동 사전 방어 폐루프 실측

- **Date:** 2026-12-01 (`08:42–08:43 UTC`)
- **Components:** `analyzer/deception_containment.py`, `soc-attacker` (`10.77.20.20`), `soc-victim` (`10.77.30.20`), `soc-sensor` (Suricata `8.0.6`), `soc-wazuh-manager` (`4.14.7`), `soc-gateway` (`10.77.10.1`, isolated `table inet aegis_deception` with `flags timeout`).
- **Safety Invariant:** 기존 `soc_fw_gateway_20261124` 방화벽 테이블은 수정하지 않았으며, 오탐률 ≈ 0%인 기만 연쇄 경보(`Rule 100141/100142`)에 한해 보호 자산 화이트리스트(`10.77.10.0/24`, 게이트웨이 `.1`, Victim `10.77.30.20`, Loopback) 검증 후 커널 TTL 자동 차단·자동 해제만 수행. 일반 경보는 기존 HITL 2인 승인 경계를 유지한다.

## 1. 실측 폐루프 타임라인 (Observed Live)

| 단계 | 동작 및 관측 결과 |
|---|---|
| **Step 1 (격리 테이블 초기화)** | `soc-gateway`에 `table inet aegis_deception` (`priority filter - 20`, `set blocked_ips { flags timeout }`) 생성 (`rc=0`, 기존 테이블 무변경) |
| **Step 2 (정상 통신 대조)** | `soc-attacker` → `GET http://10.77.30.20/` → **`HTTP 200 OK`** (`curl_rc=0`) |
| **Step 3 (기만 함정 발동)** | `/backup/.env.prod` 접근 + `AEGIS_HONEY_TOK_ENV_8F3A19C2` 2회 재사용 → Wazuh **`Rule 100142` (Level 15, ID `1796114569.201086`, `src_ip: 10.77.20.20`)** |
| **Step 4 (자체 IP 피드 & 자동 격리)** | 보호 자산 검증 통과 → `runtime/deception_watchlist.json` 등재(`status: BLOCKED`) → `nft add element inet aegis_deception blocked_ips { 10.77.20.20 timeout 15s }` 실행 (`rc=0`) |
| **Step 5 (실시간 차단 확인)** | `soc-attacker` → `curl --connect-timeout 3 http://10.77.30.20/` → **차단/타임아웃 (`curl_rc=28`, `http_code=000`)**, `nftables` 드롭 카운터 **`packets 3 bytes 180 drop`** 확인 |
| **Step 6 (TTL 자동 복구 확인)** | 16초 경과 후 Linux 커널 `timeout` 자동 만료 → `soc-attacker` → `GET http://10.77.30.20/` → **`HTTP 200 OK`** 복귀, Watchlist 상태 **`EXPIRED`** 자동 전이 |

## 2. 단위 테스트 및 API
- `pytest -q tests/test_deception_containment.py` → **10 passed** (보호 자산 7종 차단 거부, 비기만 룰 자동 차단 제외, TTL 범위 검증, 만료 전이 확인).
- SOC 콘솔 읽기 API 추가: `GET /api/console/deception-watchlist` (`dashboard/app.py`).
