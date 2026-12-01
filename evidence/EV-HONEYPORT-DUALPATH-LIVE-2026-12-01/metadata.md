# EV-HONEYPORT-DUALPATH-LIVE-2026-12-01 — 비웹 TCP 3000 허니포트 & Fast-Path + Slow-Path 이중 아키텍처 실측

- **Date:** 2026-12-01 (`08:54 UTC`)
- **Components:** `analyzer/deception_pipeline.py`, `analyzer/deception_containment.py`, `soc-victim:3000` (`aegis_honeyport.py`), Suricata `SID 9031005`, Snort `SID 9131005`, Wazuh `Rule 100143` (Level 13), `soc-gateway` (`inet aegis_deception`), `GET /api/console/deception-briefings`.

## 1. 실측 결과 (Observed Live 4VM)

| 단계 | 결과 |
|---|---|
| **1. 비웹 허니포트 배치** | `soc-victim` (`10.77.30.20:3000`)에 무인증·무셸 초경량 가짜 SSH 배너 리스너 기동 (`LISTEN 0.0.0.0:3000`) |
| **2. 공격자 포트 탐침** | `soc-attacker` (`10.77.20.20`) TCP 3000 접속 → 배너 `SSH-2.0-OpenSSH_8.9p1-Aegis-HoneyPort` 수신 |
| **3. IDS · SIEM 탐지** | Suricata `SID 9031005` → Wazuh **`Rule 100143` (Level 13, ID `1796115285.225761`)** 발생 |
| **4. Fast-Path 자동 격리** | **`47.83 ms`** 만에 `soc-gateway` `nftables` TTL 15초 격리 완료 → 공격자 TCP 3000 재접속 즉시 차단(`rc=1`) |
| **5. Slow-Path 비동기 브리핑** | 백그라운드 워커가 `runtime/deception_briefings.json`에 `sp-1796115285.225761` 저장 (`MITRE T1046 / T1021.004`, `ai_mode: DETERMINISTIC_FALLBACK`, `slow_path_ms: 2092.759 ms`, Fast-Path 무영향 확인) |

## 2. 정적 · 단위 검증
- `python scripts/validate_rules.py`: Suricata 31 · Snort 21 · Wazuh 16 (**Errors: 0, Warnings: 0**).
- `pytest -q tests/test_deception_rules.py tests/test_deception_containment.py tests/test_console_shell.py tests/test_collection_logs_api.py` → **39 passed**.
