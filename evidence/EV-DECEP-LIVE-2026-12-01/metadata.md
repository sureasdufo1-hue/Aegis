# EV-DECEP-LIVE-2026-12-01 — Track A Gingerbread / Honey-Token 실네트워크 End-to-End 검증

- **Date:** 2026-12-01 (`06:47–06:49 UTC`)
- **Topology:** `soc-attacker` (`10.77.20.20`) → `soc-gateway` (`10.77.10.1 / 20.1 / 30.1`) → `soc-victim` (`10.77.30.20:80`) ⇢ `soc-sensor` (`10.77.10.20`, Monitor NIC `ens38` **NO L3 IP**, Suricata `8.0.6`) → `soc-wazuh-manager` (`4.14.7`) → SOC Console (`127.0.0.1:8878`).
- **Scope:** Track A 사이버 기만(Gingerbread 미끼 3종 + 합성 Honey-Token 재사용 연쇄 상관)의 실제 4VM 네트워크 전 구간 실측 검증(`TC-DECEP-01 ~ 03`).

## 1. 배포 구성 (Zero Real Credentials / Passive IDS-Only)
- **`soc-victim` (`/var/www/lab`):** 격리 정적 미끼 3종 배치 (`/backup/.env.prod`, `/api/v1/internal-keys`, `/admin-console-old/login`), 합성 토큰 접두사 `AEGIS_HONEY_TOK_` 전용 사용.
- **`soc-sensor` (`/etc/suricata/rules/9031-deception-gingerbread.rules`):** Suricata 8.0.6 `SID 9031001–9031004` (`alert`-only) 배포 및 활성 확인.
- **`soc-wazuh-manager` (`/var/ossec/etc/rules/deception_rules.xml`):** Wazuh 4.14.7 `Rule 100140 / 100141 / 100142` 반영 및 `wazuh-control reload` 완료.

## 2. 실측 결과 (Observed End-to-End)

| Test ID | 시나리오 (`10.77.20.20` → `10.77.30.20`) | HTTP 응답 | Suricata 8.0.6 (`eve.json`) | Wazuh 4.14.7 (`alerts.json`) | SOC 콘솔 (`8878`) |
|---|---|---|---|---|---|
| `TC-DECEP-01` | 정상 페이지 `GET /` 15회 | `15 × 200 OK` | **오탐 0건** | **오탐 0건** | 정상 |
| `TC-DECEP-02A` | `GET /backup/.env.prod` | `200 OK` (`AEGIS_HONEY_TOK_ENV_8F3A19C2`) | `SID 9031001` (`06:49:28.955Z`) | `Rule 100140` Level 12 (`1796107769.132059`) | 수신 |
| `TC-DECEP-02B` | `GET /api/v1/internal-keys` | `200 OK` (`AEGIS_HONEY_TOK_JSON_9C2D55A0`) | `SID 9031002` (`06:49:29.110Z`) | `Rule 100140` Level 12 (`1796107769.142066`) | `RECENT` 표시 |
| `TC-DECEP-02C` | `GET /admin-console-old/login` | `200 OK` | `SID 9031003` (`06:49:29.132Z`) | `Rule 100140` Level 12 (`1796107769.145170`) | `RECENT` 표시 |
| `TC-DECEP-03A` | `Authorization: Bearer AEGIS_HONEY_TOK_...` (1회차) | `200 OK` | `SID 9031004` (`06:49:29.500Z`) | **`Rule 100141` Level 14** (`1796107769.151813`) | `RECENT` 표시 |
| `TC-DECEP-03B` | `Authorization: Bearer AEGIS_HONEY_TOK_...` (2회차, +1초) | `200 OK` | `SID 9031004` (`06:49:30.613Z`) | **`Rule 100142` Level 15** (`1796107771.162018`, 연쇄 침입 확정) | `RECENT` 표시 |

## 3. 확인 및 한계
- **자동 차단 0건:** Passive IDS + HITL 승인(`PROPOSAL_ONLY`) 경계를 100% 유지하였다.
- **미확인 항목:** `TC-DECEP-04` (Snort 3 오프라인 PCAP 교차 검증)는 `soc-sensor`에 `snort` CLI 경로 미설치로 이번 실행에 포함되지 않았으며, 정적 룰 검증(`validate_rules.py`, `test_deception_rules.py`)으로 1:1 패리티만 선확인했다. 공식 원장(`evidence/runtime-gates.json` `10 PASS / 4 BLOCKED`)은 수정하지 않았다.
