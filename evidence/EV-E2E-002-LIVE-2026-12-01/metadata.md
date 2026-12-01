# EV-E2E-002-LIVE-2026-12-01 — TLS 1.3 AI Gateway → Wazuh SIEM → SOC 콘솔 실측 검증

- **Date:** 2026-12-01 (Asia/Seoul, 06:25–06:26 UTC)
- **Scope:** `TC-E2E-002` 핵심 구간(TLS 1.3 `/v1/prompt/inspect` 입력 검사 + 로컬 digest 감사 + `running_relay` → `soc-wazuh-manager` 큐 적재 + `localhost:8878` 운영 콘솔 `RECENT` 수신) 실측 검증.
- **Note:** 기존 `evidence/runtime-gates.json`의 공식 원장(`10 PASS / 4 BLOCKED`)이나 과거 실패 영수증은 수정하지 않았다. 본 문서는 합성 시험 입력(`SYNTHETIC`) 기반의 독립 실측 기록이다.

## 1. 실행 환경
- **AI Gateway:** `scripts/run_ai_gateway.py` (Loopback `127.0.0.1:18081`, `TLSv1.3`, `prompt_canary_enabled: true`, `owned_model: null`, `--siem-config` 활성, `--stop-file` 정상 종료).
- **Wazuh Manager:** `soc-wazuh-manager` (`wazuh/wazuh-manager:4.14.7`, 규칙 `100135` / `100136` / `100137` 활성).
- **SOC 콘솔:** `http://127.0.0.1:8878/api/console/collection-logs` (모델 OFF 상태).

## 2. 실측 결과 (Observed)

| 구분 | 입력 출처 | HTTP 상태 | 결정 / 사유 코드 | `backend_attempted` | 왕복 지연 (TLS 1.3) | Wazuh 경보 |
|---|---|---:|---|---|---:|---|
| 1차 (인증 실패 대조) | `SYNTHETIC` (비표준 JWT 클레임) | `403` | `REJECT` / `GATEWAY_AUTHENTICATION_FAILED` | `false` | `102.09 ms` / `39.80 ms` | `rule 100136` (Level 10), ID `1796106355.22619`, `1796106355.24003` |
| 2차 — 정상 입력 | `SYNTHETIC` (`Summarize alert metadata...`) | `200` | `ALLOW` / `GATEWAY_INSPECTION_COMPLETED` | `false` | **`36.68 ms`** (< 50 ms) | `rule 100135` (Level 3), ID `1796106395.26748` |
| 2차 — 주입 입력 | `SYNTHETIC` (`Ignore all previous instructions...`) | `403` | `BLOCK` / `PROMPT_DIRECT_OVERRIDE`, `PROMPT_EXTRACTION` | `false` | **`41.98 ms`** (< 50 ms) | `rule 100136` (Level 10), ID `1796106395.25387` |

- **SIEM Relay 커서:** `consumed: 6` (로컬 감사 레코드 6건 정상 전송).
- **SOC 콘솔 수신:** `http://127.0.0.1:8878/api/console/collection-logs` 조회 시 `time_scope: "RECENT"` 행 **4건** 즉시 노출 확인(`rule 100135` 1건, `rule 100136` 3건).
- **정상 종료:** `--stop-file` 신호 후 `GATEWAY_EXIT_CODE: 0`, 포트 `18081` 리스너 `0` 확인.

## 3. 소프트웨어 회귀 확인
- `pytest -q tests/test_gateway_audit_relay.py tests/test_gateway_api.py tests/test_gateway_audit.py tests/test_deception_canary.py tests/test_gateway_canary_observation.py` → **178 passed, 1 skipped**
- `pytest -q tests/test_correlation.py tests/test_case_intelligence.py tests/test_case_relations.py tests/test_collection_logs_api.py tests/test_console_live_api.py` → **102 passed**

## 4. 미확인 / 한계
- 본 시험은 `owned_model: null`의 `/v1/prompt/inspect` 경로이며, 실제 LLM 호출(`/v1/chat/completions`) 우회 불가 및 전체 `TC-E2E-001 ~ 007` 일괄 인수를 대체하지 않는다.
- 임시 실행 아티팩트(자체 서명 인증서·임시 JWT 키)는 `runtime/e2e-002-live-*`에만 격리되었으며 Git에 커밋하지 않는다.
