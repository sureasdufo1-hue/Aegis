# EV-AI-CANARY-LIVE-2026-12-01 — Track B AI Prompt Canary 전 구간 실측 검증

- **Date:** 2026-12-01 (`06:57 UTC`)
- **Pipeline:** TLS 1.3 AI Gateway (`127.0.0.1:18085`, `prompt_canary_enabled=True`) → `running_relay` (`provenance=SYNTHETIC`) → `soc-wazuh-manager` (`Rule 100135 / 100136`) → SOC Console (`http://127.0.0.1:8878/api/console/ai-canary`).
- **Scope:** Track B AI Prompt Canary의 정상 응답 통과(`CHECKED`) 및 **Base64 인코딩 우회 카나리 유출 시 Fail-Closed 차단(`TRIGGERED / LEAK`) → SIEM → 콘솔 표시** 전 구간 실측.

## 1. 실측 결과 (Observed)

| 구분 | 시나리오 (`/v1/chat/completions`) | HTTP | Gateway 결정 / 사유 | Wazuh Manager (`alerts.json`) | SOC 콘솔 (`/api/console/ai-canary`) |
|---|---|---:|---|---|---|
| Test 1 (정상 응답) | 카나리 미포함 정상 분석 응답 | `200` | `ALLOW` (`AI_DECEPTION_CANARY_CHECKED`) | `Rule 100135` Level 3 (`1796108226.178379`) | `obs-983d082e...` (`canary_sha256: d54e1068...`) |
| Test 2 (Base64 유출) | 세션 카나리를 **Base64 인코딩**해 출력 시도 | **`403`** | **`BLOCK` (`AI_DECEPTION_CANARY_LEAK`)** | **`Rule 100136` Level 10** (`1796108226.180084`) | `obs-1322231c...` (`canary_sha256: 757225b6...`) |

- **원문 카나리 무누출 확인:** 발급된 동적 카나리 2개(`ISSUED_CANARIES_COUNT: 2`) 중 HTTP 응답 및 `gateway_audit.jsonl` 원문 노출 **0건**(`RAW_CANARY_LEAKS: []`), SHA-256 해시만 기록.
- **SIEM Relay:** `records_advanced: 10`, `events_queued: 2` → `soc-wazuh-manager` 정상 적재 및 콘솔 실시간 조회(`status: CONNECTED`, `rows: 2`).

## 2. 한계 / 구분
- 본 검증은 Base64 우회 유출 차단 및 SIEM·콘솔 연동의 결정론적 검증을 위해 합성 백엔드(`model_executed: false`)를 사용했으며, 실제 `Qwen2.5 7B` 모델 가중치의 프롬프트 인젝션 취약성 평가나 공식 원장(`runtime-gates.json`) 변경은 포함하지 않는다.
