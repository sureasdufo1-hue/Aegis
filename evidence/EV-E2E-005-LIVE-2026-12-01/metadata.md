# EV-E2E-005-LIVE-2026-12-01 — TLS 1.3 AI Gateway HITL Dual-Control 승인·Nonce 1회·Replay 차단 실측

- **Date:** 2026-12-01 (Asia/Seoul)
- **Component:** `scripts/run_ai_gateway.py` (`127.0.0.1:18083`, `TLSv1.3`, `execution_mode: DRY_RUN`, `--siem-config` 활성, `--stop-file` 정상 종료) + `soc-wazuh-manager`
- **Scope:** `TC-E2E-005` 핵심 보안 경계(티켓 생성, 자가 승인 차단, 변조 서명 차단, 제3자 승인 + Nonce 1회 소비, Replay 차단, 평문 Nonce/JWT 미저장, SIEM 전달) 실측.

## 1. 실측 결과 (Observed)

| 단계 | 시나리오 | HTTP 상태 | 결과 / 사유 코드 | 왕복 지연 |
|---|---|---:|---|---:|
| Step 1 | 티켓 생성 (`synthetic-requester`, `request`) | `200` | `ticket_id: 231a4c1c-519f-4bf9-9db8-b962e4554748`, `nonce` 64-hex 발급 | `98.65 ms` |
| Step 2 | 자가 승인 시도 (`synthetic-requester`, `review`) | `403` | `AUTHENTICATED_APPROVAL_DENIED` (Dual-Control 위반 차단) | `49.54 ms` |
| Step 3 | 서명 변조 시도 (`signature: "0"*64`) | `403` | `GATEWAY_HITL_SIGNATURE_DENIED` (HMAC 무결성 검증 차단) | `41.11 ms` |
| Step 4 | 별도 검토자 승인 (`synthetic-reviewer`, `review`) | `200` | `status: APPROVED`, `nonce_consumed: true`, `execution_mode: DRY_RUN`, `real_actions_executed: 0`, `automatic_actions_enabled: false` | `420.74 ms` |
| Step 5 | 동일 서명·Nonce 재전송 (Replay) | `409` | `AUTHENTICATED_APPROVAL_ALREADY_REVIEWED` (Replay 차단) | `108.65 ms` |

- **시크릿/Nonce 평문 미저장 확인:** `approval_store.json` 및 `gateway_audit.jsonl` 내 원문 `nonce`·JWT 0건(`SECRET_PERSISTENCE_LEAKS: []`).
- **SIEM 전달:** `running_relay` 커서 `consumed: 15` → `soc-wazuh-manager` 큐 정상 전송.
- **정상 종료:** `GATEWAY_EXIT_CODE: 0`, 포트 `18083` 리스너 `0` 확인.

## 2. 한계 / 미확인
- `execution_mode: DRY_RUN` (`real_actions_executed: 0`) 범위의 인증·승인·감사 실측이며, 실제 `soc-gateway` `nftables` 3600초 TTL 반영·복귀 실행 및 공식 원장(`runtime-gates.json` `10 PASS / 4 BLOCKED`) 변경은 포함하지 않는다.
