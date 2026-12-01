# EV-E2E-003-004-LIVE-2026-12-01 — TLS 1.3 AI Gateway PII/Secret 및 RAG ACL 실측 검증

- **Date:** 2026-12-01 (Asia/Seoul)
- **Component:** `scripts/run_ai_gateway.py` (`127.0.0.1:18082`, `TLSv1.3`, `--siem-config` 활성, `owned_model: null`, `--stop-file` 정상 종료) + `soc-wazuh-manager`
- **Scope:** `TC-E2E-003` (합성 PII 마스킹 / Secret 차단 / 감사 평문 무누출) 및 `TC-E2E-004` (역할·테넌트 기반 JWT → RAG ACL 사전 필터링) 실측.

## 1. 실측 결과 (Observed)

| 시험 항목 | 경로 / 역할 | HTTP 상태 | 결과 요약 | 왕복 지연 |
|---|---|---:|---|---:|
| `TC-E2E-003A` (PII 마스킹) | `/v1/prompt/inspect` (`tier1_analyst`) | `200` | `decision: MASK`, `issued_token_count: 2` (전화번호+이메일), `backend_attempted: false` | `111.75 ms` |
| `TC-E2E-003B` (Secret 차단) | `/v1/prompt/inspect` (`tier1_analyst`) | `403` | `GATEWAY_SECURITY_BLOCKED`, `reason_codes: ["DLP_SECRET_BLOCKED"]` (합성 AWS 키 형태 차단) | `171.90 ms` |
| `TC-E2E-004A` (공통 주제 조회) | `/v1/rag/search` (`tier1_analyst`, `tenant-a`) | `200` | `doc_ids: ["public-guide"]` (`admin-guide` / `other-tenant` **0건 누출**) | `91.10 ms` |
| `TC-E2E-004B` (비인가 역할 조회) | `/v1/rag/search` (`tier1_analyst`, `tenant-a`, `adminneedle`) | `200` | `doc_ids: []` (**0건 반환**, 사전 ACL 차단) | `59.51 ms` |
| `TC-E2E-004C` (인가 관리자 조회) | `/v1/rag/search` (`tier3_admin`, `tenant-a`, `adminneedle`) | `200` | `doc_ids: ["admin-guide"]` (`other-tenant` **0건 누출**) | `185.07 ms` |

- **감사 로그 평문 무누출 확인:** `AUDIT_RAW_LEAKS: []` (전화번호·이메일·합성 AWS 키 평문 0건 기록).
- **SIEM 전달:** `running_relay` 커서 `consumed: 18` → `soc-wazuh-manager` 큐 정상 전송.
- **정상 종료:** `GATEWAY_EXIT_CODE: 0`, 포트 `18082` 리스너 `0` 확인.

## 2. 한계 / 미확인
- `owned_model: null` 범위의 TLS Gateway 검사·RAG ACL·SIEM 전달 실측이며, 실제 LLM 호출 포함 왕복 복원 및 공식 원장(`runtime-gates.json` `10 PASS / 4 BLOCKED`) 변경은 포함하지 않는다.
