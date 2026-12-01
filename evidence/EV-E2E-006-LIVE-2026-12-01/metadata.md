# EV-E2E-006-LIVE-2026-12-01 — AI/Gateway 비가용 구간 SOC 콘솔·Wazuh·ELK 무중단 실측

- **Date:** 2026-12-01 (`06:39:31Z ~ 06:39:45Z`, 13.6초 연속 관측창)
- **Scope:** `TC-E2E-006` (AI Gateway 및 Ollama 모델이 완전히 중지·비가용 상태인 구간에서 핵심 SOC 관제 콘솔, Wazuh 수집 에이전트, ELK 8.19.20 파이프라인의 무중단 가용성 확인).

## 1. 실측 결과 (Observed)

- **AI/Gateway 장애(비가용) 조건 확인:**
  - `127.0.0.1:18084` (AI Gateway): **CLOSED (비가용)**
  - `127.0.0.1:11434` (Ollama LLM): **CLOSED (비가용)**
  - `GET /api/ai/health` → `HTTP 200` (`183.82 ms`, 500 크래시 없이 명시적 비활성 상태 반환)
- **SOC 콘솔(`http://127.0.0.1:8878`) 연속 가용성 프로브:**
  - 대상 4개 엔드포인트(`/api/health`, `/api/console/collection-logs`, `/api/console/overview`, `/api/console/ai-canary`) × 10회 = **총 40회 요청**
  - 결과: **`40 / 40 HTTP 200 OK` (오류 0건, 가용률 100%)**, 평균 `181.53 ms`, 최대 `505.65 ms`
  - 수집 상태: 전 구간 `AVAILABLE`, 활성 에이전트 `000:soc-wazuh-manager`, `001:soc-sensor`, `002:soc-victim` 유지
- **핵심 컨테이너 상태 (6종 전수 가동):**
  - `soc-elasticsearch-81920` (healthy), `soc-logstash-81920`, `soc-kibana-81920` (Up 6 hours)
  - `soc-wazuh-manager` (Up 2 days), `soc-wazuh-indexer`, `soc-wazuh-dashboard` (Up 3 days)

## 2. 한계 / 미확인
- 본 실측은 AI/Gateway 비가용 구간의 콘솔·에이전트·컨테이너 가용성 확인이며, 같은 구간에 외부 대량 공격 트래픽을 동시 투입해 패킷 손실률 분모를 산출하는 부하 시험 및 공식 원장(`runtime-gates.json` `10 PASS / 4 BLOCKED`) 변경은 포함하지 않는다.
