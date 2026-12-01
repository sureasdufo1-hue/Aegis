# ADR-CANDIDATE-026 — 저비용 사이버 기만(Gingerbread / Honey-Token) 및 AI Prompt Canary 도입 설계

- **Date:** 2026-11-30 (Asia/Seoul)
- **Status:** **ACCEPTED — Option A / 경로 1 / v3.0 구현 예정**
- **Decision Date:** 2026-11-30 (Asia/Seoul), 사용자 직접 선택
- **Implementation:** 미착수. 설계 채택은 구현·배포·검증 완료를 뜻하지 않는다.
- **Author:** Antigravity (SOC Architecture & Detection Engineering)
- **Scope:** Track A (네트워크/웹 Gingerbread 미끼 및 Honey-Token 조기경보) + Track B (AI Gateway Prompt Canary 및 유출 Fail-Closed 차단)
- **Related Documents:**
  - Detailed LLD: [`docs/03-design/DECEPTION_HONEYTOKEN_AI_CANARY_LLD.md`](../03-design/DECEPTION_HONEYTOKEN_AI_CANARY_LLD.md)
  - Platform Baseline: [`docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md`](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)
  - AI Security Baseline: `analyzer/ai/dispatch_security.py`, `analyzer/ai/sensitive_inspection.py`

---

## 1. 배경 및 문제 정의 (Context)

현재 Aegis SOC Lab은 수동(Passive) 네트워크 탐지(Suricata 8.0.6 + Snort 3.12.2.0), SIEM 상관분석(Wazuh 4.14.7 + ELK 8.19.20), 그리고 방어적 AI 가드레일(입력 프롬프트 인젝션 정규식 차단, PII/Secret 20종 마스킹·차단, Dual-Control HITL 승인)까지 구현되어 있다.

그러나 **"사전예방 및 능동 기만(Proactive Deception)"** 및 **"AI 위협 대응(Security for AI)"** 관점에서 다음 두 가지 공백이 확인되었다(코드베이스 전수 검색 결과 `honeypot|decoy|canary|gingerbread|deception` 구현 0건):

1. **초기 정찰·내부 탐색 단계의 저오탐 조기경보(High-Fidelity Early Warning) 부재**
   - 일반 스캔·웹 취약점 룰은 정상 운영 트래픽과 겹쳐 오탐(FP) 튜닝 부담이 존재한다.
   - 공격자가 실제 취약점을 악용하기 전에 **정상 사용자는 절대 접근하지 않는 미끼 경로(Gingerbread)나 가짜 자격증명(Honey-Token)**을 건드리는 순간, 사실상 0% 오탐으로 침해 의도를 조기 포착하는 기만 계층이 없다.
2. **AI 시스템 프롬프트 탈취 및 간접 프롬프트 인젝션(Indirect Prompt Injection)에 대한 능동 함정(Canary) 부재**
   - 현재 `dispatch_security.py`는 알려진 패턴 기반 입력 차단(`PROMPT_DIRECT_OVERRIDE`, `PROMPT_EXTRACTION` 등)에 의존한다.
   - 패턴을 우회(난독화·다국어·간접 문서 삽입)하여 LLM이 시스템 지시나 내부 컨텍스트를 출력할 때, 이를 결정론적으로 감지·차단하고 보안 이벤트로 승격하는 **AI Prompt Canary(카나리 토큰)** 메커니즘이 없다.

---

## 2. 아키텍처 대안 비교 (Decision Options)

| 안 | 구성 방식 | 장점 | 한계 / 리스크 | 판정 |
|---|---|---|---|---|
| **Option A (권고)** | **기존 4VM 내 저비용 Gingerbread/Honey-Token + `analyzer/ai/` AI Prompt Canary** | - 추가 VM 불필요(ADR-013 4VM 고정 토폴로지 유지)<br>- 호스트 메모리·CPU 오버헤드 극소화<br>- Passive IDS(`soc-sensor`) + HITL 승인(`PROPOSAL_ONLY`) 원칙 100% 준수<br>- 오탐률 ≈ 0%의 고신뢰 조기경보 확보 | - 고상호작용(High-Interaction) 풀 셸 허니팟(Cowrie 등) 대비 공격자 장기 체류 유도 기능은 제한적 | **권고 (Recommended)** |
| **Option B** | 5번째 전용 허니팟 VM(`soc-honeypot`, T-Pot/Cowrie 등) 신설 | - 공격자 셸 세션·바이너리 수집 등 고상호작용 기만 가능 | - 기존 설계 참고 4VM 고정 베이스라인 위반<br>- 호스트 RAM/CPU 자원 한계 및 네트워크 존 재설계 필요<br>- P0/P1 미완료 게이트(`ANALYSIS`, `TUNE`, `E2E`, `PORTFOLIO`) 일정 지연 | **기각 (Rejected)** |
| **Option C** | 기만 트리거 시 게이트웨이 `nftables` 자동 차단(Inline IPS / Autonomous Block) | - 탐지 즉시 자동 격리 가능 | - 기존 설계 참고 Passive IDS-first 및 무인 자동 차단 금지 원칙 위반<br>- 스푸핑·오탐 시 자체 서비스 거부(Self-DoS) 위험 | **기각 (Rejected)** |

---

## 3. 결정 사항 (Accepted Decision — Option A)

사용자는 다음 두 트랙의 **비침습적(Non-Invasive) 기만 계층**을 채택했다. 구현은 경로 1에 따라 v2.0 릴리스 확정 후 v3.0에서 진행한다.

### 3.1 Track A — Network / Web Gingerbread & Honey-Token (기존 `soc-victim` + `soc-sensor`)
- **미끼 배치 위치:** 기존 `soc-victim` (`10.77.30.20`) 웹 서비스 내 정상 링크에서 완전히 고립된 합성(Synthetic) 경로 및 정적 더미 응답(실제 인증/DB/파일시스템과 무관).
- **합성 Honey-Token 규격:** 실제 시크릿·운영 키와 절대 겹치지 않는 전용 접두사 `AEGIS_HONEY_TOK_...` 사용(기존 설계 참고 시크릿 정책 준수).
- **탐지 파이프라인:**
  - Suricata 8.0.6 커스텀 룰 `SID 9031001–9031010` (기존 설계 참고 Lab 할당 대역 `9030000–9039999` 내 충돌 없음 검증 완료)
  - Snort 3.12.2.0 오프라인 PCAP 비교 룰 `SID 9131001–9131010` (기존 설계 참고 `9100000–9199999` 내 충돌 없음 검증 완료)
  - Wazuh 4.14.7 로컬 상관 룰 `100140–100149` (기존 `100100–100130`과 충돌 없음 검증 완료)
- **대응 경계:** 기만 경보 발생 시 SOC 콘솔 조사 대기열 최상단(`CRITICAL / DECEPTION_TRIPPED`) 승격 + **격리 제안서(`PROPOSAL_ONLY`) 자동 초안 생성**까지만 자동화하며, 실제 방화벽/호스트 차단은 반드시 기존 **HITL / Dual-Control 승인**을 거친다.

### 3.2 Track B — AI Prompt Canary & Deception Context (`analyzer/ai/`)
- **카나리 주입:** AI Gateway 요청 조립 단계에서 세션별/요청별 합성 카나리 토큰(`AEGIS_AI_CANARY_<16hex>`)을 시스템 지시문 또는 비공개 컨텍스트 경계에 비침습적으로 삽입한다.
- **출력 검사 및 Fail-Closed 차단:** `analyzer/ai/dispatch_security.py` 출력 검사 경로에서 모델 응답 내 카나리 토큰(원문, Base64/URL/Hex/NFKC 변형 포함) 재등장 여부를 결정론적으로 검사한다.
- **위반 시 동작:**
  1. 응답을 **Fail-Closed 즉시 차단** (`SecurityInspectionRejected`, `reason_codes=["AI_DECEPTION_CANARY_LEAK"]`) — 원본 유출 텍스트는 사용자에게 반환하지 않으며 평문 저장도 금지한다.
  2. 구조화된 보안 텔레메트리(`AI_DECEPTION_CANARY_TRIGGERED`, SHA-256 해시·세션 메타데이터만 포함)를 로컬 감사 로그 및 SOC 콘솔에 기록한다.
  3. AI 어시스턴트 응답 실패 시에도 수동 SOC 조사 워크플로우는 정상 유지된다.

---

## 4. 불변량 보존 (Invariants Preserved)

이 제안은 다음 기존 승인 베이스라인을 **단 하나도 변경하지 않는다**:

- **VMware Workstation Pro 4VM 고정 토폴로지** (`soc-attacker`, `soc-gateway`, `soc-victim`, `soc-sensor`) 유지
- **3개 네트워크 존 및 고정 IP** (`10.77.10.0/24`, `10.77.20.0/24`, `10.77.30.0/24`), `soc-sensor` 모니터 NIC **NO L3 IP** 유지
- **핀 버전 고정:** Suricata `8.0.6`, Snort `3.12.2.0` (`libDAQ 3.0.27`), Wazuh `4.14.7`, Elastic/Kibana `8.19.20`, Ollama `0.33.3` (`Qwen2.5 7B Q4_K_M`), MITRE ATT&CK `19.2`
- **Passive IDS-first & Default Deny 방화벽:** 자동 차단(Inline IPS) 미도입, `soc-gateway` `nftables` 완화 없음
- **시크릿 정책:** 실제 자격증명·키·개인정보 미사용, 100% 합성(Synthetic) 더미 토큰만 사용
- **게이트 원장 무결성:** 기존 `evidence/runtime-gates.json`의 공식 판정(`10 PASS / 4 BLOCKED`)을 변경하거나 우회하지 않음

---

## 5. 구현 시점 결정 — 경로 1

사용자는 **경로 1(순차 진행)**을 선택했다. 이는 현재 사용자 요청에 따른 일정 결정이며, 삭제된 과거 AGENTS.md의 단계 차단 조항을 재도입하는 것이 아니다.

1. v2.0의 남은 `GATE-ANALYSIS-01`, `GATE-TUNE-01`, `GATE-E2E-01`, `GATE-PORTFOLIO-01`을 실제 결과로 마감한다.
2. v2.0 릴리스의 범위·결과를 확정한다.
3. v3.0에서 Track A와 Track B를 구현·검증한다. Track B의 선행 코드 작성·배포도 이번 선택에는 포함하지 않는다.

2026-11-30 결정 기록 시 `evidence/runtime-gates.json`의 위 4개 상태는 모두 `BLOCKED`다. 이번 설계 승인으로 원장이나 과거 판정을 변경하지 않았다.

---

## 6. 원복 전략 (Rollback)

- **Track A 원복:** `soc-victim` 미끼 경로 정적 라우트 제거, Suricata `9031-deception-gingerbread.rules` 및 Wazuh `100140–100149` 룰 비활성화 후 `suricata -T` 및 서비스 재로드.
- **Track B 원복:** `analyzer/ai/deception_canary.py` 훅 비활성화 플래그(`AEGIS_AI_CANARY_ENABLED=false`) 또는 모듈 제거; 기존 `dispatch_security.py` 및 `sensitive_inspection.py` 테스트 스위트 100% 회귀 통과 확인.

---

## 7. 사용자 결정 기록

| 항목 | 결정 | 적용 범위 |
|---|---|---|
| 설계 대안 | **Option A 승인** | 기존 4VM의 Track A(Gingerbread/Honey-Token) + Track B(AI Prompt Canary) |
| 구현 시점 | **경로 1 선택** | 남은 4개 게이트 마감 → v2.0 릴리스 확정 → v3.0 구현 |
| Track A 응답 방식 | **미정** | 200 OK 합성 더미 토큰 반환 / 403·404 URI 접근 탐지 중 아직 선택하지 않음 |

사용자의 “옵션1”은 첫 결정 항목의 Option A 채택으로 기록한다. 이를 Track A의 200 OK 응답 선택으로 확장 해석하지 않는다. 응답 방식은 v3.0 Track A 상세화 때 정하며, 현재 v2.0 작업은 이 선택을 기다리지 않는다.

설계에 제시된 오탐률·카나리 탐지율·상관 판정은 구현 전 가설 또는 목표다. 이번 승인이 오탐 0%, 모든 변형 탐지, 침해 확정이나 실측 PASS를 입증하지 않는다. 룰 대역도 실제 추가 시점의 소스와 대조한다.
