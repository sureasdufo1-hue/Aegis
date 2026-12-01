# 🚀 04. 보안관제 시스템 구축 및 배포 계획 체계 (Implementation & Deployment)

> **최신 gate 원장 (2026-11-25):** [정식 원장](../../evidence/runtime-gates.json)·[9개 최소조건 PASS와 미인수5개](../05-testing/MASTER_GATE_STATUS_2026-11-25.md)를 등록했다. 전체 E2E/Release는 BLOCKED다. 다음 실행은 [웹/인증 안전 조건·원복·native 검사 준비와 사례 확대](NEXT_EXECUTION_PLAN_2026-11-25.md)다.

> **최신 운영 검증 (2026-11-25):** [재부팅 후 실행 결과](OPERATIONS_VALIDATION_POSTBOOT_EXECUTION_2026-11-24.md#latest-phase-result), [EV-E2E-004](../../evidence/EV-E2E-004/metadata.md). 두 Agent CA·Sensor 새 boot의 자동 시작·세 fresh PCAP/EVE/native Snort 대조군·같은 SIEM4문서 검색 API·ONLINE·네 HTTPS·정기 작업·소유 터널 종료를 한정 인수했다. 새 browser rendering은 로그인 대기이며 전체 E2E/Release는 BLOCKED다. 아래 이전 기록은 당시 상태로 보존한다.

> **다음 실행 계획 (2026-11-25):** [운영 인수→SOC 사례 확대→AI·보안 인텔리전스 검증](NEXT_EXECUTION_PLAN_2026-11-25.md).1단계의 후속 실측은 상단 최신 운영 검증을 따른다. 다음은 실제 gate 추적표·웹/인증 사례 확대·최소 AI 안전경계다. AI 입력의 출처 보존은 [로컬 코드 회귀](../../evidence/EV-REPO-008/metadata.md) 범위만 인수했으며 전체 AI runtime·Release의 PASS가 아니다.

> **정비 중간 관측 이력 (2026-11-24):** [복구·1515 CA·재기동 실행 기록](OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md), [실측 저장소 지침](WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md). 전체 cold 사본·선택 파일 및 전체 Manager 한정 복원, 실제 1515 서버 CA·주소 검증과 Gateway·Attacker의 재부팅·HTTPS는 당시 해당 범위 PASS다. 당시 Sensor·Victim 기동·Agent CA·새 재현성 BLOCKED의 후속 결과는 상단 최신 기록을 따른다.

> **2026-11-24 VMware 후속:** [gateway 라우팅·sensor 무L3 역할](../../evidence/EV-NET-008/metadata.md)과 [현재 프로파일 Default Deny·12개 통신 시험·차단 counter·영구 파일·owned timer 정리](../../evidence/EV-NET-009/metadata.md)를 검증했다. C/D 작업 단위만 PASS다. 고정 주소·승인 관리/SIEM 경로가 남아 FW는 BLOCKED, 실제 패시브 NET/MIRROR도 BLOCKED다. [실행서](VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)의 남은 주소·관리 경로 조건을 해소한 뒤 패시브 관측을 진행한다.

> 2026-11-23 검토용 추가 계획: [AI for Security × Security for AI 실행 계획안](AI_SECURITY_INTELLIGENCE_REPLAN_2026-11-23.md). 승인 아키텍처를 유지한 실행 제안이며 기존 기준선을 대체하지 않는다. 선행 수정의 판정 범위는 [출처·게이트·PCAP 검증 계약](../05-testing/EVIDENCE_VALIDATION_CONTRACT.md)을 따른다.

> WP-01~03 실행 자료: [추적표](WP01_WP03_TRACEABILITY_2026-11-23.md), [승인 프로파일과 전환 전 절차](APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md), [현재 호스트 실사](../../evidence/EV-HOST-002/metadata.md). 소스 정적 검증과 실제 runtime 게이트를 구분한다.

> **기준 일자:** 2026-09-29  
> **프로젝트 공식 명칭:** **AegisAI — AI for Security × Security for AI Integrated SOC Platform**  
> **현재 유효 기준선:** **v2.0 Implementation Plan (10_IMPLEMENTATION_PLAN.md)**  
> **레거시 참조:** v1.0 SOC Detection & Monitoring Lab Implementation Plan ([`SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf`](./SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf))  
> **적용 규정:** AGENTS.md Section 7 (Critical Implementation Order), Section 8 (Phase & Gate Policy)

---

## 1. 구현 및 배포 문서 계층 및 로드맵

```text
[ v2.0 AI 보안 기능 평가 및 성능검증 계획서 ]
docs/05-testing/09_AI_EVALUATION_PLAN.md (160개 챕터, 3대 도메인, 17대 매트릭스)
      │
      ▼
[ v2.0 통합 구축 및 구현 계획서 ]
docs/04-deployment/10_IMPLEMENTATION_PLAN.md (★ 182개 챕터, 15대 트랙, 24대 매트릭스)
      │
      ├──────────────────────────────┬──────────────────────────────┐
      ▼                              ▼                              ▼
[ v2.0 통합 시험 계획서 ]    [ v2.0 AI 레드팀 시나리오 ]    [ v2.0 운영 플레이북 ]
../05-testing/               ../05-testing/                13_OPERATION_PLAYBOOK.md
11_TEST_PLAN.md              12_AI_RED_TEAM_SCENARIOS.md   (★ 135개 챕터, 25대 매트릭스)
(★ 175개 챕터, 24대 매트릭스) (★ 180개 챕터, 24대 매트릭스)       │
                                                                   ▼
                                                    [ v2.0 통합 최종 평가 보고서 ]
                                                    ../05-testing/14_FINAL_EVALUATION_REPORT.md
                                                    (★ 142개 챕터, 12대 다이어그램, 30대 매트릭스)
```

---

## 2. 핵심 구현 산출물 바로가기

| 문서 ID | 문서명 | 버전 / 성격 | 설명 및 링크 |
|---|---|:---:|---|
| `10_IMPLEMENTATION_PLAN` | **AegisAI 통합 구축 및 구현 계획서** | `v2.0 Master` | [10_IMPLEMENTATION_PLAN.md](./10_IMPLEMENTATION_PLAN.md)<br>182개 챕터, 15대 구현 트랙, 16대 Work Package, 9대 스프린트(Sprint 0~8), 8대 품질 게이트(G0~G7), 12대 다이어그램, 24대 매트릭스(A~X) |
| `13_OPERATION_PLAYBOOK` | **AegisAI 통합 SOC 운영·탐지·대응 플레이북** | `v2.0 Ops Master` | [13_OPERATION_PLAYBOOK.md](./13_OPERATION_PLAYBOOK.md)<br>135개 챕터, 15대 SOP/런북, 19대 다이어그램, 25대 필수 매트릭스, 38개 최종 체크리스트 |
| `IMP_V1.0_ORIGINAL` | **SOC Detection & Monitoring Lab 구현 계획서** | `v1.0 Baseline` | [`SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf`](./SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf)<br>Hyper-V 30단계 구축 계획, 패킷 미러링 가시성 우선 원칙, 게이트웨이 라우팅 |

---

## 3. v2.0 마스터 구현 체계 핵심 요약 (Implementation Highlights)

```text
┌────────────────────────────────────────────────────────────────────────┐
│ 1. 15대 구현 트랙 (TRACK-0 ~ TRACK-14):                                │
│    - T0: Baseline Freeze / T1: Core SOC 불변 보존                      │
│    - T2: 05 스키마 파이프라인 / T3: AI Security Gateway                │
│    - T4: Prompt Security (MOD-PDEF) / T5: AI DLP (MOD-DLP)             │
│    - T6: Security RAG (BGE-M3 + ES kNN) / T7: AI SOC Analyst (7B)      │
│    - T8: 15분 상관분석 / T9: OPA Policy & HITL Nonce                  │
│    - T10: 방화벽 액추에이터 & TTL 롤백 / T11: 에이전트 도구 격리       │
│    - T12: Unified Analyst UI / T13: MOD-TEST 평가 인프라               │
│    - T14: DevSecOps & 증적 패키징                                      │
│ 2. 8단계 최장 선행 Critical Path (총 31일 공수):                       │
│    - Base ➔ Schema ➔ Gateway ➔ Prompt/DLP ➔ Policy ➔ HITL ➔ RSP ➔ Eval │
│ 3. 7대 무관용 보안 결함 (Zero Tolerance CI Gate):                      │
│    - 비인가 RAG 인출, 임의 쉘 실행, 자기 승인, Nonce 재사용,            │
│      보호 자산 차단, 원문 시크릿 로깅, 무승인 Level 4 자동 집행        │
│ 4. 2개 인프라 환경 엄격 분리:                                          │
│    - VMware SOC Lab (가상 격리망) vs 실제 VLAN/DMZ 물리망 분리         │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 4. 레거시 v1.0 30단계 구축 단계 및 품질 게이트 (Historical Reference)

```text
[Phase 0~8: 인프라 & 패킷 가시성]
  Phase 0: Host Readiness ➔ GATE-HOST-01
  Phase 1: Repository Baseline
  Phase 2: Hyper-V Virtual Network
  Phase 3: VM Provisioning
  Phase 4: IP Address Configuration ➔ GATE-NET-01
  Phase 5: Gateway Routing
  Phase 6: Gateway Firewall ➔ GATE-FW-01
  Phase 7: Port Mirroring ➔ GATE-MIRROR-01
  Phase 8: Packet Visibility Validation (tcpdump) ➔ GATE-NET-01 [CRITICAL]
        │
        ▼
[Phase 9~14: 듀얼 IDS 배포 & 룰셋 검증]
  Phase 9: Suricata Deployment
  Phase 10: Suricata Configuration ➔ GATE-SURI-01
  Phase 11: Detection Validation ➔ GATE-DETECT-01
  Phase 12: PCAP Evidence Generation ➔ GATE-PCAP-01
  Phase 13: Snort Deployment ➔ GATE-SNORT-01
  Phase 14: Snort Offline PCAP Validation
        │
        ▼
[Phase 15~20: Wazuh SIEM 통합 & 대시보드]
  Phase 15: Wazuh Host Readiness
  Phase 16: Wazuh Deployment ➔ GATE-WAZUH-01
  Phase 17: Sensor Wazuh Agent
  Phase 18: Victim Wazuh Agent
  Phase 19: Suricata-Wazuh Integration ➔ GATE-SIEM-01
  Phase 20: Dashboard Validation
        │
        ▼
[Phase 21~30: 관제 분석, 튜닝, 증적 및 릴리즈]
  Phase 21: Attack Scenario Execution
  Phase 22: SOC Investigation ➔ GATE-ANALYSIS-01
  Phase 23: MITRE ATT&CK Mapping
  Phase 24: False Positive Analysis
  Phase 25: Detection Tuning ➔ GATE-TUNE-01
  Phase 26: Re-test Verification
  Phase 27: End-to-End Validation ➔ GATE-E2E-01
  Phase 28: Evidence Packaging
  Phase 29: Portfolio Documentation ➔ GATE-PORTFOLIO-01
  Phase 30: Final Release Gate ➔ GATE-FINAL-01
```
