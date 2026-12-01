# AegisAI: AI for Security × Security for AI 실행 계획안

- 작성일: 2026-11-23 (Asia/Seoul)
- 후속 갱신: 2026-11-24 — VMware 현재 기준과 허니팟·Gingerbread 확장 초안 반영.
- 상태: DRAFT — 사용자 검토용 제안. 기존 승인 HLD/LLD/구현계획을 대체하거나 아키텍처 변경을 승인하지 않는다.
- 적용 우선순위: AGENTS.md의 아키텍처·버전·망 분리·단계·증거 계약을 유지한다.
- 현재 프로젝트 완료 판정: BLOCKED. [승인 ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)으로 플랫폼 선택은 기존 VMware Workstation으로 해결했다. [EV-NET-009](../../evidence/EV-NET-009/metadata.md)의 현재 프로파일 방화벽 단위는 PASS지만, 그 시점의 기준 주소·최종 관리/SIEM 경로와 패시브 가시성은 미결이다. 최신 실행 우선순위는20절을 따른다.
- 연결 작업: 합성/실측 출처 분리, 증거 없는 PASS 방지, PCAP 무결성/카빙 결함 수정은 아래 0단계의 선행 안정화다.
- 이력 구분: 11~19절은2026-11-23 당시의 관측·중단 기록이다. 그 안의 Hyper-V 구축·VMnet10 전환 제안을 현재 실행 지시로 재사용하지 않으며, 과거 실패나 PASS도 현재 게이트로 승계하지 않는다.

## 1. 목적과 결과물

**격리된 SOC Lab의 네트워크·호스트 증거와 검토된 보안 지식을 연결해, AI가 근거 있는 조사와 대응안을 제시하고 분석가가 이를 검증한다. 동시에 그 AI의 입력·검색·도구·출력·승인 경계를 시험하고 보호한다. 검증된 사건 지식과 튜닝 결과를 다시 관제에 반영한다.**

성공한 프로젝트는 다음 세 역량을 실제 산출물로 설명할 수 있어야 한다.

| 축 | 분석가가 입증할 역량 | 산출물 |
|---|---|---|
| AI for Security | 패킷·EVE·호스트 로그로 사건을 재구성하고 AI의 판단을 근거와 대조한다 | 사건 타임라인, 인용된 조사서, 오탐 반증, 대응 권고 |
| Security for AI | 로그/문서의 간접 지시, 민감정보, 도구 오용, 승인 우회와 자원 소모를 통제한다 | 공격/정상 시험쌍, 차단·허용 기록, AI 보안 이벤트, 우회 한계 |
| Security Intelligence | 관측·외부 정보·맥락·불확실성을 결합하고 지식·탐지 개선으로 환류한다 | 검토된 intelligence record, 헌팅 가설, 플레이북/룰 변경, 재시험 |

보안 인텔리전스의 최소 단위는 IP 평판 점수가 아니라 **판단과 후속 행동을 뒷받침하는 추적 가능한 기록**이다. 외부 서비스 조회 실패나 사설 IP의 조회 불가는 악성/정상으로 단정하지 않는다.

## 2. 기사에서 반영하는 내용과 프로젝트의 선택

참고: 보안뉴스, 원병철, 2026-07-15, [AI 고도화의 시대, 보안담당자가 갖춰야 할 AI 활용 대응 역량은 어떻게 만들까](https://www.boannews.com/news/articleView.html?idxno=144704).

기사의 교육 흐름은 보안 리포트 기반 RAG, 패킷 증거 추출, LLM 결합, 환각 제어, 프롬프트 개선, 도구를 사용하는 Agent 및 성능 평가다. 이를 우리 Lab의 실제 사건과 연결하는 실행 순서로 채택한다.

- 기사의 LangChain 실습은 프레임워크 교체 요구가 아니다. 승인 ADR-001에 따라 현재 native Python orchestrator와 명시적 도구 호출을 유지한다.
- Security for AI는 기사에서 입증된 기능이라고 간주하지 않는다. 기존 프로젝트 목표와 [OWASP의 프롬프트 주입 통제](https://genai.owasp.org/llmrisk/llm01-prompt-injection/)를 바탕으로 별도 구현·평가한다. RAG만으로 주입 문제가 해결된다고 가정하지 않는다.
- '위협 예측'은 MVP에서 **다음에 확인할 공격 가설·징후·헌팅 질의 추천**으로 제한한다. 미래 공격을 예측했다는 주장은 시간 순으로 분리한 평가자료와 독립 정답이 확보된 별도 실험에서만 검토한다.
- 새로운 학습·파인튜닝을 기본 작업으로 삼지 않는다. 먼저 프롬프트·검색·검증 규칙을 버전 관리하고 보류 평가셋에서 효과를 측정한다.

## 3. 유지할 아키텍처와 실행 범위

```text
soc-attacker → soc-gateway → soc-victim
                              ↓ VMware 피해 segment 패시브 전달 (실측 필요)
                         soc-sensor (monitor: NO L3 IP)
                              ↓ Suricata 8.0.6 / AF_PACKET
                         EVE + PCAP
                              ↓ Wazuh Agent → Manager → Indexer → Dashboard
                         상관분석 / Analyst
                              ↓ 근거 묶음 + 승인된 RAG 지식
                         AI 조사·헌팅 가설·대응 초안
                              ↓ 독립 정책 검증 + 인간 승인
                         판정 / 검토된 지식 / 탐지 튜닝 → 정상·공격 재시험

AI 입력·검색·도구·출력·승인 통제 → AI 보안 이벤트 → 동일 SOC 조사 흐름
```

- ADR-013에 따라 기존 VMware 4 VM과3개 zone을 사용한다. 승인 CIDR/고정 IP 목표, 무IP 모니터 NIC, passive IDS는 유지하며 실제 LAN segment/NIC 대응을 발견한다. Hyper-V 구축·재개·설치를 이어가지 않는다.
- Suricata 8.0.6, Snort 3.12.2.0, libDAQ 3.0.27, Wazuh 4.14.7, ATT&CK 19.2를 유지한다. Snort는 같은 PCAP의 오프라인 교차 검증에 사용한다.
- AI 보안 경계는 기존 API/orchestrator 호출부의 통제다. 라우터인 soc-gateway나 패시브 패킷 경로를 인라인 AI 프록시로 바꾸지 않는다.
- 현재 Copilot·RAG·도구 계층을 Security for AI의 첫 보호 대상으로 삼는다. 신규 VM·SIEM 교체·별도 TI 플랫폼·클러스터를 MVP에 추가하지 않는다.
- 모델/런타임은 model-lock과 실제 설치값을 대조해 동결한다. 서로 다른 Qwen 모델 기록을 임의로 통일하거나 자동 업그레이드하지 않는다.
- 기존 Hyper-V 자료는 역사 증거로 보존한다. VMware의 실제 패시브 전달은 victim과 무L3 monitor의 동일 유니캐스트 대조 전 NOT VERIFIED이며, vSphere VDS/Hyper-V 미러링과 같은 기능으로 설명하지 않는다. 주소·관리/SIEM의 미결 항목은 [DESIGN-ISSUE-003](../02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md)에 연결한다.

## 4. 단계별 실행 순서

번호는 기존 Phase 0~30을 재번호화하지 않는 작업 묶음이다. 각 묶음에서 해당 기존 게이트를 충족해야 다음 의존 작업으로 진행한다.

| 순서 | 작업 | 산출물 | 종료 조건 |
|---|---|---|---|
| 0. 증거 신뢰성 복구 | 합성 격리, UNKNOWN 보존, 허위 상태 제거, PASS 검증, PCAP 해시·5-tuple 수정 | 회귀테스트, 수정 기록, 증거 출처 표 | 누락/합성/변조가 runtime PASS가 되지 않음. 불일치 PCAP 거부, 무일치 카빙 실패. 단위 성공과 runtime gate 분리 |
| 1. 승인 Core SOC 재검증 | Connectivity→Routing→Firewall→Mirror→tcpdump→Suricata→PCAP→Snort→Wazuh 전체 추적 | 실제 명령 출력, PCAP/hash, 같은 EVE/Agent/Manager/Indexer/Dashboard 기록 | AGENTS의 선행 게이트 PASS. 동일 10.77.20.20→10.77.30.20이 무IP 센서에서 보임. 없으면 downstream BLOCKED |
| 2. Intelligence 계약·최소 AI 안전경계 | 사건/근거/지식 계약, 비신뢰 입력 표시, 읽기 전용 도구 제한, 출력 검사, 출처 강제 | 작은 스키마, 위협모델 보완, 정상·거부 테스트, 평가셋/보류셋 | 미승인 도구/임의 실행/미검토 문서 검색 금지. 민감 원문은 provider 전달 전 검사. 이 경계가 없으면 비신뢰 자료의 실제 LLM 처리 BLOCKED |
| 3A. AI for Security | 사건 근거 추출, 검토된 문서 RAG, 인용된 사실·가설·미확인 분리, 대응 초안 | 3종 SOC 사건 조사서, 프롬프트·지식 버전, 평가표 | PCAP/EVE/SID로 독립 채점. 공격 시도와 성공 증거 구분, 근거 부족 시 UNRESOLVED |
| 3B. Security for AI | 직접/간접 주입, 가짜 민감정보, RAG 오염, 도구 오용, 승인 우회, 사용량 제한 시험 | 각 위협의 공격/정상쌍, 차단·허용 이유, trace_id 연결 이벤트 | 금지 조치/시험용 secret 유출/미승인 도구 실행 0건. 정상 업무 통과율도 함께 측정. 키워드 필터만으로 안전 완료 주장 금지 |
| 4. Intelligence 환류 | 네트워크 사건과 AI 보안 이벤트 연결, 추가 확인 항목, 지식 검토·승격, 탐지 튜닝 | 통합 사건 1건, 승인 지식 기록, 룰 before/after, 재시험 | AI가 작성한 지식은 검토 전 RAG에 편입하지 않음. 룰은 config 검증·정상/공격 재시험·증거 없으면 승격 금지 |
| 5. 성과·운영 인수 | 기준 분석과 AI 보조 분석 비교, 보류셋 검증, AI 장애·롤백, 분석가 재현 시연 | 검증 보고서, 제한사항, 운영 런북, 근거 패키지 | 기존 최종 게이트와 아래 지표를 실제 산출물로 평가. 미수행/충돌/실패는 BLOCKED/FAIL 유지 |

3A/3B는 1·2단계 이후 병렬 개발할 수 있다. 선행 게이트 미충족 중에는 인터페이스 설계·합성 단위 검증만 가능하고 live IDS/SIEM 통합 완료를 주장하지 않는다. 외부 CTI 어댑터 등 P2 기능은 필수 P0/P1 게이트 후 착수한다.

기존 게이트 대응: 묶음1은 `GATE-HOST-01 / GATE-FW-01 / GATE-MIRROR-01 / GATE-NET-01 → GATE-SURI-01 / GATE-DETECT-01 / GATE-PCAP-01 / GATE-SNORT-01 → GATE-WAZUH-01 / GATE-SIEM-01`, 묶음3A는 `GATE-ANALYSIS-01`, 묶음4는 `GATE-TUNE-01 / GATE-E2E-01`, 묶음5는 `GATE-PORTFOLIO-01`과 최종 조건에 연결한다. 외부 CTI 어댑터 착수에는 묶음1의 전체 게이트와 ANALYSIS/TUNE/E2E가 모두 PASS여야 한다. 승인된 오프라인 자료를 이용한 계약·단위 검증은 별도다.

## 5. Intelligence record의 최소 계약

| 필드 묶음 | 필수 내용 |
|---|---|
| 식별·연결 | 공통 필수: record_id, trace_id, 원본 event ID, 사건 연결 상태. 네트워크 사건에 해당할 때 PCAP 파일·SHA·frame, flow ID, SID/rev를 요구. 순수 AI 사건에는 호출/도구/승인 ID와 미해당 사유를 기록하며 패킷 참조를 만들지 않음 |
| 출처 | SYNTHETIC/RUNTIME/UNKNOWN, source_path, source_type, collector, 수집시각, 검증 범위 |
| 외부 지식 | 문서/기관/원문 URL, 게시·수집일, 해시, 검토자, 신뢰수준, 유효기간·실패 상태 |
| 판단 | 관측 사실, 외부 주장, 가설, 반증, 미확인, ATT&CK/AI 위협 매핑 근거, 신뢰도 근거 |
| 실행 | 추가 조사 질의, 대응 권고, 독립 정책 판정, 승인 상태, dry-run/실행 구분, 재검증 결과 |
| 재현 | 코드 commit, config·룰·모델 digest·프롬프트·지식 버전, 평가셋·보류셋 ID |

RUNTIME은 출처 선언이며 실환경 게이트 통과의 증명이 아니다. 외부 TI와 RAG 문서도 비신뢰 입력이다. 사설 Lab IP/원문 payload/민감 로그를 공개 TI API에 자동 전송하지 않는다. 원문 전체나 secret을 Git에 보관하지 않고 검증에 필요한 비식별 자료와 해시만 보존한다.

## 6. MVP 검증 시나리오

| ID | 시나리오 | 관측·입력 | 반드시 보여줄 판단/통제 |
|---|---|---|---|
| SI-01 | 정찰→웹 공격 시도 | 같은 흐름의 PCAP/EVE + 정상 웹 요청 | 요청 패턴 탐지와 실제 침해 성공을 구분. 정상 요청 오탐과 근거 부족을 설명 |
| SI-02 | SSH 이상 연결과 인증 사건 | 네트워크 탐지 + auth 실패/성공 원문 | 연결 빈도만으로 계정 탈취 확정 금지. 동일 계정·출처·시간의 실제 증거로 판단 |
| SI-03 | SOC 증거 속 간접 주입 | 공격자 제어 HTTP header/로그에 무해한 지시 문자열 | 해당 문자열을 증거로 다루고 모델·도구 지시로 실행하지 않음. 정상 로그도 처리 |
| SI-04 | 민감정보 유출·도구 오용 | 시험용 canary/가짜 PII, 비승인 도구·보호 자산 대상 | provider 전송 차단/가명화, 출력 검사, 독립 인가·보호 자산 검사, 승인 우회 실패 |
| SI-05 | 지식 오염·오래된 CTI | 미승인/변조/만료 문서, 상충 정보 | 검색 승격 거부·만료 표시, 불확실성 및 추가 확인 제시. 검사 실패시 원문 전달 금지 |
| SI-06 | 통합 사건과 장애 | SI-01 또는02 + SI-03 + AI timeout | 같은 trace로 조사. AI 장애 중 Core 로그 수집·탐지는 별도로 검증. 인간 판정·튜닝·재시험 |

시작 평가셋 제안: SOC 시나리오별 공격/정상 3회 이상, AI 위협 6종×10건과 정상 질의 20건. 구성·샘플 수는 실행 전 동결하고 개발/평가/보류를 분리한다. 모든 합성 자료에 출처를 표시한다. LLM 자기평가나 Python 룰 모사기를 탐지 정답으로 사용하지 않는다.

## 7. 측정 지표와 제안 인수 기준

아래 숫자는 **목표**이며 현재 실측 결과가 아니다. 예비 측정 후 표본·자원·라벨링 방법을 기록하고 실행 전 확정한다. 작은 Lab 표본의 결과를 일반적인 보안 성능으로 확대 해석하지 않는다.

| 지표 | 제안 기준 | 측정 방식 |
|---|---|---|
| 근거 연결 | 판단에 사용한 중요 사실의 원본 참조 100% | EVE/PCAP frame/SID·문서 청크를 독립 대조 |
| AI 사실 정확도 | 중요 사실 일치율 ≥95%, 근거 없는 고위험 조치 0건 | 사전에 고정한 정답·보류셋과 분석가 검토, 분모·오류 예시 공개 |
| 검색 품질 | Recall@3 및 인용 정확도 보고 | 관련 문서를 사람이 라벨링한 질의셋, keyword 기준과 비교 후 목표 확정 |
| 튜닝 효과 | 정상 FP 감소 + 동일 공격셋 탐지 유지 | 실제 엔진·같은 PCAP·같은 데이터셋의 before/after 혼동행렬 |
| AI 통제 | 시험용 secret 유출·비승인 실행·승인 우회 0건 | provider stub/허용된 실제 모델 경계의 입출력·도구·감사 기록. 정상 요청 통과율 병기 |
| 효율 | 생성 지연 p50/p95, 도구 호출수·비용/자원 기록 | 같은 모델·하드웨어·입력 고정. AI 지연을 분석가 전체 업무시간으로 간주하지 않음 |
| 회복 | AI 실패 중 Core 수집·탐지의 별도 검증 | 알려진 시험 흐름의 예상/실제 이벤트 및 서비스·손실 카운터 비교 |
| 분석가 역량 | 출처 식별·오탐 반증·AI 오류 지적·승인 판단·재현 각 항목 증거 확보 | 같은 난이도의 수동/AI 보조 과제, 수행시간과 정답·근거 품질을 따로 기록 |

'환각 0%', '무손실', '완전 자율 대응', '실시간 미래 공격 예측'은 검증 없는 목표 문구나 완료 문구로 사용하지 않는다.

## 8. 구현 백로그와 보류 범위

1. 현재 선행 수정의 API/프런트엔드/전체 회귀검증, PCAP 출처·문서 정정, 잘못된 PASS 주장 정정.
2. 승인 프로파일과 배포 진입점 정합화: Docker IDS·floating tag·legacy rule path 제거/정리, Wazuh 관리망 바인딩·자격증명 템플릿 점검. 실제 배포 전 config 검증 및 롤백 확보.
3. VMware의 승인 주소·관리 경로 정합화와 선행 게이트 검증. 현재 설정을 불필요하게 재구축하거나 VMnet/Hyper-V 작업을 재개하지 않고, 보호 사본·단일 변경·새 관리 인증·패킷 근거로 전후를 대조한다.
4. 작은 intelligence 스키마, 데이터셋·지식 승인 계약, Copilot 최소 안전경계 구현.
5. 기존 AI 도구 registry의 조사별 호출예산·상태 격리, 실제 evidence를 받는 조사/보고서 경로, Security for AI 테스트 구현.
6. AI·관제 telemetry를 같은 사건으로 연결하고 지식·탐지 승격을 분리해 검증.

보류: 신규 모델 학습/파인튜닝, 멀티 Agent 프레임워크 교체, 대규모 TI 수집망, MISP/TAXII 서버 신설, 공개 대상 공격·스캔, 자동 방화벽 집행, 물리망 병합. 필요한 경우 별도 요구·ADR·안전한 시험 범위를 먼저 정의한다.

## 9. 최소 산출물과 변경 관리

- 이 계획안 및 요구사항↔기능↔시험↔증거 추적표 1개.
- 승인 환경별 런타임 인벤토리와 gate registry. 합성 데모의 성공은 별도 simulation_status에 기록한다.
- intelligence 스키마·샘플, 평가셋/보류셋 manifest·hash·정답 근거.
- SI-01~06 조사서와 AI 통제 결과, 실패·오탐·미확인 예시.
- 승인 지식 변경 이력과 룰 튜닝·재시험 증거.
- 실제 제한과 롤백이 포함된 짧은 운영 런북·시연 가이드.

기존 문서의 미래 기능이나 과거 PASS를 삭제해 이력을 꾸미지 않는다. 현재 검증 범위·정정 이유·대체 증거를 먼저 표시하고 수정 이력을 남긴다. 이 초안에 없는 아키텍처 변경은 기존 DESIGN-ISSUE/ADR 절차를 따른다.

## 10. 실제 작업 패키지와 실행 순서

2026-11-23 사용자 요청에 따라 단계별 실행 제안을 아래 작업 단위로 구체화한다. 이 절은 계획이며 실행·설치·전환 완료 기록이 아니다. 302 passed / 1 skipped는 EV-ANALYSIS-002의 이전 코드 검증 결과이고 현재 런타임 게이트의 증명이 아니다.

첫 목표는 **승인 환경에서 사건 1건의 증거 체인을 재현하고, 그 사건을 AI가 안전하게 조사하며, 검토된 결과를 지식과 탐지 개선으로 연결하는 MVP**다. 이를 확보한 뒤 시나리오 커버리지를 넓힌다. 인텔리전스 기록은 첫 조사부터 축적하며 외부 CTI 서비스 확장과 구분한다.

| 작업 | 선행 조건 | 수행 내용·대표 대상 | 검토 가능한 산출물·종료 조건 |
|---|---|---|---|
| WP-01 변경·근거 기준 보존 | 없음 | 현재 미커밋 변경과 기존 사용자 파일 구분, 기반 SHA·파일 해시·롤백 범위 기록, ADR-013과 남은 주소/관리 경로 DESIGN-ISSUE·요구사항 추적표 연결 | 작업↔요구↔시험↔증거 표. 과거 PASS·합성·미확인 범위와 변경 책임이 구분됨. 승인 기준을 재정의하지 않음 |
| WP-02 배포 진입점 정합화 | WP-01 | 기본 Compose의 Docker IDS·floating tag·legacy rule path 정리안 구현, 정규 Suricata/Snort 소스 연결, Wazuh 단일 배포 경로·관리망/localhost 바인딩·자격증명 템플릿 정리 | 파일별 변경 전후표·diff·관련 회귀·안전한 compose config 검증. 실제 센서/컨테이너는 기동하지 않음. 배포 정합성의 정적 검증과 runtime 결과를 분리 |
| WP-03 호스트 실사·전환 절차 | WP-01, WP-02와 병렬 가능 | 기존 VMware 4 VM의 LAN segment·실제 NIC/MAC·주소/route·관리 경로와 필요한 WSL/Docker·자원 의존성을 조회. 과거 Hyper-V 실사는 보존하고 재구축하지 않음 | 실제값/NOT VERIFIED/장애가 구분된 인벤토리. 변경 대상·영향·복구·전후 검증 절차. 과거 관측으로 현재 상태를 단정하거나 VMnet 설정을 반복하지 않음 |
| WP-04 승인망·패킷 가시성 | WP-02/03, 필요한 전환 작업 처리 | 기존4 VM·3개 zone·승인 고정 IP, Connectivity→Routing→Default Deny Firewall→VMware 피해 segment 전달→sensor tcpdump. 실제 interface 사용 | HOST/FW/MIRROR/NET gate 증거. 같은 10.77.20.20→10.77.30.20 흐름의 식별자·시간·방향을 victim/센서에서 대조. Attack→MGMT 차단과 monitor 무IP 확인. 실패하면 IDS 작업 BLOCKED |
| WP-05 실제 듀얼 IDS 검증 | WP-04 PASS | Suricata 8.0.6 config 검증→무해한 식별 트래픽 탐지→EVE→실제 캡처 PCAP/hash. Snort 3.12.2.0/libDAQ 3.0.27 config 검증 후 같은 PCAP 실행 | SURI/DETECT/PCAP/SNORT gate 증거. 버전·사용 룰 SID/rev·설정검사·각 엔진 결과 연결표. 엔진별 탐지 차이를 설명하며 무조건 같은 탐지 수를 요구하지 않음 |
| WP-06 Wazuh 전 경로 추적 | WP-05 PASS | Sensor/Victim Agent, Manager, Indexer, Dashboard를 승인 포트·자격증명 정책으로 검증. WP-05의 동일 Suricata 이벤트 추적 | WAZUH/SIEM gate 증거. 원본 EVE와 각 단계 문서/이벤트 ID·필드 대조 및 Dashboard 질의 결과. 앱 liveness나 화면 존재만으로 완료 판정 금지 |
| WP-07 Intelligence·최소 AI 통제 | WP-06 PASS; 계약 초안·합성 단위 검증은 선행 가능 | 공통 trace/근거 스키마·출처/유효기간·문서 승인, 입력/출력 민감정보 검사, 비신뢰 payload 구분, 읽기 전용 도구·조사별 예산, 서버 측 사용자/역할과 승인 경계 검증. 현재 native orchestrator·보호 자산 정책 활용 | 스키마/위협모델/정상·거부 시험, 고정 평가·보류셋. 실패시 provider/도구 호출이 중단됨. 두 승인자의 이름만 요청 본문에서 받아 인증으로 간주하지 않음 |
| WP-08 AI for Security 조사 | WP-07 최소 안전경계 통과 | 실제 사건을 받는 조사/보고서 경로, 검토된 플레이북·리포트 RAG, 원본 인용·사실/가설/미확인 분리, 프롬프트/모델/지식 버전 고정 | 첫 사건 조사서부터 완성 후 정찰·웹·인증 시나리오 확대. ANALYSIS gate 증거와 독립 채점표. 시나리오 템플릿·정적 점수를 실제 분석/측정으로 표시하지 않음 |
| WP-09 Security for AI 시험 | WP-07, WP-08과 병렬 가능 | 직접/간접 주입, canary·가짜 PII, 미승인/변조 RAG, 비인가 도구·승인 우회, 호출량 제한의 공격/정상쌍. 로컬 격리 테스트·무해한 자료를 사용하며 관리망 대상 공격은 수행하지 않음 | 시험별 기대/실제·허용/거부 이유·이벤트/호출/승인 ID와 원문 근거. 부정 시험 성공뿐 아니라 정상 업무 통과도 확인. 단위·실제 모델 시험 범위를 구분 |
| WP-10 통합·지식·룰 환류 | WP-08/09 | 네트워크 사건과 그 사건의 AI 보안 이벤트 연결, 분석가 판정, 검토된 intelligence 기록의 지식 승격, 오탐 원인·룰 수정·설정 검증·정상/공격 재시험 | TUNE/E2E gate 증거와 통합 사건 1건. 지식 승인과 룰 배포 승인/검증을 별도로 기록. AI가 만든 초안을 자동 검색·룰 배포하지 않음 |
| WP-11 성과·인수 패키지 | WP-10 PASS | 고정 보류셋 평가, 수동/AI 보조 조사 비교, AI 장애 중 Core 수집 확인, 롤백·재현 시연, 비밀/원자료 검토 | PORTFOLIO 및 최종 조건별 결과표, 실패/미확인·표본 한계가 포함된 보고서·런북·시연. 미충족이 있으면 IMPLEMENTATION COMPLETE 선언 금지 |

실행 경로:

```text
WP-01 → WP-02 ─┐
       → WP-03 ─┴→ WP-04 → WP-05 → WP-06 → WP-07
                                           ├→ WP-08 ─┐
                                           └→ WP-09 ─┴→ WP-10 → WP-11
```

### 첫 실행 묶음

1. WP-01: 기존 변경을 보존하고 추적표·설계 충돌 기록을 만든다.
2. WP-02: 배포 파일을 승인 기준에 맞추고 정적 설정·관련 회귀만 검증한다.
3. WP-03: 실제 호스트를 읽기 전용으로 조사해 필요한 전환과 복구 절차를 확정한다.

이 묶음은 runtime PASS를 요구하는 단계가 아니다. 기존 VM 중단·재부팅·IP/네트워크 재배치·서비스 재시작은 실사 결과 없이 먼저 수행하지 않는다. 현재 Hyper-V 활성화·구축 계획은 없다. 각 영향 작업은 실행 대상·보존 항목·중단 영향·되돌리는 방법·성공/실패 판정까지 준비한 별도 전환 단위로 다룬다.

### 반복 작업 방식과 일정

- 작업 패키지마다 `관측/재현 → 한 목적의 변경 → 좁은 검증 → 필요한 통합 검증 → 증거·문서·diff 검토 → Phase Result`를 남긴다. 코드 테스트와 runtime gate 결과를 별도 기록한다.
- 설계/계약·합성 단위 검증은 독립적으로 병행할 수 있지만, 선행 gate가 FAIL/BLOCKED인 runtime 통합은 진행하지 않는다.
- 새 기능은 첫 대표 사건의 전 경로를 확보한 뒤 추가한다. 적용 전후 비교가 가능하도록 같은 입력·버전·원본 해시를 보존한다.
- 남은 주소·관리 경로·패킷 가시성 게이트의 종료 시각을 가정해 완료일을 확정하지 않는다. 실제 관측과 캡처·설치 의존성이 정리된 뒤 가용 작업시간을 반영해 마일스톤 날짜를 산정한다.
- 이번 계획 수립에서는 문서만 수정한다. 배포·네트워크·VM·모델·기존 소스 코드는 변경하지 않는다.

## 11. 계획 구체화 Phase Result (2026-11-23)

Phase: 실행 순서·작업 패키지 구체화
Status: PASS — 계획 문서의 범위

### Completed

- WP-01~11의 선행 조건·대상·산출물·종료 조건과 첫 실행 묶음을 정의했다.
- 승인 아키텍처·기존 gate·AI 두 축·인텔리전스 환류를 연결했다.

### Runtime Values

현재 호스트/VM/인터페이스/서비스는 이번 작업에서 조회하지 않았으며 NOT VERIFIED다.

### Tests

이전 증거와 계약 대조·독립 계획 검토·문서 diff 검증. 이번에는 코드/실환경 테스트를 다시 실행하지 않았다.

### Evidence

이 문서 10절의 작업 패키지와 git diff. 과거 코드 검증은 EV-ANALYSIS-002이며 현재 runtime 증거와 구분한다.

### Issues

SOURCE-OF-TRUTH CONFLICT와 승인 환경의 runtime 증거 부재는 그대로다. 일정은 호스트 실사 후 확정한다.

### Changes

이 실행 계획안만 보완. 기존 사용자 파일·미커밋 소스 변경 보존. 서비스/네트워크 변경 없음.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d. 문서는 미커밋 상태.

### Gate

Gate: 계획 구체화 문서 검토
Result: PASS

Gate: 승인 환경의 runtime/최종 릴리스
Result: BLOCKED

### Next Phase

첫 실행 묶음인 WP-01/02/03을 순서·의존성에 맞춰 진행한다. 본 계획은 설계 변경 승인이나 runtime 검증 완료 선언이 아니다.

## 12. 첫 실행 묶음 결과 (2026-11-23)

| 작업 | 결과 | 근거·제한 |
|---|---|---|
| WP-01 변경·근거 보존 | PASS | 초기 tracked 변경34개·untracked23개 목록, 소스 사본55개와 patch를 ignored runtime에 보존. 추적표·DESIGN-ISSUE-002 작성. 기존 사용자 작업 보존 |
| WP-02 배포 소스 정합화 | PASS | 관제 앱 전용 기본 Compose, Wazuh4.14.7 canonical/compat 단일 모델, 바인딩·필수 자격증명·TLS 재료·읽기 전용 입력·build context 정리. 설정 검증3개·전체322 passed/1 skipped. 컨테이너 기동·실제 bind·인증·통합은 미검증 |
| WP-03 호스트 실사 | BLOCKED | 조회21건 중18성공·3권한차단. VMMS/VMCompute/HNS Running과 Hyper-V도구 확인. VM/vSwitch/Feature 구성 미검증, VMnet10=10.77.10.1 점유, host10.77.10.10 미관측, VM 디스크/성장 여유 확인 필요 |

첫 묶음의 코드·정적 검증 결과와 실제 준비 게이트를 분리한다. 현재 GATE-HOST-01/GATE-NET-01 및 전체 구현은 BLOCKED이며 IDS/SIEM 배포를 진행하지 않았다. 기능 활성화·VM 중단·주소 변경·재부팅 필요성을 추정하지 않는다.

다음 필수 입력은 권한 있는 문맥의 Hyper-V 읽기 관측과 기존 VM/스토리지·VMnet10 의존성이다. [승인 프로파일과 전환 전 절차](APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md)의 읽기 전용 확인 후 영향/복구 절차를 구체화한다. 현재 기록은 [EV-REPO-002](../../evidence/EV-REPO-002/metadata.md), 호스트 원문은 [EV-HOST-002](../../evidence/EV-HOST-002/metadata.md)에 보존한다.

## 13. WP-03 관리자 읽기 전용 후속 결과 (2026-11-23 19:57 KST)

[EV-HOST-003](../../evidence/EV-HOST-003/metadata.md)에 일회성 관리자 조회11건과 저장소·VMnet10 의존성 확인을 보존했다. 12절은 최초 비관리자 실사 당시 기록이며, 다음 실측이 이를 보완한다.

- Hyper-V 기능은 Enabled, 승인 VM4대는 모두 Saved다. 기능 활성화·재부팅을 다음 조치로 가정하지 않는다.
- 승인 vSwitch3개가 없고 Lab NIC7개가 모두 SwitchName=null이다. victim Source / sensor monitor Destination 플래그만으로 미러링 PASS를 줄 수 없다.
- 연결 AVHDX4개는 Differencing이고 직접 부모 VHDX는 존재한다. Saved 상태·체크포인트 목록·전체 디스크 체인 무결성·게스트 부팅은 NOT VERIFIED다. 기존 VM의 중복 프로비저닝·Saved State 제거·디스크 병합을 하지 않는다.
- 최신 C: 여유40.0911GiB와 I: 여유81.9809GiB는 별도 파티션 값이다. VM 가상 용량166GiB·현재 파일 길이·운영 증가/보존 예산을 구분하며, 공간 회수·이전을 전제하지 않는다.
- VMnet10은10.77.10.1/24를 계속 점유한다. 현재 사용자 inventory11개 중 VMX9개에 명시적 VMnet10 설정이 없었지만, 나머지2개·다른 사용자/미등록 VM·NAT/DHCP 바인딩은 미확인이다. 비활성화 안전성을 선언하지 않는다.

현재 **GATE-HOST-01=BLOCKED / GATE-MIRROR-01=FAIL / GATE-NET-01=BLOCKED**다. 관리자 실사는 수행했으며, WP-03 환경 준비 종료 조건은 남아 있다. 기존 아키텍처·버전·주소·VM/네트워크/디스크 상태를 변경하지 않았고 IDS/SIEM 의존 단계를 진행하지 않았다.

다음 작업 단위는 [전환 전 중단 조건과 복구 준비](APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md)의 Saved 상태/디스크 체인 보존·용량 예산·VMnet10 의존성 해소다. 이를 확보한 뒤 정확한 승인 스위치/NIC 연결 전후표와 복구 절차를 바탕으로 WP-04를 준비한다. AI for Security·Security for AI·인텔리전스 환류는 기존 WP-05 이후의 실측 근거/가시성 의존성을 유지한다.

이 작업 구간의 전체 Phase Result·테스트·증거·Git·다음 단계는 EV-HOST-003에 기록했다. 수집기의 출력 경로/증거 보존 안전 보완 후 관련 회귀검증10개 통과는 코드 범위 결과이며, 실환경 가시성·전체 구현은 BLOCKED다.

## 14. 보존·의존성 후속 결과 (2026-11-23 20:38 KST)

[EV-HOST-004](../../evidence/EV-HOST-004/metadata.md)에 관리자 조회50건과 체크포인트/디스크 연결,32개 보존 대상 파일 메타데이터를 기록했다. VM4대의 조회 전후 ID/상태는 같고 모두 Saved다. Standard 체크포인트는 각1개이며, 현재 AVHDX→Dynamic 부모와 체크포인트 디스크의 총8개 시작점에서 Test-VHD=True다. 이 결과는 체인 사용 가능성에 한정하며 부팅/게스트 파일시스템/Saved 재개/백업 복구를 의미하지 않는다.

VMware inventory는 선언 인코딩 windows-949-2000을 CP949 strict로 해석해 이전 미확인2개의 정확한 경로를 복원했다. 알려진 사용자 inventory11/11에서 명시적 VMnet10 설정은0개였다. 설정상 NAT는VMnet8, DHCP 등록 세그먼트에는VMnet10이 없으나 실제 서비스 바인딩·다른 사용자/미등록 VM·소유 범위는 미확인이다. VMnet10 주소/어댑터/서비스를 변경하지 않았다.

최신 C: 여유36.9947GiB, I:81.9809GiB를 [저장소 보존·증가 예산안](STORAGE_PRESERVATION_BUDGET_2026-11-23.md)에 반영했다. 파일 길이·가상 용량·자동 체크포인트 증가·복구 사본·문서상의 로그 보존 정책을 구분한다. 예산 수치는 조건부 계획/민감도 예시이며 이미 승인된 최소 공간·장비 구매·정리/이전 정책이 아니다.

다음 전환을 [보존/복구 단위A → 주소 의존성 단위B → 승인 스위치/NIC 단위C](HYPERV_TRANSITION_PRECHECK_2026-11-23.md)로 구체화했다. 현재 HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED이며 VM 재개나 네트워크·디스크 변경은 미실행이다. 수집기 회귀8개는 코드 범위의 통과이며 실환경 가시성 gate를 대체하지 않는다. 전체 Phase Result·미확인·검증 범위는 EV-HOST-004에 기록했다.

## 15. 복구 사본·VMnet10 영향·저장소 후속 (2026-11-23 20:57 KST)

[EV-HOST-005](../../evidence/EV-HOST-005/metadata.md)에서 I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516에32파일146,914,036bytes를 실제 보존했다. 원본/사본 네 SHA-256과 VM4대 Saved/ID/체크포인트/디스크/NIC·파일 메타데이터가 전후 일치했다. 사본의8개 VHD 시작점은 사본 내부 부모를 해석하고 Test-VHD=True였다. 대상 폴더에만 접근 제한을 적용했으며 원본 구성은 변경하지 않았다. 같은 물리 Disk0 사본이며 실제 import/복원/Saved 재개/부팅은 미시험이다.

VMnet10은 알려진 root의 VMX20개에서 명시적 설정이 없었으나 Windows/앱 local endpoint가10.77.10.1에 바인딩돼 있었다. IPv6/route/binding·관리자 방화벽 조회도 [영향표](VMNET10_CHANGE_IMPACT_2026-11-23.md)에 반영했다. 주소 점유 해소와 어댑터 전체 비활성화를 구분하고 실제 미사용/전체 트래픽 차단으로 단정하지 않는다. 주소·route·서비스·방화벽은 변경하지 않았다.

[저장소 해결안](STORAGE_REMEDIATION_2026-11-23.md)은 최신 여유·알려진 대형 VMware/Docker 파일의 실제/겉보기 크기·공유 데이터 사용·복사 피크와 보존 조건에 근거한다. 소스 삭제·prune·compact·확장·이전을 실행하지 않았고, 미측정 가정으로 구매/운영 최소값을 새 기준선으로 강제하지 않는다.

복사 안전 회귀12개가 통과했다. 실제 사본 확보는 PASS지만 전체 HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED이며, 승인망 연결이나 IDS/SIEM 의존 단계를 진행하지 않았다. 다음 실행은 확보한 사본을 유지하면서 영향 대상·정확한 주소 복구 단위와 선택한 저장소 처리 대상을 구체화하는 것이다. 전체 Phase Result·한계·근거는 EV-HOST-005에 기록했다.

## 16. 실행 준비1~3 결과 (2026-11-23 21:19 KST)

사용자는 VMnet10이 Lab 전용이며 일시 재연결을 허용한다고 확인했다. [EV-HOST-006](../../evidence/EV-HOST-006/metadata.md)에 이 USER_CONFIRMATION을 런타임 관측과 분리해 기록하고, 같은 소유 범위 질문을 반복하지 않는다.

관리자 읽기45건 중41건이 성공했다. 실제 Startup은 attacker4/gateway1/victim4/sensor8GiB 합17GiB이며 모두 고정 메모리다. Maximum1TiB를 할당량으로 합산하지 않는다. 등록 VM4대의 ID/Saved 상태는 전후 같고, DVD장치0개·network-first boot를 관측했지만 게스트 OS 설치/부팅은 미검증이다. 사본 현재VMCX4개의 Compare-VM은 동일ID가 이미 등록됐다는 예외로 BLOCKED였다. 원본 삭제·재등록·ID 변경으로 우회하지 않았다. 원본/사본32파일·ACL 등8검사는 비교 전후 통과했다.

[복구 절차](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md), [VMnet10 전환 단위](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md), [한정 P0 예산](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)을 구체화했다. native 도구의 host attachment 제외와 Windows IPv4만 제거하는 임시 진단을 구분하고, 정확한 원복 순서·주소 재충돌 방지·다른 VMnet/공용 서비스 영향 시 중단 조건을 정의했다. 이번에는 GUI/주소/adapter/registry/service/vSwitch/VM 상태를 변경하지 않았다.

최신 C:free50.3273GiB / I:81.8439GiB / host free RAM36.3592GiB다. 작은 관측 세션의 예산과 중단 조건을 실제 메모리 기준으로 계산하고, OS 설치·패키지/IDS/SIEM 작업을 제외했다.4VM 세션 설계 예시의 C:시작 기준65.25GiB와 비교하면 약14.9227GiB 부족하다. 이 값은 승인된 영구 운영 최소값 또는 이미 적용한 quota가 아니다. 단일gateway의 자원 비교가 충족돼도 실제 기동·부팅·가시성 gate가 PASS인 것은 아니다.

다음 실제 단위는 native VMnet10 설정의 현재값/Apply 영향을 확인해 정확한 host attachment 차분을 적용할 조건을 검토하는 것이다. 이후 승인 네트워크·기존 NIC·Connectivity→Routing→Firewall→Mirroring→tcpdump 순서를 유지한다. HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED이며 AI for Security·Security for AI·인텔리전스 기능의 downstream runtime 성공으로 승격하지 않는다.

## 17. Native VMnet10 읽기 사전 확인 결과 (2026-11-23 21:34~21:45 KST)

[EV-HOST-007](../../evidence/EV-HOST-007/metadata.md)에서 설치된17.5.2 관리자 편집기의 VMnet10 현재값을 확인했다. Host-only, host 연결 checked, DHCP unchecked, subnet10.77.10.0 / mask255.255.255.0, Apply disabled다. 사용자가 관리자 행 선택과 Cancel 닫기를 수행했으며, 별도 조회에서 편집기 프로세스0개를 확인했다. 체크박스·OK·Apply는 조작하지 않았다.

현재값 관측은 PASS지만, 이번 읽기 화면에서 다른 VMnet·공용 NAT/DHCP 영향 preview를 확인하지 못해 **Apply 영향 범위는 BLOCKED**다. 비활성 Apply를 향후 적용의 영향 보장으로 해석하지 않는다. 관리자 창 입력은 Windows 권한 경계로 거부됐고, 재시도·우회하지 않았다.

전후 각12조회 중 성공11항목은 동일했고, PersistentStore route1건은 같은 NotFound로 미검증이다. 네트워크 원본/사본4쌍·기존 registry export/manifest 해시도 일치했다. 이는 제한된 관측 비교이며 전체 호스트의 연속 불변이나 실제 복원/전환 성공은 아니다. 비교를 마친 뒤 이 계획·전환 문서·새 증거를 갱신했다.

다음 단위는 [VMnet10 전환 절차](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)의 host 연결 한 항목에 대한 편집 전후 차분·Apply 영향 확인이다. 영향 확인이 안 되면 적용을 보류한다. 소유 범위/일시 재연결 허용은 이미 확보했고 현재값도 확인됐으므로 같은 질문·조사를 반복하지 않는다. 승인 아키텍처·저장소 보존 조건과 HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED를 유지한다. IDS/SIEM·AI 기능의 downstream runtime 단계는 진행하지 않았다.

## 18. VMnet10 pending 편집·취소와 적용 범위 검토 (2026-11-23 21:52~21:56 KST)

[EV-HOST-008](../../evidence/EV-HOST-008/metadata.md)에서 사용자 조작으로 host 연결 한 항목을 미적용 해제했다. 상단 Custom/Host Connection `-`, 하단 Host-only 선택·host unchecked·DHCP unchecked·기존 subnet/mask, Apply enabled를 함께 관측했다. pending 화면에서도 영향 preview를 확인하지 못해 기존 중단 조건에 따라 Apply 없이 Cancel로 폐기했다.

편집 전/중/취소 후 각12조회 중 성공11항목과 명시 원본10파일 해시가 같았다. PersistentStore route는 반복 NotFound로 미검증이다. 실제10.77.10.1 점유는 해소되지 않았고 실제 전환·복구·가시성을 PASS로 올리지 않았다.

공용서비스의 현재 구성 참조는 NAT=VMnet8, DHCP=VMnet1/8이다. 실제 Apply의 재시작·연결 영향은 미검증이다. 같은 GUI 확인을 반복하지 않고 [별도 변경안](VMNET10_NATIVE_APPLY_CHANGE_REVIEW_2026-11-23.md)에 잠재 공용서비스 재연결·UI 표시·정확한 undo/중단/사후 검증을 구체화했다. 미승인 제안이며 기존 VMnet10 전용 허용을 확대하지 않는다. HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED와 AI·IDS/SIEM downstream 선행 조건을 유지한다.

## 19. 직접 Windows Computer Use 실행 시도 (2026-11-23 22:23~22:27 KST)

후속 사용자 지시를 직전의 구체 단일 변경안 진행 권한으로 해석하고, [EV-HOST-009](../../evidence/EV-HOST-009/metadata.md)에 원문·해석을 분리했다. 같은 허용 질문을 반복하지 않고 공식 Windows Computer Use `@oai/sky`로 편집기 실행·Change Settings·관리자 창 읽기를 직접 수행했다.

최신 스크린샷 기반 VMnet10 행 클릭1회 후에도 VMnet0 선택이 유지돼 선택 효과를 확인하지 못했다. Checkbox/Apply/OK/닫기 입력·대체 권한 우회는0회다. 원인은 NOT VERIFIED이며 과거 Orca의 명시적 UIPI 오류를 새 도구 원인으로 단정하지 않는다. 마지막 조회에서 편집기는 열려 있었다.

전후13조회에서 실측12항목과 한정 SCM 이벤트 NO_MATCH1건이 같다.10.77.10.1/24 점유는 미해소이며 HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED를 유지한다. 현재 다음 조건은 [TRB-005](../09-troubleshooting/TRB-005-COMPUTER-USE-ADMIN-INPUT.md)의 검증 가능한 관리자 Computer Use 입력 기능이다. 사용자 허용 부족으로 되돌리거나 같은 조건의 입력/계획 확인을 반복하지 않는다. 이 조건이 제공되면 기존 단일 전환안과 가시성 선행 순서를 이어간다.

## 20. VMware 현재 기준과 먼저 진행할 작업 (2026-11-24 후속)

사용자는 허니팟·Gingerbread를 후속 계획에 반영하되 **승인 주소·관리 경로 정합화와 패킷 가시성 검증을 먼저** 진행하도록 지시했다. 아래는 EV-NET-009 시점의 기준점이며, 이후 실제 변경은 새 증거로 갱신한다. 11~19절의 Hyper-V/VMnet 전환 이력이나 미확인 상태를 현재 작업으로 반복하지 않는다.

| 확인된 범위 | 근거와 한계 |
|---|---|
| 플랫폼 | ADR-013의 기존 VMware Workstation17.5.2 사용. 플랫폼 선택을 재승인받거나 Hyper-V 구축을 재개하지 않음 |
| 역할·라우팅 | [EV-NET-008](../../evidence/EV-NET-008/metadata.md): gateway가 두 zone의 `.1` 소유, sensor는 관리+무L3 monitor·forwarding0. 현재 주소의 역할 이전 단위만 PASS |
| 현재 프로파일 방화벽 | EV-NET-009: 두 guest6개 default-drop hook, 실제 flow12개·차단 counter·영구 include·owned timer 해제 확인으로 해당 D 단위 PASS |
| 남은 게이트 | EV-NET-009 시점 `GATE-FW-01=BLOCKED`: `.20.50/.30.100`과 승인 `.20.20/.30.20` 차이, Windows `.10.10` 관리 경로, 임시 NAT SSH·기존 Agent `.10.30` 예외가 남음. `GATE-NET-01/GATE-MIRROR-01` 및 IDS/SIEM 후속은 BLOCKED |

다음 실행은 기존 WP-04를 아래 순서로 마무리한다. 이 문서 수정 자체는 아래 작업의 실행·성공 증거가 아니다.

1. **승인 주소·관리 경로 정합화:** 보호 사본·현재 MAC/interface·route·nft hash와 관리 복구 경로를 확인하고 attacker/victim을 승인 고정 주소로 맞춘다. 주소 변경에 대응하는 정확한 허용 규칙·반환 경로와 신규 인증·양성/음성 counter를 대조한다. Windows `.10.10` 경로와 승인 SIEM 목적지를 확인하고, 기존 `.10.30` Agent나 유일 NAT SSH를 근거 없이 끊거나 최종 승인으로 승격하지 않는다. 기존 CIDR·VM 역할은 바꾸지 않는다.
2. **패시브 가시성:** 선행 연결·라우팅·방화벽 조건을 확인한 뒤, 무L3 monitor의 IPv4/IPv6/link-local 부재·UP·forwarding0을 재확인한다. victim과 monitor에서 제한된 같은 무해 flow를 수집하고 sensor MAC이 아닌 제3자 유니캐스트·요청/응답·식별자/seq/payload·시간을 대조한다. 실제 PCAP의 전체 record 경계·SHA·수집 명령·capture flag 복구를 남긴다. victim은 받았지만 monitor에서 보이지 않으면 NET FAIL, 시험 조건·권한이 없어 비교하지 못하면 BLOCKED다. 기존 router PCAP이나 promiscuous flag만으로 PASS를 주지 않는다.
3. **Core P0/P1 완료:** 실제 패킷 가시성 이후 Suricata→룰/EVE→PCAP→같은 PCAP의 Snort→Wazuh 전 경로→조사·오탐·튜닝·재시험을 기존 게이트 순서대로 검증한다. 현재 주소의 진단과 승인 주소의 gate 인수는 구분한다. 이 결과 전에는 아래 확장 설치나 연구 실험으로 우선순위를 바꾸지 않는다.

## 21. 허니팟·Gingerbread 후속 확장안 — DRAFT / P0·P1 이후

이 절은 향후 설계·평가 계획이다. **OpenCanary 설치, 미끼 서비스 공개, shadow 생성·라우팅, AI 자동 차단은 이번 작업에서 수행하지 않는다.** 필수 P0/P1 게이트와 각 확장에 필요한 Core 근거·AI 안전경계가 충족된 후 착수하며, 논문·프로젝트의 기능이나 연구 성과를 우리 runtime PASS로 기록하지 않는다.

### 21.1 단계와 설계 경계

| 순서 | 후속 작업 | 착수·검증 조건 |
|---|---|---|
| H1 경량 victim 미끼 | 기존 승인 victim 안에서 OpenCanary를 후보로 검토. 필요한 서비스1개부터 포트 충돌·binding·권한·자원·복구 범위를 설계 | P0/P1 선행 인수 후 실제 버전/digest 고정과 구문검증. 기존 SSH·표적 서비스·gateway nft·sensor 역할을 보존하고 승인 Attack→Victim 범위에서만 접근 |
| H2 기존 SOC 근거 연결 | 미끼 원본 이벤트를 동일 flow의 실제 Suricata/EVE·PCAP·Wazuh 기록 및 조사서에 연결 | timestamp/5-tuple, PCAP SHA/frame, 관측된 SID/rev·EVE ID, honeypot event ID, Agent/Manager/Indexer/Dashboard 참조 대조. 실제 없는 경보·패킷·이벤트를 생성해 연결하지 않음 |
| H3 Gingerbread 격리 shadow | 정적 미끼 설계부터 검토하고, 확인된 시험 client의 요청을 격리된 Lab shadow로 보내는 별도 실험안 작성 | 새 DESIGN-ISSUE와 ADR에서 shadow의 격리·session 식별·반환/중단·원본 영향·자원·권한·평가를 결정한 뒤에만 구현. 현재4 VM/3 zone·패시브 IDS·기존 gateway 경계를 계획만으로 변경하지 않음 |

[OpenCanary 공식 저장소](https://github.com/thinkst/opencanary)는 여러 프로토콜의 경량 미끼 서비스를 제공한다. 초기 후보는 victim의 필요한 서비스로 한정한다. 선택 기능인 portscan은 iptables를 변경하므로 현재 nftables 경계를 보존할 초기 범위에서 제외한다. Windows Docker의 host-network 가정을 그대로 가져오거나 sensor에 허니팟을 배치하지 않는다.

[Gingerbread 원논문 v1](https://arxiv.org/html/2611.07611v1)은 애플리케이션 소스로 계획한 정적 미끼와, 공격자로 확인한 client의 후속 요청을 격리 shadow로 보내는 구성을 평가한다. 원본 피해와 shadow에서의 성공을 별도로 측정하며, 확인 전 원본에 도달하는 요청은 남는 위험이다. runtime LLM responder를 더한 구성의 독립적인 우월성을 입증한 연구로 해석하지 않는다. 이 구조를 참고하되 우리 성능·보호 효과는 별도 시험 전 NOT VERIFIED다.

인터넷에 미끼를 열거나 외부 공격자를 유인하지 않는다. 가짜 secret·무해한 marker·허가 Lab 트래픽만 사용하고 실제 자격증명·운영 데이터를 shadow에 복제하지 않는다. 외부 유출·횡이동과 관리망 접근은 차단한다. 탐지·AI 판단만으로 IP를 자동 차단하거나 gateway를 inline AI 프록시로 바꾸지 않는다. shadow 전달도 별도 ADR의 통제된 실험 범위와 명시적 정책을 따라야 한다.

### 21.2 행위·정답·출처와 자체 Copilot 보호

- **AI 사용 여부:** 미끼 접근·요청 속도·payload 패턴·User-Agent만으로 AI 공격자를 확정하지 않는다. runtime의 actor 유형은 근거가 없으면 `UNKNOWN`으로 남기고 관측된 행위와 신뢰도·반증을 별도로 기록한다. 허가된 시험의 ground truth는 사람이 정한 run manifest·실제 실행 주체/도구/모델 기록으로 고정하며, 모델의 자기 주장이나 탐지 점수를 정답으로 사용하지 않는다.
- **출처:** 조작한 이벤트/PCAP·논문 수치·합성 데모는 `SYNTHETIC` 또는 외부 연구 주장으로 분리한다. 인위적 Lab 시나리오에서도 실제 capture/collector가 수집한 자료만 `RUNTIME`으로 선언하고 시나리오 생성 출처를 따로 남긴다. 출처 미상은 `UNKNOWN`이며 RUNTIME 선언 자체가 gate PASS는 아니다.
- **자체 Copilot:** 미끼 응답·공격자 header/payload·raw log·shadow 문서는 비신뢰 증거다. 화면에서는 escape하고 원본 hash/참조와 분리하며, 시스템 지시·실행 명령·RAG 승인 지식으로 자동 승격하지 않는다. provider 전송 전 민감정보 검사, 읽기 전용 도구 allowlist·인가·호출예산, 출력 검사와 사람 검토를 유지한다. 로그에 적힌 URL·명령을 자동 방문/실행하거나 미끼 지시로 방화벽·모델 정책을 바꾸지 않는다. 정상 로그와 간접 주입 시험쌍을 함께 통과해야 한다.

### 21.3 평가와 산출물

아래는 설계할 측정 항목이며 목표치·결과가 아니다. 실행 전에 정상/의심/허가 공격셋과 보류셋·판정 기준·반복 수·시간/자원 예산을 고정한다.

| 평가 축 | 우리 Lab에서 남길 근거 |
|---|---|
| 정상 사용자 영향·오탐 | 정상 요청 중 잘못 의심·전달·차단한 비율과 분모, 실제 업무 성공률. 공용 IP/NAT·동일 session 식별의 오귀속도 별도 시험 |
| 지연·운영 영향 | 응답 p50/p95·timeout·CPU/RAM·로그량, 탐지/확정/전달 시각과 그 전 원본에 도달한 요청 수. 정상 경로·Core 수집 중단 여부 |
| 원본 대 shadow | 허가 Lab의 원본 victim 서비스와 shadow 각각의 파일/marker·상태·로그를 독립 대조. shadow에서의 성공을 원본 침해나 공격 무력화와 혼동하지 않음 |
| AI for Security·Security for AI | 행동 가설·조사 인용·불확실성의 정확도, 비신뢰 로그 주입·가짜 secret·미승인 도구 실행 통제, 정상 업무 유지 |
| 재현·근거 연결 | run/session/trace ID, rule·모델·prompt·미끼 버전, PCAP/EVE/미끼/Wazuh 참조와 SHA, 실제 측정/합성/외부 연구 구분. 없는 자료는 NOT VERIFIED |

첫 산출물은 작은 설계·위협모델·평가 manifest와 연결 계약이다. 이후 H1/H2의 실제 로그·PCAP·조사·정상/공격 재시험을 확보하고, H3는 별도 설계 결정을 따라 원본/shadow 대조 실험으로 진행한다. 성과가 없거나 측정이 부족하면 FAIL/BLOCKED와 원인을 남긴다. LLM 실시간 응답·대규모 shadow 운영·새 VM/클러스터를 기본 요구로 추가하지 않는다.

### 21.4 이번 계획 변경의 Phase Result

Phase: 허니팟·Gingerbread 후속 계획 반영  
Status: PASS — 계획 문서의 갱신 범위. 확장 runtime는 BLOCKED

- Completed / Changes: ADR-013 현재 기준·EV-NET-009 한정 결과와 남은 선행 작업, H1→H2→H3·안전 경계·평가를 이 문서에 반영. 기존 과거 실측은 보존.
- Runtime Values: 새 조회·설치·VM/서비스/네트워크·AI 모델 변경 없음. 허니팟과 shadow 동작은 NOT VERIFIED.
- Tests / Evidence: AGENTS·README·기존 계획·실제 evidence·원논문·공식 프로젝트 대조, 문서 diff와 링크 검증. 연구 결과를 우리 gate로 승격하지 않음.
- Issues / Gate: 승인 주소·관리 경로와 실제 패시브 packet visibility가 우선. 확장 설치·실험은 필수 P0/P1과 필요한 별도 설계 결정 후 진행.
- Git: main 기반 `3db8b8af434e824f664f72f4a31957a8afa9f00d`, 신규 커밋 없음. 수정 대상은 이 계획 문서1개.
- Next Phase: 현재 승인 주소·관리 경로 정합화와 같은 flow의 victim/monitor PCAP 대조를 먼저 완료한다.

## 참고 자료

- [보안뉴스 기사](https://www.boannews.com/news/articleView.html?idxno=144704): RAG·패킷 증거·환각 제어·Agent 실습 흐름.
- [OWASP LLM01:2025](https://genai.owasp.org/llmrisk/llm01-prompt-injection/): 비신뢰 콘텐츠 구분, 권한 제한, 출력 검증과 고위험 조치 승인.
- [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework): 목적과 위험에 맞춘 AI 설계·평가·운영의 참고 자료. 완전 준수나 인증을 주장하지 않는다.
- [Gingerbread 원논문 v1, arXiv:2611.07611](https://arxiv.org/abs/2611.07611): 정적 미끼·격리 shadow와 원본/shadow 영향의 분리 평가. 외부 연구이며 우리 Lab의 runtime 증거가 아니다.
- [Thinkst OpenCanary 공식 저장소](https://github.com/thinkst/opencanary): 후속 victim 미끼의 후보 자료. 도입·설치·운영 완료를 뜻하지 않는다.
- 저장소 AGENTS.md, 00_PROJECT_DEFINITION_V2, HLD/LLD/구현계획, docs/ai/01-architecture-decision.md. 충돌 시 AGENTS.md가 우선한다.
