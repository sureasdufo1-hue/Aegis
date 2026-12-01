# 구현 우선 실행 계획 — 2026-11-25

> **후속 구현:** [관측 사건·호스트 입력·ECS 저장 코드](CORE_CASE_IMPLEMENTATION_2026-11-25.md)를 추가했다. 사용자의 A안 승인을 [ADR-016](../02-architecture/ADR-016-TIMESTAMP-AUTHORITY.md)에 기록해 시각 계약 충돌을 해소했고, 변환·새 문서 저장·재조회·TLS 관리 경로의 선택적 코드를 연결했다. 새 시험·운영 적용은 미실행이다. 전체 스키마·mapping/별칭·최소권한·실제 저장 인수와 원문 표현 차이는 별도다.

상태: **IMPLEMENTATION IN PROGRESS**. 사용자 지시 “검증은 완성 후 몰아서 하고, 지금은 구현부터”를 반영한다. 새 기능의 통합·회귀·실측 시험은 아래 구현 묶음이 준비된 후 수행한다. 코드 작성과 운영 인수를 구분하며, 미실행 시험의 결과는 **NOT VERIFIED**, 해당 인수 gate는 **BLOCKED**로 둔다.

기준: [AGENTS](../../AGENTS.md), [공식 구현계획](10_IMPLEMENTATION_PLAN.md), [LLD](../03-design/08_LOW_LEVEL_DESIGN.md), [요구사항](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md), [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md). 이 문서는 구현 순서의 후속 계획이며 미승인 설계 결정을 대체하지 않는다.

## 유지할 기반과 검증 시점

VMware 기존 4역할·3zone·고정 주소·Default Deny·무L3 passive sensor와 Suricata8.0.6/AF_PACKET·Snort3.12.2.0/libDAQ3.0.27/offline·Wazuh4.14.7·ATT&CK19.2를 유지한다. [Snort 기본 경로 배포](SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25.md)의 canonical3파일·동일4PCAP/27flow 결과를 보존하며 변경 이유 없이 재배포·재시작·동일 시험을 반복하지 않는다.

최종 PCAP→Suricata/Snort→EVE→Wazuh→화면→조사·튜닝 인수는 마지막에 묶는다. 운영 설정을 실제 적용할 때에는 복구 사본·해당 구성의 구문 검사·의존 gate를 그 시점에 충족한다. 패킷 가시성 실패 중 종속 IDS 배포를 진행하거나, 알려진 잘못된 설정으로 서비스를 재시작하지 않는다. 이번 소스 구현은 VM·네트워크·서비스·색인을 변경하지 않는다.

## 구현 순서

현 구현 차수는 1–3의 Core P0/P1에 집중한다. 이 묶음의 A–D 인수 뒤 신규 AI/RAG·CTI/P2 연결과 실제 모델 작업을 별도 구현 묶음으로 진행하고 E를 수행한다. 기존 P0/P1 코드의 증거·인가 결함 수정과 신규 확장 기능 착수를 구분한다.

| 순서 | 구현 묶음 | 구체 산출물 | 경계 / 후속 인수 |
|---|---|---|---|
| 1 / P0 | 원문과 경보의 연결 | 기존 EVE·Snort reader → 명시적으로 승인된 RawArchive → digest별 복수 observation → 외부 seal receipt. 경보 ID·engine·출처를 원문 참조에 결속한다. 오류·예산 초과는 완료 receipt를 만들지 않는다. | 기본 원문 노출·현재시각 대체·실측 출처 추정 금지. ADR-016에 따라 ECS field fragment·create-only 저장 코드를 추가했으며 실제 mapping·저장/조회 인수는 후행한다. |
| 2 / P0·P1 | 조사·판정·보고서 연결 | 같은 사건의 원문·PCAP/SHA·SID/rev·관련 사건·판정 사유를 연결하고, 정상/합성/실측/미확인 출처를 보존한다. 보고서의 발명 기본값을 제거한다. | MTTD/MTTR·피해서비스·capture 방식·침해 성공·ATT&CK를 근거 없이 채우지 않는다. 원문 열람은 별도 인가 경계를 유지한다. |
| 3 / P0·P1 | 남은 사례의 입력·집계 지원 | 기존 정찰·웹 corpus를 재사용할 시나리오 목록, 기대값, 증거 연결과 인증 실패/성공 수집 경로를 준비한다. Wazuh·gateway JSON envelope·audit source adapter와 웹27flow 기대값 카탈로그를 추가했다. | source adapter·저장 코드의 존재와 실제 수집 인수를 구분한다. 운영 경로는 검증/적용 전 비활성이다. 새로운 인증 시도는 잠금·ban·관리 세션 안전 조건 확인 뒤 통합 시험에서 수행한다. 연결 횟수를 인증 실패로 세지 않는다. |
| 4 / Core 인수 후 | AI for Security 분석 경로 연결 | 기존 orchestrator·SIEM tool·RAG·보고서 코드를 연결해 근거 ID·불확실성·추천 조치를 반환한다. 실제 모델 호출 전에 provenance와 tool 권한 계약을 연결한다. | 필수 P0/P1 인수 선행. AI 출력은 제안이다. 모델·RAG 기술 선택과 임계값의 미승인 항목은 결정 전 보류한다. 로컬 합성 결과를 실제 AI 운영 인수로 올리지 않는다. |
| 5 / Core 인수 후 | Security for AI 보호 경로 연결 | 기존 입력 검사·DLP·RAG 문서 hash/승인/유효기간/ACL·도구 인가·HITL·감사를 연결하고 AI 장애 시 Core SOC 독립 동작을 유지한다. | 필수 P0/P1 인수 선행. 자동 차단 권한 확대·망/제품 변경 금지. 무해 입력과 mock/실제 모델 평가를 분리해 최종 시험에 준비한다. |
| 6 / 묶음별 통합 검증 | 해당 코드 동결 후 일괄 시험·증거 발행 | 1–3 구현 뒤 A–D, 4–5 구현 뒤 E를 수행하고 실패 원인을 수정한다. 성공한 범위만 evidence와 gate에 반영한다. | 기존 9개 최소조건 PASS/5개 BLOCKED는 새 구현으로 승계·승격하지 않는다. 전체 Release는 모든 필수 인수 후 결정한다. |

허니팟·Gingerbread·신규 CTI 확장은 필수 P0/P1 뒤의 후속 항목으로 유지한다. 새 VM·port·DB·broker·클러스터를 이번 구현에 추가하지 않는다.

## 승인된 시각 계약과 남은 저장 인수

[DESIGN-ISSUE-007](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)의 계약 충돌은 사용자가 승인한 [ADR-016 A안](../02-architecture/ADR-016-TIMESTAMP-AUTHORITY.md)으로 해소했다. `@timestamp`는 원천 발생 시각, `event.created`는 실제 producer 값만, `event.ingested`는 실제 수신 관측이다. ONLINE ±600초와 명시 OFFLINE_REPLAY를 분리한다. 색인 응답 관측은 별도 receipt다.

이 결정에 따라 변환 field fragment·명시적 archive→저장 연결·기존 별칭에 새 문서만 생성하는 writer·재조회/TLS transport를 코드로 구현했다. 완전한 UnifiedSecurityEvent의 모든 도메인·mapping 설치/기존 별칭·최소권한·실제 저장/조회·시간창의 실측 인수는 **BLOCKED / NOT VERIFIED**다. 계약 승인이나 source 구현을 이 인수의 PASS로 바꾸지 않는다.

[DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 원 EVE와 Wazuh Manager full_log UTF-8 차이는 기존 **FAIL**로 보존한다. 새 로컬 archive는 reader가 본 bytes의 사본이며, native Agent 경로에 원문 보존을 배포했다거나 기존 실패를 해소했다고 주장하지 않는다.

## 1차 구현 범위

1. `analyzer/ingestion.py`: EVE·Snort의 명시적 offline 입력을 bounded batch로 소비하고 `RawArchive.add/finalize`에 연결한다. 경보별 참조와 trusted seal을 반환한다. 같은 digest의 여러 관측을 유지한다.
2. `analyzer/main.py`: 이미 정책·권한 검사를 구성한 호출자가 archive를 명시한 경우만 새 경로를 사용한다. 기존 CLI에 저장 승인 flag나 항상 허용하는 guard를 추가하지 않는다.
3. `dashboard/incident_report_generator.py`와 보고서 화면: 근거 없는 성능·서비스·Hyper-V/무손실 기본값을 미검증 값으로 바꾸고 무조건적인 위협 입증·조치완료 초기 표시를 제거한다. 호출자가 명시적으로 전달한 값은 보존한다. 생성기는 여전히 SYNTHETIC scenario_template이며 실제 사건 조사·판정 어댑터 구현 완료가 아니다.
4. 해당 오류·경계·기본 비노출·caller 호환성 회귀 소스를 함께 준비한다. 이번 차수에서는 시험을 실행하지 않는다.

RawArchive의 기존 정책·Windows ACL guard를 우회하지 않는다. source_path를 원격 fetch나 임의 파일 접근 지시로 해석하지 않고, 승인된 입력만 호출자가 지정한다. 원문을 일반 API·화면·AI serialization에 자동 추가하지 않는다. 실패한 partial package를 삭제·덮어쓰기·자동 재채택하지 않는다.

## 구현 후 한 번에 수행할 시험

| 순서 | 시험 묶음 | 판정에 필요한 관측 |
|---|---|---|
| A | 변경한 소스의 회귀와 계약 | 정상·malformed·참조 변조·중복 관측·예산·권한 거부·기본 원문 비노출·보고서의 미측정 값 |
| B | 원문·저장·조회 | framing 포함 bytes/SHA/manifest/seal, 재개방, 승인된 ECS mapping의 실제 저장/재조회, 원 EVE와 Manager 원문의 별도 identity |
| C | 탐지 사례 통합 | 자원/복구·가시성 선행 조건 → 필요한 구성 검사 → 정찰/정상/웹/허용된 인증의 PCAP→EVE→같은 Wazuh 문서 |
| D | 화면·조사·튜닝 | API 문서와 실제 GUI 대조, 14단계 조사·판정, 정상 오탐 감소와 양성 탐지 유지, 필요한 목적별 commit과 증거 |
| E | AI·Release | mock/실제 모델 구분, DLP/RAG/tool/HITL 음성 시험, AI 장애 시 Core 생존성, secret·복구·문서·전체 gate 검토 |

새 code의 존재·구문상 정상·기존 시험 결과만으로 A–E를 PASS 처리하지 않는다. 실패한 필수 항목을 마지막 보고에서 누락하지 않는다.

## Phase Result

Phase: 구현 우선 재계획과 1차 offline 원문·보고서 소스 연결  
Status: BLOCKED — 새 기능 운영 인수는 시험 미실행. 계획·소스 변경은 아래 범위로 기록한다.

### Completed

구현 순서·연결 지점·미승인 저장 경계·후행 시험 묶음을 정리했다. 1차 소스의 실제 변경 목록과 정적 검토 관측은 [구현 기록](IMPLEMENTATION_FIRST_CHANGELOG_2026-11-25.md)에 연결한다.

### Runtime Values

새 VM/SSH/IDS/모델/API/색인 실행 없음. 기존 [Snort009](../../evidence/EV-SNORT-009/metadata.md)와 [정식 gate](../05-testing/MASTER_GATE_STATUS_2026-11-25.md)는 과거 관측 시각의 한정 결과다.

### Tests

새 회귀·native·실측·통합 시험: **NOT VERIFIED / 미실행**. 사용자의 구현 우선 지시에 따라 후행한다. 변경 diff의 사람/agent 검토는 시험 실행·운영 인수가 아니다.

### Evidence

새 실측 PASS evidence는 발행하지 않는다. 변경 전 source 사본과 구현 목록은 private `runtime/implementation-first-2026-11-25/`에 보존하며 비밀정보·원문 dataset을 공개하지 않는다.

### Issues

시각 계약 결정은 완료했으며 해당 코드의 시험, 실제 원문 저장/재조회, 잔여 catalogue, GUI·조사·튜닝·AI·독립 복구/최종 인수는 남아 있다. 전체 요구를 source 연결만으로 완료했다고 표현하지 않는다.

### Changes

이번 순서 조정은 코드 구현과 통합 시험의 시점을 바꾼다. 승인 architecture·주소·버전·보안정책·구성 적용 전 검사·게이트 의존성은 유지한다.

### Git

Branch: `main`  
Commit: 새 stage/commit/push 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d` — 기존 HEAD이며 새 구현을 포함하는 commit이 아니다.

### Gate

새 기능 인수: **BLOCKED**. [정식 gate 원장](../../evidence/runtime-gates.json)의 기존 9개 최소조건 PASS / 5개 BLOCKED는 변경하지 않는다. 전체 Release: **BLOCKED**.

### Next Phase

후속 구현 기록의 미구현 Core 항목과 전체 schema/최소권한·mapping 준비를 계속한다. 새 코드의 운영 적용은 후행 인수 전 자동 활성화하지 않는다. Core 구현 묶음이 준비되면 A→D를 수행하고, 해당 인수 뒤 신규 AI 확장 묶음을 구현·E 시험한다.
