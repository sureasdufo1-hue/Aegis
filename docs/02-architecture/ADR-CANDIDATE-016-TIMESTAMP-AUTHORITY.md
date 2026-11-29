# ADR 후보 016 — 원천 발생 시각과 수집·색인 관측의 분리

Date: 2026-11-25 (Asia/Seoul)  
Status: **DRAFT / NOT APPROVED**  
Issue: [DESIGN-ISSUE-007](DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)  
Implementation: 실제 ECS writer·mapping·시간창 적용은 결정 전 **BLOCKED**.

## 결정이 필요한 이유

[Schema05](05_SECURITY_EVENT_SCHEMA.md)의 §8/Suricata·Snort 매핑은 `@timestamp`를 원천 발생 시각으로 정한다. 같은 문서 §4/12는 수집 또는 색인 시각으로 설명한다. [LLD18](../03-design/08_LOW_LEVEL_DESIGN.md)은 source timestamp를 매핑하고 [구현계획36](../04-deployment/10_IMPLEMENTATION_PLAN.md)은 현재시각 ±10분을 검증한다. 역사 PCAP/원문 재현을 현재시각으로 바꾸거나 온라인 입력과 같은 시간창으로 무조건 거부하면 실제 사건 타임라인을 잃는다. 단순 구현 순서 변경은 이 충돌의 승인 결정이 아니다.

## 제안 A — 발생 시각 유지, 수집 관측 분리

| 값 | 제안 producer / 의미 | 누락·오류 처리 |
|---|---|---|
| `@timestamp` | 검증된 원천 이벤트/패킷 발생 시각을 UTC로 변환한다. 기존 `NormalizedAlert.timestamp`·`SourceObservation.source_timestamp`의 의미를 유지한다. | 현재시각·현재연도·수집시각으로 대체하지 않는다. 누락/불명 offset/서로 충돌하는 source 값은 거부한다. |
| `event.created` | 원천 producer가 실제로 제공한 최초 생성 시각이 있는 경우만 별도 보존한다. | receiver의 현재시각이나 `@timestamp`를 복사해 만들지 않는다. 원천 값이 없으면 생략한다. |
| `event.ingested` | 새 adapter가 해당 입력을 수신한 시점에 한 번 관측한 UTC다. source 발생 시각과 별개다. | receiver 관측을 실제 실행에서 얻지 못하면 생성·수집 성공으로 표시하지 않는다. |
| 색인 acknowledgement 관측 | 실제 writer의 응답을 받은 시각과 index/document ID를 별도 저장 receipt에 기록한다. `@timestamp`를 색인시각으로 덮어쓰지 않는다. | 응답 미수신·실패는 저장/조회 PASS가 아니다. receipt는 원천 발생 시각이나 저장소 내부 commit 시각의 증명이 아니다. |

이 표는 기존 Schema12의 세 필드 의미와 상충하는 부분을 **승인될 경우에만** 대체한다. 새 서비스·DB·port는 필요하지 않다. `event.created`의 명시적 원천 값과 두 시각의 producer를 혼동하지 않는다.

### 온라인과 offline replay

- 입력 모드는 trusted caller가 `ONLINE` 또는 `OFFLINE_REPLAY`로 명시한다. 입력 시각이 오래됐다는 이유로 자동 replay 전환하지 않는다. 이 선택은 writer context/receipt에 기록하며 새 ECS 필드를 임의 추가하는 승인이 아니다.
- `ONLINE`: 실제 `event.ingested`와 원천 `@timestamp`의 차이에 현재 기준 ±600초 조건을 적용한다. 경계 안이라는 사실은 시계 동기화·처리 지연 목표·탐지 성공을 입증하지 않는다. 경계 밖 입력은 원본을 보존하고 거부/격리 사유를 기록한다.
- `OFFLINE_REPLAY`: 역사 원천 시각을 그대로 보존한다. 현재시각 ±600초 조건으로 거부하지 않으며 replay context를 보존한다. 온라인 신선도 또는 실시간 성능 PASS로 승계하지 않는다.
- Schema12의 5초 비교는 producer가 명확한 두 실제 값이 있을 때만 계산한다. 이 차이를 측정하지 않고 clock skew나 host 간 성능 수치로 보고하지 않는다. 기존 시계 동기화 요구와 실측 조건을 없애지 않는다.

### 예시 — 실제 실행 결과가 아닌 계약 예시

역사 PCAP의 원천 발생 시각이 `2026-11-24T23:20:13.448538Z`이고 다음 날 입력한다면, `@timestamp`는 그 역사 값을 유지한다. `event.ingested`는 실제로 수신할 때 관측한 다음 날 UTC다. ONLINE이면 시간창 밖으로 거부하고, 명시한 OFFLINE_REPLAY이면 역사 입력으로 처리한다. 이 문서의 예시 시각을 런타임 값으로 저장하지 않는다.

## 승인 후 구현 범위

승인 receipt를 ACCEPTED ADR로 기록하고 Schema05·LLD·구현계획의 위 충돌 부분을 같은 결정으로 정합화한다. 그 뒤 strict ECS adapter/writer와 온라인·replay 검사를 구현한다. 새 mapping/문서는 기존 index·원문·PCAP·봉인 evidence를 덮어쓰지 않고, 선택적 새 경로에서 구현·통합 시험한다. 원복은 새 경로 중단과 직전 read 경로 복귀이며 실패 사본·receipt를 보존한다.

필요한 후행 시험은 source 발생/producer 생성/수신 관측/색인 응답의 분리, offset·정밀도, 온라인 ±600초 경계, 미래 입력, 오래된 ONLINE 거절, 명시 replay, 원문 bytes/SHA roundtrip, 실제 저장·재조회다. 승인만으로 이 시험이나 기존 [원문 표현 차이](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)를 PASS 처리하지 않는다.

## 보류 시

원천 시각을 사용하는 offline 관측·조사·보고서와 다른 독립 구현은 계속한다. 실제 ECS writer·시간창 인수만 기존 SOURCE-OF-TRUTH CONFLICT / BLOCKED를 유지한다. 어느 문서가 맞는지 agent가 임의 선택하지 않는다.

## 유지하는 기준

승인 VMware 구조·4역할·3zone·주소·무L3 passive sensor·Default Deny, 고정 Suricata/Snort/DAQ/Wazuh/ATT&CK 버전, ADR-015 원문 hash keyword·manifest·PII/secret/인가 정책과 기존 gate는 바꾸지 않는다.
