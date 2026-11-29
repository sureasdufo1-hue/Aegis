# ADR-016 — 원천 발생 시각과 수집·색인 관측의 분리

Date: 2026-11-25 (Asia/Seoul)  
Status: **ACCEPTED — 안 A의 시각 데이터 계약 결정**  
Decision authority: 현재 대화 사용자의 명시적 답변 **“A안 승인: 발생·수집 시각 분리 (권고)”**.  
Approval receipt observed: **2026-11-25 06:37:02 UTC / 한국15:37:02**. 사용자 답변 수신 후 Root가 도구 시계로 확인한 관측 시각이다. 원 메시지의 전송 시각이나 실제 승인 순간을 이 정밀도로 추정하지 않는다.  
Proposal history: [ADR 후보016](ADR-CANDIDATE-016-TIMESTAMP-AUTHORITY.md), SHA-256 `1e0a3e1c9af14e8379883793f8510d336430c5bf5214ed3cff0b30c4e18336d6`. 후보의 DRAFT 원문은 승인 전 이력으로 보존한다.  
Issue: [DESIGN-ISSUE-007](DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md).  
Implementation / actual storage / query / runtime acceptance: **BLOCKED — NOT VERIFIED; 별도 구현·후행 시험 필요**.

## 승인 결정과 대체 범위

후보016의 **제안 A**를 채택한다. 발생·producer 생성·adapter 수신·writer 응답 관측을 각각 구분한다. 이 결정은 [Schema05](05_SECURITY_EVENT_SCHEMA.md)의 구조도·§12·unknown-event 예시, [LLD](../03-design/08_LOW_LEVEL_DESIGN.md)의 timestamp 기본값 예시와 [구현계획 §36](../04-deployment/10_IMPLEMENTATION_PLAN.md)의 무조건적인 현재시각 ±10분 해석 중 아래 계약과 충돌하는 부분을 대체한다.

| 값 | 승인된 producer / 의미 | 누락·오류 처리 |
|---|---|---|
| `@timestamp` | 검증된 원천 이벤트/패킷 발생 시각을 UTC로 변환한다. 기존 `NormalizedAlert.timestamp`·`SourceObservation.source_timestamp`의 의미를 유지한다. | 현재시각·현재연도·수집시각으로 대체하지 않는다. 누락·불명 offset·서로 충돌하는 source 값은 거부한다. |
| `event.created` | 원천 producer가 실제로 제공한 최초 생성 시각이 있을 때만 별도 보존한다. | receiver의 현재시각이나 `@timestamp`를 복사해 만들지 않는다. 원천 값이 없으면 생략한다. |
| `event.ingested` | 새 adapter가 해당 입력을 수신한 시점에 한 번 관측한 UTC다. 원천 발생 시각과 별개다. | 실제 receiver 관측 없이 생성·수집 성공으로 표시하지 않는다. |
| 색인 acknowledgement 관측 | 실제 writer 응답을 받은 시각과 index/document ID를 별도 저장 receipt에 기록한다. | 응답 미수신·실패는 저장/조회 PASS가 아니다. `@timestamp`를 덮어쓰지 않으며 receipt는 저장소 내부 commit 시각의 증명이 아니다. |

source에서 변환한 값과 receiver에서 새로 관측한 값을 혼동하지 않는다. 예시 timestamp나 현재시각 default factory로 원천 필드의 누락을 채우지 않는다. 이 ADR은 완전한 ECS 문서·모든 source adapter의 구현 완료를 뜻하지 않는다.

## ONLINE과 OFFLINE_REPLAY

- 입력 모드는 trusted caller가 `ONLINE` 또는 `OFFLINE_REPLAY`로 명시한다. 오래된 입력을 자동으로 replay로 전환하지 않는다. 모드는 writer context/receipt에 보존하며 임의의 새 ECS 필드를 추가하지 않는다.
- `ONLINE`: 실제 `event.ingested`와 원천 `@timestamp`의 차이에 **±600초** 조건을 적용한다. 경계 밖 입력은 원본을 보존하고 거부/격리 사유를 기록한다. 경계 안이라는 사실만으로 시계 동기화·처리 지연 목표·탐지 성공을 입증하지 않는다.
- `OFFLINE_REPLAY`: 역사 원천 시각을 그대로 유지하며 현재시각 ±600초 조건으로 거부하지 않는다. replay context를 보존한다. 온라인 신선도·실시간 성능 PASS로 승계하지 않는다.
- Schema12의 **5초 비교**는 producer가 명확하고 실제로 존재하는 두 값이 있을 때만 계산한다. 누락된 `event.created`를 복사해 이 비교를 만들어내지 않는다. 계산한 차이를 독립 관측 없이 NTP clock skew나 host 간 성능 수치로 확정하지 않는다. 기존 시계 동기화 요구·실측 조건은 유지한다.

## 구현·마이그레이션·원복

승인된 계약에 따라 strict adapter/writer와 온라인·replay 처리를 구현할 수 있다. 새 경로는 기존 index·EVE·Manager·PCAP·봉인 evidence를 덮어쓰거나 시각을 소급 보정하지 않는다. 실제 mapping/저장/재조회는 선택적 새 경로에서 구현·시험하고 각 범위의 원문·receipt를 보존한다.

원복은 새 adapter/write 경로 중단과 직전 read 경로 복귀다. 실패 사본·신규 보관 원문·receipt를 삭제하지 않는다. 승인만으로 원복 실행이나 저장 성공을 주장하지 않는다.

## 후행 인수와 남은 차단

source 발생·producer 생성·수신 관측·색인 응답 분리, timezone·정밀도, 온라인 ±600초 경계·미래 입력·오래된 ONLINE 거부·명시 replay, 원문 bytes/SHA roundtrip, 실제 저장·재조회를 각각 시험해야 한다. 사용자 지시의 구현 우선 순서에 따라 새 시험은 후행하며 현재 결과는 **NOT VERIFIED**다.

[DESIGN-ISSUE-005](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 원 EVE와 Wazuh Manager full_log UTF-8 차이 **FAIL**은 이 계약으로 해소되지 않는다. 기존 실측·합성·소스 회귀 결과를 새 writer의 PASS로 승계하지 않는다. 전체 SIEM/E2E/Release와 정식 gate 원장은 변경하지 않는다.

## 유지하는 기준

승인 VMware 구조·4역할·3zone·주소·무L3 passive sensor·Default Deny, 고정 Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, [ADR-015](ADR-015-RAW-EVENT-REFERENCE.md)의 원문 hash keyword·manifest·PII/secret/인가 정책을 유지한다. 새 서비스·DB·port는 추가하지 않는다.

## 현재 판정

**데이터 계약 충돌은 승인 결정으로 해소됐다.** 구현·실제 수집/저장/조회·시간 조건·원복·전체 인수는 별도 검증 전 **BLOCKED / NOT VERIFIED**다.
