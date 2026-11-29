# DESIGN-ISSUE-007 — 이벤트 발생 시각과 ECS 수집 시각의 권위

Date: 2026-11-25 (Asia/Seoul)  
Status: **RESOLVED — 시각 데이터 계약 충돌은 승인 ADR-016으로 해소**  
Decision: [ADR-016](ADR-016-TIMESTAMP-AUTHORITY.md)의 안 A; 사용자 **“A안 승인: 발생·수집 시각 분리 (권고)”**.  
Historical reason: SOURCE-OF-TRUTH CONFLICT. 아래 Original Design은 승인 전 상충 표현의 이력이다.  
Implementation / runtime acceptance: **BLOCKED / NOT VERIFIED** — 새 ECS adapter/writer·실제 수집/저장/조회·온라인/replay 시간 조건은 개별 구현·후행 시험이 필요하다. 계약 결정과 기존 parser의 원천 시각 검증을 구분한다.

## Original Design

- [Schema §8](05_SECURITY_EVENT_SCHEMA.md): `@timestamp`는 MUST인 **이벤트 발생 시각**이며 원천 로그 timestamp에서 매핑한다.
- 같은 Schema §12는 `@timestamp`를 Elasticsearch에 **색인된 공식 시각**으로 설명한다. §4의 구조도에는 Event Ingestion Time이라고 적혀 있다.
- [LLD §18](../03-design/08_LOW_LEVEL_DESIGN.md)는 Suricata `timestamp`를 UTC로 변환해 `@timestamp`에 매핑한다.
- [구현계획 §36](../04-deployment/10_IMPLEMENTATION_PLAN.md)은 MOD-ING-002의 `@timestamp`에 현재시각 ±10분 검증을 요구한다.

## Observed Problem / Root Cause

발생·수집·색인 시각을 하나의 필드 설명에서 혼용한다. 역사 PCAP의 패킷 시각을 현재시각으로 바꾸거나 온라인 수집 시간창으로 무조건 거부하면 재현·타임라인의 의미가 손실된다. 반대로 source 시각만 확인했다고 수집 시간·지연 검증을 통과시킬 수도 없다.

이번 [source parser 수정](../04-deployment/STRICT_SOURCE_COORDINATES_EXECUTION_2026-11-25.md)은 기존 `NormalizedAlert.timestamp`에 명시된 원천 시각을 검증한다. Snort packet epoch와 microseconds, 또는 명시 offset ISO를 UTC로 변환하며 현재시각을 발명하지 않는다. ECS writer·색인·필드 정의는 변경하지 않았다. 이 한정 수정으로 상충하는 ECS 정의를 결정했다고 주장하지 않는다.

## Approved Decision — ADR-016

[승인 ADR-016](ADR-016-TIMESTAMP-AUTHORITY.md)은 `@timestamp`를 검증된 원천 발생 시각의 UTC 값으로 확정했다. `event.created`는 producer가 실제 제공한 생성 시각만 보존하고, `event.ingested`는 새 adapter의 실제 수신 시점 UTC 관측으로 구분한다. 색인 응답의 관측 시각과 index/document ID는 별도 저장 receipt에 기록한다. 현재시각·현재연도·수집시각으로 원천 발생 시각을 대체하지 않는다.

trusted caller가 ONLINE/OFFLINE_REPLAY 모드를 명시한다. ONLINE은 실제 수신 관측과 원천 발생 시각의 ±600초 조건을 적용하며, OFFLINE_REPLAY는 역사 시각을 유지하고 이 온라인 창으로 거부하지 않는다. 5초 비교는 producer가 명확한 두 실제 값이 있는 경우만 계산한다. 후보016의 DRAFT 이력과 기존 parser·실패 증거는 보존한다.

이 결정으로 **계약 충돌은 해소**됐으며 해당 좁은 범위의 writer 구현을 진행할 수 있다. 실제 기능·시간창·저장/재조회 인수는 아직 **NOT VERIFIED**다. 승인 수신 후 Root의 도구 시계 관측은 2026-11-25 06:37:02 UTC / 한국15:37:02이며 메시지의 정확한 전송/승인 시각을 추정한 값이 아니다.

## Requirement / Security / Test / Migration Impact

- Requirement: 원천 시각·원문·PCAP 참조 보존, UTC 정렬과 수집 지연 통제를 각각 입증해야 한다.
- Security: 현재시각 대체로 오래된 공격을 새 공격으로 보이게 하거나, 미래·재전송 이벤트를 잘못 상관분석하는 것을 방지한다.
- Test: 역사 packet epoch, 명시 timezone, 수집 시각·지연·온라인 허용창·offline replay를 분리해 시험한다. 로컬 parser의 80개·소비자 60개 회귀는 전체 ECS 시간 의미의 인수가 아니다.
- Migration: 기존 EVE·Manager·PCAP·색인 문서를 덮어쓰거나 시각을 소급 보정하지 않는다. 필요한 변경은 versioned mapping·명시적 migration·원복으로 검토한다.

승인 VMware 구조·주소·센서 역할·고정 보안 제품 버전은 이 issue에서 변경하지 않는다. EVE→Manager 원문 차이 FAIL과 전체 SIEM/E2E/Release의 기존 BLOCKED는 유지한다. ADR 승인·문서 정합화를 새 코드나 저장의 실측 PASS로 해석하지 않는다.
