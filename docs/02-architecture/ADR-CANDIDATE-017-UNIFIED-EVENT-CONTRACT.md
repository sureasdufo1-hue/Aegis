# ADR-CANDIDATE-017 — UnifiedSecurityEvent의 단일 필드 계약

Date: 2026-11-25, Asia/Seoul  
Status: **DRAFT — NOT APPROVED**  
Decision authority: 사용자 결정 대기. 일반적인 “진행해” 지시를 아래 상충 규약 중 하나를 선택했다는 승인으로 간주하지 않는다.  
Related issue: [DESIGN-ISSUE-008](DESIGN-ISSUE-008-UNIFIED-EVENT-CONTRACT.md)  
Decision: **NONE. A/B 모두 미적용.**

## 결정해야 할 범위

전체 UnifiedSecurityEvent에 적용할 domain·trace ID·severity·category·추가 필드 정책을 확정하고 상충하는 Schema05·LLD·구현계획의 해당 표현만 정합화한다. 원천 시각/원문 참조는 이미 승인된 [ADR-015](ADR-015-RAW-EVENT-REFERENCE.md)·[ADR-016](ADR-016-TIMESTAMP-AUTHORITY.md)을 따른다. 새 IDS/SIEM·VM·zone·서비스·제품 업그레이드·저장소 대체 승인은 포함하지 않는다.

## 근거와 충돌 위치

| 결정 항목 | 충돌하는 문서 위치 |
|---|---|
| domain 열거형 | [구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) L542/L557의8개 ↔ [Schema05](05_SECURITY_EVENT_SCHEMA.md) L177–189/L1999–2002의9개 ↔ [HLD](07_HIGH_LEVEL_DESIGN.md) L1276–1288/L1595의 다른9개 |
| trace ID 형식 | 구현계획 L558 UUIDv4 ↔ Schema05 L329 `tr-YYYYMMDD-[8hex]`; LLD L1323의 예시는 양쪽과 다름 |
| severity 타입/범위 | [LLD](../03-design/08_LOW_LEVEL_DESIGN.md) L432/L471/L530 정수·1~10 ↔ Schema05 L291/L1830/L2005의5단계 keyword |
| category JSON 형태 | 구현계획 L566/LLD L429 배열 ↔ Schema05 L287/L1826의 scalar 예시 |
| 미정의 필드 | LLD L390 `extra='forbid'` ↔ L444 `extra='allow'`; Schema05 L1966 `dynamic: strict` |

행 번호는 이번 읽기 전용 검토 시점의 위치다. 우선순위 문서에 구체적인 값이 있다는 이유만으로 충돌을 조용히 해소하지 않는다. 승인되면 후보를 보존하고 별도 ACCEPTED ADR에 사용자 결정과 좁은 supersession 범위를 기록한다.

## A안 — 구현계획·LLD를 정합화한 계약 (권고)

| 필드/정책 | 새 이벤트에 적용할 규약 |
|---|---|
| `event.domain` | 정확히 `NETWORK`, `HOST_ENDPOINT`, `AI_SECURITY`, `IDENTITY`, `APPLICATION`, `CLOUD`, `DATA_SECURITY`, `ORCHESTRATION` 중 하나 |
| `aegis.trace_id` | UUIDv4. 기존 원천 ID와 구분하고 trusted ingress가 생성한 경우 그 생성 근거를 보존한다. 다른 형식의 역사 ID를 제자리 치환하지 않는다. |
| `event.severity` | JSON integer, `bool`·문자열·float coercion 금지, 프로젝트 범위1~10. source가 제공한 수치 또는 명시적으로 검토된 source별 변환표만 사용한다. 누락값의1·MEDIUM 등 기본 주입과 문자 등급의 임의 숫자 변환은 금지한다. 범위 밖 source severity의 변환 규약이 없으면 거부/격리한다. |
| `event.category` | JSON `list[str]`. scalar 자동 감싸기나 소스 문구의 임의 ECS 분류를 하지 않는다. 새 source profile에서 검토한 category만 허용한다. |
| 미정의 필드 | Pydantic `extra='forbid'`와 저장 mapping `dynamic: strict`. 필요한 확장 필드는 명시 모델/매핑과 검토를 거쳐 추가한다. |

권고 이유: 최신 구현계획의8domain/UUIDv4를 유지하고 LLD의 수치 mapping과 구현 모델을 일치시키며, array category·strict 경계를 명시할 수 있다. 다만 Schema05의9domain/문자 심각도/trace 표현과 HLD의 분류표를 정합화해야 하는 **계약 변경 결정**이다. 승인 없이 적용할 수 없다. 수치1~10은 LLD의 프로젝트 제약이며 아래 공식 ECS가 이 범위를 강제한다고 주장하지 않는다.

## B안 — Schema05의9domain·문자 심각도 계약

| 필드/정책 | 새 이벤트에 적용할 규약 |
|---|---|
| `event.domain` | 정확히 `NETWORK_SECURITY`, `HOST_SECURITY`, `WEB_SECURITY`, `IDENTITY_SECURITY`, `AI_SECURITY`, `DATA_SECURITY`, `AGENT_SECURITY`, `RESPONSE_SECURITY`, `AUDIT_SECURITY` 중 하나 |
| `aegis.trace_id` | `tr-YYYYMMDD-[8자리 소문자 hex]`. 날짜·식별자 생성 근거를 trusted ingress에서 명시하고 역사 trace ID를 재작성하지 않는다. |
| `event.severity` | 정확히 `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` 중 하나인 keyword 문자열. 명시적 source mapping이 없으면 기본값·추정 등급을 채우지 않는다. |
| `event.category` | A안과 같은 `list[str]`; 단일 문자열 예시는 새 wire 계약의 배열로 정합화한다. source별 허용 분류는 명시한다. |
| 미정의 필드 | A안과 같은 `extra='forbid'`·`dynamic: strict` |

장점: 현재 Schema05의 본문·필드 사전·validator 예시와 기존5단계 Severity 표현을 많이 유지한다. 영향: 구현계획의8domain/UUIDv4와 LLD의 numeric severity mapping을 변경해야 한다. 문자열 `event.severity`는 공식 ECS8.11의 numeric 타입과 다르므로 ECS 타입과 동일하다고 표기할 수 없다. 프로젝트 호환 profile임을 명시하고 관련 consumer/mapping을 함께 맞춰야 한다.

## 두 안에 공통으로 유지할 계약

- **원천 사실:** 누락 source timestamp·불명 offset·필수 IP를 현재시각·현재연도·관리 주소 등으로 보충하지 않는다. source severity·risk/confidence·성공/실패 결과도 만들어내지 않는다. 필요한 실제값이 없는 자료는 완전한 UnifiedSecurityEvent로 인수하지 않고 이유와 허용된 원문 참조를 보존한다.
- **원문:** ADR-015의 `sha256:<64 lower-hex>` keyword와 기존 manifest, 실제 UTF-8 bytes/SHA를 유지한다. raw 승인·PII/secret 정책 없이 export하지 않는다. 마스킹 산출물을 원래 bytes와 같다고 주장하지 않는다. 승인된 안전 원문과 출처가 결속된 새 경로에서 실제 저장·재조회를 검증한다.
- **시각:** ADR-016의 원천 `@timestamp`, producer 제공 시에만 `event.created`, 실제 receiver 관측 `event.ingested`, 별도 색인 응답 receipt를 유지한다. ONLINE ±600초와 명시 OFFLINE_REPLAY를 구분하며 역사 입력을 자동으로 현재 수집으로 승격하지 않는다.
- **추적/ID:** pipeline 생성 trace와 source event ID를 분리하고, ID가 있다는 이유로 동일 사건 연결·인과관계가 입증됐다고 표시하지 않는다. 문서 충돌 예시나 과거 ID를 소급 정리하지 않는다.
- **호환성 범위:** 이번 결정은 나열한 계약 충돌을 해소하는 범위다. `event.type`의 프로젝트 세부 유형·공식 ECS 값, source별 category/수치 변환과 domain 간 매핑은 명시 profile을 검토해야 한다. 공식 ECS 준수 전체를 이 ADR 승인만으로 선언하지 않는다.
- **실측 분리:** `RUNTIME` 선언·정상 응답·개발자 callback·manifest만으로 현재 수집/실측 성공을 판정하지 않는다. 코드·합성 회귀·역사 증거·새 실측 인수를 구분한다.

## 공식 ECS8.11 확인과 프로젝트 규약의 차이

[Elastic 공식 ECS8.11 Event Fields](https://www.elastic.co/guide/en/ecs/8.11/ecs-event.html)를 이번에 조회했다. `event.category`는 keyword로 색인되지만 JSON 값은 배열이다. `event.severity`의 타입은 `long`이며 source별 수치 의미를 따른다. **공식 ECS는 여기서1~10 범위를 정하지 않는다.** A안의 범위는 LLD에 있는 프로젝트 제약이다. 공식 `event.original`은 `_source`에서 재조회할 수 있도록 보존하고 색인 및 doc_values를 비활성화하는 형태다.

공식 문서 확인이 프로젝트 고정 schema version·승인 ADR-016의 시각 producer 의미를 조용히 바꾸는 근거는 아니다. 프로젝트의 custom 필드·분류와 공식 ECS 필드 규약의 차이를 문서와 profile에 표시한다. 이 문서 조회는 실제 Lab API나 mapping 동작 시험이 아니다.

## 저장 backend의 경계 — A/B 공통, 새 배치 결정 아님

[구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) L188의 Elasticsearch8.19.20 및 L587–594/L1380–1384의 통합 이벤트 저장 경로와, Primary SIEM인 Wazuh4.14.7의 Wazuh Indexer/OpenSearch 경로는 별개다. [Wazuh Compose](../../wazuh/docker/docker-compose.yml) L11–12/L25–26에 loopback9200과 OpenSearch 설정이 존재한다. 포트 번호·API 유사성만으로 같은 제품/저장소라고 해석하지 않는다.

현재 [writer](../../analyzer/ecs_store.py) L3–5는 OpenSearch API를 참조하며 `require_alias=true`인 기존 alias에만 새 문서를 요청한다. 이 코드를 이미 승인된 Elasticsearch data stream 전체 구현이라고 부르거나, 기존 Wazuh alias가 자동으로 존재한다고 가정하지 않는다. 실제 backend identity·제품 버전·인증서·destination·mapping·alias/data stream 구조·계정 권한을 명시적으로 준비해야 한다. data stream용 backing index 명칭·권한·`require_alias` 호환성도 destination별로 별도 인수한다.

두 제품을 대체·병합하거나 새 Elasticsearch를 기동·기존9200을 재할당·Wazuh 기존 문서를 변환하는 작업은 이 후보의 승인 범위가 아니다. 승인된 구성 내 준비와 명시 backend 구분은 진행할 수 있으나 실제 배치 선택과 충돌 해결은 별도 검토한다.

## 승인 후 구현·마이그레이션·원복

1. 사용자 결정 receipt를 ACCEPTED ADR로 기록한다. 후보 DRAFT와 기존 문서는 history로 보존한다. Schema05·LLD·구현계획의 관련 enum/type/ID/extra 표와 JSON 예시를 좁게 정합화한다.
2. 승인 계약의 strict 전체 모델·명시 source profile·strict mapping을 구현한다. 필수 실제값의 근거·생성 권위가 없으면 완전한 문서 생성을 거부한다. 기존 fragment API와 전체 schema 인수를 혼동하지 않는다.
3. read-only dashboard와 create-only writer의 최소권한을 분리하고 raw export/DLP·대상 schema 확인을 적용한다. 정책 callback이 존재한다는 사실만으로 인가 인수를 하지 않는다.
4. 충돌하는 기존 인덱스 타입을 제자리 변경하지 않는다. target의 alias/data stream을 실제 확인하고 새 destination 적용·이행이 필요한 경우 복구 사본과 검토된 변경 절차를 마련한다. 자동 reindex·덮어쓰기·삭제·ID 재작성은 하지 않는다.
5. 원복은 새 경로 중단과 직전 read 경로 복귀다. 실패 receipt·원문 사본·신규 생성 문서는 보존하고 create 응답 불확실성을 성공/재시도로 숨기지 않는다. 기존 원 EVE→Manager UTF-8 FAIL과 sealed evidence는 바꾸지 않는다.

## 구현 묶음 후 인수 기준

- 선택한 domain enum, trace 형식, severity 타입/범위, category 배열과 extra 거부의 정/음성 회귀.
- 누락/잘못된 source 시각·필수 IP·severity·risk/confidence·결과를 기본값으로 채우지 않는 시험.
- ADR-015/016의 원문 bytes/SHA·manifest 결속, producer 시각과 실제 수신/응답 receipt 분리.
- 실제 backend/목적지·CA/hostname·최소권한·mapping/alias 또는 data stream의 대조. 읽기 계정의 write 거부, 허용 scope 밖 raw export/조회 거부.
- 실제 새 문서 생성 후 정확한 ID/backing destination의 재조회 일치,409 보존, timeout·권한 거부·조회 누락의 실패 receipt.
- 신규 동작이 기존 EVE·PCAP·역사 index/문서·원장·VMware/IDS 버전에 영향을 주지 않았다는 범위별 증거.

후행 인수의 실행·증거 전에는 PASS를 선언하지 않는다. 현재는 후보 작성만 수행했으며 시험·계정 생성·원격 저장·운영 변경은 없다. 전체 SIEM/E2E/Release는 기존처럼 BLOCKED다.

## 요청할 사용자 결정

**A안(권고): 구현계획의8domain·UUIDv4 + LLD의 수치 severity1~10 + category 배열·추가 필드 거부** 또는 **B안: Schema05의9domain·날짜형 trace·5단계 문자 severity + category 배열·추가 필드 거부** 중 하나를 선택한다. 결정 전에는 schema에 독립적인 권한·원문 보존 준비만 진행한다.
