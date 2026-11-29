# DESIGN-ISSUE-008 — UnifiedSecurityEvent 필드 계약 충돌

Date: 2026-11-25, Asia/Seoul  
Status: **RESOLVED — 공통 필드 계약 충돌은 승인 ADR-017 A안으로 해소**  
Decision: 사용자의 A안 승인에 따른 [ADR-017](ADR-017-UNIFIED-EVENT-CONTRACT.md). [후보017](ADR-CANDIDATE-017-UNIFIED-EVENT-CONTRACT.md)은 승인 전 DRAFT로 보존한다. 아래 Original Design과 승인 전 차단 이유는 역사 기록이다.  
Scope: 전체 UnifiedSecurityEvent의 domain·trace ID·severity·category·추가 필드 정책과 새 저장 매핑. 기존 실측 증거·VMware 구조·IDS/SIEM 제품과 고정 버전을 변경하는 요청이 아니다.

## Original Design

다음 위치는 2026-11-25 이번 읽기 전용 검토에서 관측한 문서 행 번호다. 서로 다른 표현이 있는 사실을 기록하며, 예시 코드가 승인 규범을 대체한다고 해석하지 않는다.

| 항목 | 문서의 서로 다른 계약 |
|---|---|
| domain | [구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) L542, L557은 `NETWORK`, `HOST_ENDPOINT`, `AI_SECURITY`, `IDENTITY`, `APPLICATION`, `CLOUD`, `DATA_SECURITY`, `ORCHESTRATION`의8개다. [Schema05](05_SECURITY_EVENT_SCHEMA.md) L177–189, L1999–2002는 `NETWORK_SECURITY`, `HOST_SECURITY`, `WEB_SECURITY`, `IDENTITY_SECURITY`, `AI_SECURITY`, `DATA_SECURITY`, `AGENT_SECURITY`, `RESPONSE_SECURITY`, `AUDIT_SECURITY`의9개다. [HLD](07_HIGH_LEVEL_DESIGN.md) L1276–1288, L1595는 다시 `network`, `threat`, `ai_gateway`, `ai_dlp`, `rag`, `agent`, `hitl`, `response`, `audit`라는 별도9개 분류를 쓴다. |
| trace ID | 구현계획 L558은 UUIDv4 강제와 누락 시 주입이다. Schema05 L329는 `tr-YYYYMMDD-[8자리 hex]`다. [LLD](../03-design/08_LOW_LEVEL_DESIGN.md) L1323–1328의 `tr-8f92a1042` 예시는 양쪽 정규식과 일치하지 않는다. |
| severity | LLD L432, L471, L530은 정수·숫자1~10 매핑이다. Schema05 L291, L1830, L2005는 `INFO/LOW/MEDIUM/HIGH/CRITICAL` keyword다. 같은 저장 필드의 `long`과 `keyword`를 동시에 적용할 수 없다. |
| category | 구현계획 L566은 `[network, intrusion_detection]`, LLD L429는 `List[str]`다. Schema05 L287, L1826은 keyword와 단일 문자열 예시다. keyword라는 색인 타입 자체로 JSON scalar/array 형태가 결정되지는 않는다. |
| 추가 필드 | LLD L390의 API 보안 규범은 `extra='forbid'`인데 같은 문서 L444의 UnifiedSecurityEvent 예시는 `extra='allow'`다. Schema05 L1966은 `dynamic: strict`를 요구한다. |

## Observed Problem

현재 [ECS adapter](../../analyzer/ecs.py) L68–78은 스스로 `ECS_FIELD_FRAGMENT_NOT_UNIFIED_EVENT_OR_STORAGE_ACCEPTANCE`와 `complete_schema_validated=False`를 선언한다. L239–253이 원문·시각·일부 좌표를 작성할 뿐 전체 도메인·필수 필드 모델은 아니다. [저장 writer](../../analyzer/ecs_store.py)는 이 fragment의 새 문서 생성·재조회 계약을 제공하지만 전체 schema·정책·실제 mapping 검증을 대신하지 않는다.

이 상태에서 전체 모델이나 운영 매핑을 임의로 확정하면 한 문서의 유효한 입력이 다른 계약에서는 거절되거나 의미가 바뀐다. 숫자 심각도·위험도·신뢰도를 채우기 위한 기본값은 실제 관측 근거를 만들지 않는다. 기존 숫자/문자 타입이 있는 인덱스의 제자리 변경은 migration과 재조회 결과에도 영향을 준다.

## Root Cause

Schema05·HLD·LLD·구현계획의 발전 과정에서 같은 필드에 대해 최종 선택을 명시한 승인 ADR이 없다. 승인 [ADR-015](ADR-015-RAW-EVENT-REFERENCE.md)는 원문 hash keyword/manifest 충돌, [ADR-016](ADR-016-TIMESTAMP-AUTHORITY.md)은 시각 producer 충돌만 해소한다. 이 두 승인을 도메인·심각도·ID의 승인으로 확대할 수 없다. [AGENTS](../../AGENTS.md)의 conflict rule에 따라 자동 선택하지 않는다.

## Proposed Change

[ADR 후보017](ADR-CANDIDATE-017-UNIFIED-EVENT-CONTRACT.md)에 검토 가능한 두 계약을 제시한다. **A안은 구현계획의8domain/UUIDv4와 LLD의 numeric severity를 정합화하는 권고안**, B안은 Schema05의9domain/문자 심각도/날짜 trace ID를 채택하는 안이다. 두 안 모두 category array와 추가 필드 거부, ADR-015/016, 누락 관측값의 비조작, 기존 증거 보존을 포함한다. 승인 전에는 어느 안도 코드·저장 mapping의 새로운 기준으로 적용하지 않는다.

저장 제품은 혼합하지 않는다. 구현계획 L188·L587–594·L1380–1384는 Elasticsearch8.19.20의 통합 이벤트 저장을 명시한다. [기존 Wazuh Compose](../../wazuh/docker/docker-compose.yml) L11–12·L25–26은 별도의 Wazuh Indexer/OpenSearch를 사용하고 호스트 loopback9200을 바인딩한다. Primary SIEM인 Wazuh를 Elasticsearch로 대체하거나 Wazuh Indexer를 Elasticsearch라고 이름만 바꾸는 결정을 하지 않는다. 실제 destination·backend identity·기존 alias/data stream·port·인증서·권한은 후행 관측과 검토가 필요하다. 이번 ADR의 A/B는 새 backend 배치 승인이 아니다.

## Requirement Impact

- 통합 schema의 producer/consumer·source adapter·실증 전용 UI·저장 mapping을 하나의 명시적 계약에 맞춰야 한다.
- source severity와 normalized severity, source event ID와 pipeline trace ID를 구분한다. 변환 규약이 없으면 추정하지 않고 실패 사유를 보존한다.
- 필수 risk/confidence/outcome/rule 등에 실제 근거가 없으면 값을 발명하지 않는다. 전체 모델 인수와 fragment 수용을 구분한다.
- source unknown·synthetic·runtime 선언만으로 실측 승격하지 않는 기존 provenance 정책을 유지한다.

## Security Impact

strict 모델과 strict mapping은 알려지지 않은 필드의 무심한 편입을 막는다. 하지만 모델·callback·설정 파일의 존재는 실제 계정의 최소권한이나 raw export/DLP 인수 증거가 아니다. 계정·정책·권한 음성 시험은 별도다. 원문·자격·PCAP payload를 오류 응답이나 공개 evidence에 넣지 않는다.

## Test Impact

구현 묶음 완성 후 승인된 domain·trace·severity 경계와 category 배열, 추가 필드 거부, 누락 실제값 거부, 원문 UTF-8/SHA와 source 시각 보존, 매핑 일치·정확한 새 문서 재조회, 권한 정/음성 사례를 검증해야 한다. 후보 작성이나 기존 local55시험을 이 새 범위의 PASS로 사용할 수 없다.

## Migration Impact

승인 뒤 새 경로만 선택적으로 적용한다. 기존 원본 EVE/PCAP·봉인 evidence·Manager 문서·역사 trace ID·기존 인덱스를 재작성하거나 소급 변환하지 않는다. 기존 필드 mapping이 충돌하면 새 검토된 target과 명시 migration 계획이 필요하며 자동 reindex·alias 전환·삭제는 금지한다. 원복은 새 경로 중단과 직전 read 경로 복귀이고 실패 receipt·새 원문 보관은 남긴다.

## Current Result

공통 필드 계약 결정은 **ADR-017 A안 승인으로 해소**됐다. 승인 후 strict 공통 소스와 시험 소스·mapping helper, 관련 문서의 좁은 정합화를 준비했다. 기존 dirty 문서 사본은 `runtime/store-contract-2026-11-25/schema-preimages-01/`에 배타 생성했다. 시험/import/compile·실제 서비스·계정·인덱스·네트워크 변경은 수행하지 않았으므로 기능·운영 인수는 **BLOCKED / NOT VERIFIED**다. 정식 gate 원장과 기존9 PASS/5 BLOCKED는 유지한다.
