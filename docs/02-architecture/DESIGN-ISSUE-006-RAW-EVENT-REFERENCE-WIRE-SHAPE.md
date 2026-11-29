# DESIGN-ISSUE-006 — raw_event_ref 문자열·객체 정의 충돌

Date: 2026-11-25 (Asia/Seoul)  
Status: **BLOCKED**  
Reason: **SOURCE-OF-TRUTH CONFLICT**  
Decision: 승인된 wire 타입을 임의로 선택하지 않는다. 내부 원문 보존과 실제 ECS 저장 매핑을 분리한다.

## Original Design

[공식 구현계획 38절](../04-deployment/10_IMPLEMENTATION_PLAN.md#38-raw-event-preservation-원칙-eventoriginal)·[LLD 18절](../03-design/08_LOW_LEVEL_DESIGN.md#18-parser-specification)·[HLD 13절](07_HIGH_LEVEL_DESIGN.md#13-raw-event-preservation-architecture)은 원시 문자열과 원문 참조·PCAP hash·vendor 식별자를 보존하도록 요구한다. PII/secret 처리는 상위 보안정책의 예외·통제를 그대로 따른다.

## Observed Problem / Verified Cause

같은 [보안 이벤트 스키마](05_SECURITY_EVENT_SCHEMA.md)에 서로 다른 wire 형태가 있다.

| 위치 | 명시된 내용 |
|---|---|
| 공통 필수 필드 표, 원본303행 | `aegis.raw_event_ref`: `keyword`, MUST, 해시 참조 키, 예 `sha256:7f83b165...` |
| 44절, 원본1150–1157행 | 같은 `aegis.raw_event_ref` 아래 `source_type`, `storage_path`, `file_offset`, `line_number`, PCAP 정보·`payload_sha256`의 구조화 객체 |
| JSON 예, 원본1501행 | `raw_event_ref: "pcap:victim_0930.pcap#pkt412"` 문자열 |
| 필드 사전, 원본1803행 | `keyword`, MUST, 원본 증적 해시 키 |

44절을 별도 dereference registry의 설명이라고 명시한 근거가 없다. 상위 구현계획/LLD/HLD와 ADR-013/014에도 이 타입 충돌을 해소하는 결정이 없다. 객체를 그대로 ECS 필드로 내보내거나 문자열을 독단적으로 선택해 적합 PASS로 판정하지 않는다.

## Current Implementation Boundary

[RawEventEvidence](../../analyzer/evidence.py)는 기존 EVE/Snort 파일 reader가 실제 읽은 UTF-8 문자열 전체·LF/CRLF·바이트 SHA/길이·현재 로컬 파일 위치/FD identity를 보존한다. 직접 dict 입력에서는 원문을 재직렬화해 만들어내지 않는다. 기본 모델/API/AI 직렬화에는 새 envelope를 포함하지 않는다.

명시적 `export_evidence()`는 **내부 원문과 관측 참조 metadata**만 반환한다. `aegis.raw_event_ref` 또는 ECS 문서를 생성하지 않으며, 인가·DLP·마스킹 완료를 뜻하지 않는다. 별도의 승인된 저장 매핑·정책 적용·실제 저장/재조회가 필요하다.

로컬 선별 파일의 offset0/현재 host의 FD identity는 그 파일에서 관측한 값이다. 과거 guest 원본의 device/inode/offset을 증명하거나 소급 복사하지 않는다. 최초 파일 길이 안에서 읽었다는 사실도 원자적 파일 snapshot·동시 in-place 변경 불가를 증명하지 않는다.

## Proposed Change / Requirement Impact

[ADR 후보015](ADR-CANDIDATE-015-RAW-EVENT-REFERENCE.md)에 두 형태의 구체적 비교·예시·마이그레이션/검증 조건을 준비한다. **후보는 승인된 기준선이 아니다.**

- 후보A: wire의 해시 문자열을 유지하고 위치 metadata는 기존 증거 manifest에서 키로 연결한다. 완전한 `event.original` 보존 의무는 그대로다.
- 후보B: 구조화 객체를 wire로 택하고 keyword 표·mapping·조회 소비자를 함께 변경한다.

어느 안이든 동일한 최초 원문·위치·hash를 복원하고, 원천과 복사본의 참조를 구분해야 한다. [DESIGN-ISSUE-005](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 EVE/Manager 문자열 차이를 숨기거나 `full_log`를 최초 EVE로 재명명하는 대안이 아니다.

## Security / Test / Migration Impact

새 service·VM·CIDR·port·보안 제품·버전 변경은 없다. raw JSON key 중복·불량 UTF-8·비유한 수 거절과 byte hash 정합, 기본 출력 비노출은 독립적으로 검증할 수 있다. 이는 승인된 5개 parser·Normalizer·실제 ECS 저장/재조회 인수를 대신하지 않는다.

저장 타입 결정 전에는 현재 Elasticsearch/Logstash mapping을 바꾸지 않는다. 후속 승인·구현 시 기존 데이터와 query, source/ref 해석, DLQ·PII 처리와 rollback을 함께 검증한다. raw error callback은 현재 private 진단 전달이며 완성된 영속 DLQ가 아니다.

Gate: **aegis.raw_event_ref wire adapter / 실제 ECS 적합 저장·재조회 BLOCKED**. 내부 reader·원문 보존 회귀만 해당 근거 범위에서 평가한다. 기존 VMware·passive IDS·Wazuh와 고정 버전, 원장 및 이전 증거는 유지한다.
