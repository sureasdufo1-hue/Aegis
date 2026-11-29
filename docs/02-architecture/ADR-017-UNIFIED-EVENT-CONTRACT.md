# ADR-017 — UnifiedSecurityEvent의 단일 공통 계약

Date: 2026-11-25, Asia/Seoul  
Status: **ACCEPTED — A안**  
Decision authority: 현재 대화 사용자의 **A안 승인(8domain·UUIDv4·숫자 severity)**. 이 기록은 전달받은 승인 내용을 나타내며 정확한 승인 시각이나 원문 인용 문구를 새로 추정하지 않는다.  
Supersedes: [ISSUE008](DESIGN-ISSUE-008-UNIFIED-EVENT-CONTRACT.md)에 나열한 domain·trace ID·severity·category·추가 필드의 상충 계약.  
History: [후보017](ADR-CANDIDATE-017-UNIFIED-EVENT-CONTRACT.md)은 승인 전 DRAFT 그대로 보존한다.

## 승인된 결정

| 항목 | 새 공통 이벤트의 계약 |
|---|---|
| `event.domain` | `NETWORK`, `HOST_ENDPOINT`, `AI_SECURITY`, `IDENTITY`, `APPLICATION`, `CLOUD`, `DATA_SECURITY`, `ORCHESTRATION`의 정확한8개 |
| `aegis.trace_id` | trusted caller가 명시한 canonical 소문자 UUIDv4. source ID와 구분한다. 모델/validator가 누락 ID를 자동 생성하지 않는다. |
| `event.severity` | JSON integer1~10, 저장 `long`. 문자열·float·bool coercion 금지. source 수치 또는 별도 검토한 source profile의 명시 변환만 사용하며 누락 심각도의 기본값을 만들지 않는다. |
| `event.category` | JSON `list[str]`, 비어 있지 않은 명시 분류. scalar 자동 감싸기·자유 문장의 추정 분류 금지. 모델 내부에서는 immutable tuple로 보관하고 wire에서는 배열로 직렬화한다. |
| 추가 필드 | Pydantic `extra='forbid'`, 저장 `dynamic: strict`. 검토되지 않은 필드는 거부한다. |

수치1~10은 LLD가 정의한 **프로젝트 제약**이다. [공식 ECS8.11 Event Fields](https://www.elastic.co/guide/en/ecs/8.11/ecs-event.html)는 `event.severity`를 source별 numeric `long`으로 설명하며 이 범위를 강제하지 않는다. 같은 공식 문서에서 category는 keyword mapping의 배열이다. 프로젝트의 세부 event.type·risk score 타입 등과 공식 ECS 전체의 차이를 이 다섯 항목의 승인만으로 모두 해소했다고 주장하지 않는다.

## 원문·시각·실제값 보존

[ADR-015](ADR-015-RAW-EVENT-REFERENCE.md)의 `sha256:<64 lower-hex>` keyword+기존 manifest와 [ADR-016](ADR-016-TIMESTAMP-AUTHORITY.md)의 source/producer/receiver/acknowledgement 분리는 유지한다. source timestamp·필수 IP·ID·severity·risk/confidence·성공/실패를 관측 없이 생성하지 않는다. score·outcome·rule 등 전체 공통 필수값의 실제 근거가 없으면 fragment를 전체 이벤트로 승격하지 않는다. source/destination·host/user/threat 등 조건부 자료는 없을 때 생략하고 임의 주소나 ATT&CK 분류를 채우지 않는다.

새 모델의 기본 dump/repr는 `event.original`을 제외한다. 원문을 포함한 wire export는 명시적 선택이 필요하며 그 선택 자체는 인가가 아니다. archive seal/manifest 결속·raw export 정책·DLP·목적지 권한은 호출 경계에서 별도로 확인해야 한다. schema 검증은 raw UTF-8/SHA 일치와 공통 구조만 확인하며 manifest나 source mapping의 승인·ONLINE freshness·실제 저장을 증명하지 않는다.

## 선택적 구현 경로

[unified_event.py](../../analyzer/unified_event.py)는 공통 strict 모델과 `compose_unified_event(base_fields, additions)`, `validate_unified_event_bytes(document)`, `unified_event_mapping()`을 제공한다. 기존 source fragment에 명시적인 추가값을 deep merge하되 기존 source 값의 타입/값을 변경하지 못한다. 원문은 검토된 base에서만 받아 additions에서 주입하지 못한다. base에 없는 source 발생/생성/수신 시각·IP/port/transport·원문 참조/provenance/drift flag도 additions로 보충하지 못한다. 모델 재복사·재직렬화 경계도 재검증하며 `model_construct`의 무검증 경로를 거부한다. 매핑은 numeric coerce를 끄고 잘못된 날짜/IP를 숨기지 않으며 `_source` 원문 보존을 명시한다. 이 모듈은 파일·네트워크·clock·ID 생성·계정·인덱스를 조작하지 않는다.

이는 전체 공통 필드 계약의 선택적 새 경로이며 기존 parser/fragment를 일괄 교체하지 않는다. 향후 AI 전용 확장 필드·모든 source profile·실제 schema migration은 해당 계약을 명시적으로 추가·인수해야 한다.

## 저장소·이행·원복 경계

승인된 Elasticsearch 통합 이벤트 저장과 Primary SIEM인 Wazuh의 Wazuh Indexer/OpenSearch를 구분한다. 제품·port·data stream/alias·계정·mapping을 실제 목적지별로 확인하며 둘을 대체하거나 병합하지 않는다. 이 ADR은 새 제품 기동·기존9200 재할당·새 backend 배치 승인이 아니다.

기존 raw EVE·PCAP·Manager/Indexer 문서·역사 trace ID·봉인 evidence·기존 mapping을 소급 변환하거나 덮어쓰지 않는다. 새 destination이 필요한 경우 복구·충돌 검토 후 별도 적용 절차를 따른다. 원복은 새 경로 중단과 직전 read 경로 복귀이며 생성 결과가 불확실한 문서·실패 receipt·원문 보관은 삭제하지 않는다. 기존 원 EVE→Manager UTF-8 **FAIL**은 보존한다.

## 구현 상태와 후행 인수

후속 확인: [EV-REPO-019](../../evidence/EV-REPO-019/metadata.md)의 구현 묶음 로컬370 PASS·2 SKIP을 확보했다. 아래 최초 소스 작성 시점의 미실행 기록을 보존하며 실제 저장·권한·전체 SIEM 인수는 여전히 별도다.

계약 충돌의 승인 결정은 해소됐다. 소스·시험 소스·mapping helper를 준비하되 이번 구현 차수에서는 시험·import/compile·원격 저장·계정 생성·운영 적용을 실행하지 않는다. 문서 변경 전 dirty 사본/해시는 private `runtime/store-contract-2026-11-25/schema-preimages-01/`에 배타 생성했다.

후행 검증은8domain·UUIDv4·수치 경계·array·extra·누락 실제값 거부, 복사/직렬화 우회, 원문 UTF-8/SHA·manifest·시각 보존, target schema·권한 정/음성·실제 create/readback과 실패 receipt를 포함한다. 모델·설정·승인 문서가 있다는 사실로 PASS를 선언하지 않는다. 새 기능·운영 인수는 **BLOCKED / NOT VERIFIED**, 전체 SIEM/E2E/Release와 기존 정식 gate9 PASS/5 BLOCKED는 유지한다.
