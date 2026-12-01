# 저장 대상·매핑·권한의 준비 계약

> 후속 로컬 확인: [EV-REPO-019](../../evidence/EV-REPO-019/metadata.md)의 묶음370 PASS·2 SKIP. 실제 서버의 role/FLS·TLS·저장 인수는 미수행이다. 아래 준비 시점의 미실행 기록과 구분한다.

2026-11-25. 이 폴더는 **준비용**이다. 계정·role·alias·index·template를 만들거나 기존 데이터를 변경하는 실행 스크립트와 자격 증명을 포함하지 않는다. `analyzer/store_target.py`는 입력 descriptor를 비교하는 순수 코드이며 실제 서버·TLS·권한을 관측하지 않는다. 구현만으로 PASS나 운영 배포를 선언하지 않는다.

## 명시적 대상과 승인 범위

호출자는 `TargetSpec`에서 backend, 승인된 정확한 버전, HTTPS origin, 기존 alias와 정확한 backing index, 별도 reader/writer principal과 role, 검토자·검토 시각·만료 시각·명시적 fragment 검토 참조를 제공한다. backend는 `ELASTICSEARCH`와 `WAZUH_INDEXER_OPEN_SEARCH` 중 명시한다. 한쪽을 다른 제품으로 간주하거나 제품을 자동 교체하지 않는다. 버전은 `latest`가 아니라 실제 승인 pin을 입력한다. Wazuh 버전4.14.7과 내장 Indexer의 OpenSearch 버전을 동일한 숫자로 추측하지 않는다.

`fragment_mapping()`은 기존 ECSFragment가 현재 생성하는 필드만 포함한다. top-level과 object의 `dynamic`은 `strict`다. 원문은 `_source`에 유지하고 `event.original`의 색인·doc values는 비활성화한다. raw ref는 ADR-015의 hash keyword, 시간은 ADR-016의 발생·명시 생성·실제 수신 분리를 유지한다. 전체 UnifiedSecurityEvent가 아니며, domain·severity·category·trace를 임의로 채우지 않는다.

후속 승인 ADR-017을 구현하는 `analyzer/unified_event.py`의 전체 mapping/validator는 `TargetSpec.contract=UNIFIED_CONTRACT`로 명시적으로 선택한다. `mapping_for_contract(contract)`와 `mapping_sha256(contract)`가 선택한 계약을 반환한다. 전체 계약에서 fragment 문서를 받아 누락 필드를 채워 주지 않는다. mapping 선택만으로 전체 문서나 운영 인수를 주장하지 않는다. 기존 `fragment_review_reference` 이름은 호환성을 유지하며 선택한 schema 계약의 검토 참조를 뜻한다.

검토자가 pin한 `mapping_sha256(spec.contract)`와 실제 승인 대상이 일치해야 한다. 기본 fragment에는 `fragment_mapping_sha256()`도 동일하게 사용할 수 있다. Elasticsearch pin은 승인8.19.20으로 강제하며, OpenSearch 엔진 버전은 관측하지 않은 값을 발명하지 않고 명시 입력만 받는다. OpenSearch read-only receipt에서 Wazuh application baseline4.14.7을 엔진 버전과 별도로 표시한다. 비교용 `TargetObservation`은 다음의 허용된 관측 descriptor만 받는다.

1. 명시적 product·version·endpoint·UTC 관측 시각.
2. 정확한 한 backing index에 한 alias가 `is_write_index=true`인 alias descriptor.
3. 해당 backing index의 정확한 검토 mapping.
4. 별도 reader/writer의 **전체 유효 role과 전체 principal-role 결속**, 추가 role 없음과 admin/superuser 아님을 나타내는 검토 descriptor.

caller는 별도 신뢰 경로에서 확보한 observation SHA를 `prepare_target(..., expected_observation_sha256=..., now=...)`에 전달한다. helper `observation_bytes()`는 canonical descriptor bytes만 만든다. 호출 직전에 현재 입력의 SHA를 다시 만들어 승인값인 것처럼 사용하는 것은 독립 검토가 아니다. 서버 응답을 descriptor로 정규화한 방법과 실제 권한 확인은 후행 evidence에 별도로 남겨야 한다. role body 한 개만 검사해서 다른 role을 통해 합쳐지는 권한을 놓치면 안 된다.

`PreparedTarget.metadata_receipt()`는 해시·검토·만료·scope만 반환한다. runtime/TLS/유효 권한은 NOT VERIFIED다. 작업 직전 `ensure_fresh(now)`를 호출해야 하고 운영 상태가 달라졌다면 새 descriptor를 수집해 다시 검토한다. hash pin은 원격 상태가 이후 바뀌지 않았다는 증명이 아니다.

## 역할 생성 body의 차이

`role_descriptors(spec)`는 네트워크 호출 없이 검토할 role body를 반환한다. exact alias/index 이름만 사용하며 cluster 관리, role 관리, impersonation, index/template/alias 생성 권한을 부여하지 않는다. 실제 적용과 사용자 결속을 자동 수행하지 않는다. reader는 local metadata query 정책과 같은 **정확한21개 metadata field allowlist**를 요청한다. `METADATA_READER_FIELDS`에는 `event.original`, wildcard, 객체 전체가 없다. 추가 필드를 노출하려면 local projection과 backend FLS를 함께 검토해야 한다.

Elasticsearch의 reader는 승인 alias/index에 `read`와 `field_security.grant`의 정확한 metadata leaf 목록을 요청한다. writer는 별도 principal로 승인 alias에 `create_doc`, 정확한 backing index에 원문 대조용 `read`만 요청한다. create_doc은 덮어쓰기를 허용하는 index/write와 구분된다. 자동 mapping/index 생성 권한은 포함하지 않는다. 최소 권한 API 동작과 추가 유효 role이 없는지는 실제 대상 버전에서 후행 양성·음성 시험으로 확인한다. [Elastic8.19 privilege 정의](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/security-privileges.html), [role body 정의](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/security-api-put-role.html), [field_security와 dotted leaf grant](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/field-level-security.html).

OpenSearch reader는 exact alias/index에 `indices:data/read/get`과 `indices:data/read/search`, `index_permissions[].fls`의 정확한 metadata leaf 목록을 준비한다. include 목록만 사용하고 exclude·wildcard와 혼합하지 않는다. 필요한 내부 read action이 더 있는지는 실제 endpoint에서 확인하며 실패를 광범위 role로 우회하지 않는다. **OpenSearch `indices:data/write/index`는 `_create`에만 제한된 권한이 아니다.** 같은 권한이 `_doc`을 통한 기존 문서 교체도 허용하므로 여기서는 create-only writer로 포장하지 않는다. OpenSearch의 `CREATE_AND_READBACK` role 준비는 `BACKEND_CREATE_ONLY_PRIVILEGE_UNAVAILABLE`로 거부한다. 현재 코드의 `_create` 사용과 서버 계정의 권한 경계는 서로 다른 통제다. [OpenSearch2.19 permission 정의](https://docs.opensearch.org/2.19/security/access-control/permissions/), [role과 사용자 결속](https://docs.opensearch.org/2.19/security/access-control/users-roles/), [FLS include 동작](https://docs.opensearch.org/2.19/security/access-control/field-level-security/), [role API의 fls 필드](https://docs.opensearch.org/2.19/security/access-control/api/#create-role).

FLS body 작성과 descriptor 일치는 실제 원문 차단을 증명하지 않는다. 라이선스·plugin 지원, 적용된 모든 role의 결합 결과, alias와 직접 index GET/Search에서의 필드 비노출을 후행 인수해야 한다. 지원이 없거나 실제 원문을 읽을 수 있으면 metadata-only 계정 사용은 BLOCKED이며 FLS를 제거해 동작시키지 않는다. receipt는 요청한 FLS와 별도로 enforcement·license/plugin support를 **NOT VERIFIED**로 표시한다. FLS는 PII/secret 분류·인가·감사를 대신하지 않는다.

이 구분은 저장 backend를 변경하는 결정이 아니다. 승인 대상·버전·서버 권한 한계가 확인되기 전 writer 배포는 BLOCKED다. 기존 Wazuh native 수집 경로와 봉인 증거는 유지한다.

## 다음 인수

작성한 `tests/test_store_target.py`는 합성 descriptor·principal·payload 기반의 후행 회귀이며 준비 중 실행하지 않았다. 실제 role/alias/mapping 관측, 정확한 CA/서버 identity, 읽기/생성 허용과 기존 문서 수정·삭제·다른 index·관리 작업 거부를 별도로 확인해야 한다. scope·hash·시각이 일치하더라도 이 준비 모듈만으로 실제 저장 또는 E2E PASS를 부여하지 않는다.

## 승인 Data Stream 경로와 regular alias 호환

후속 준비에서 승인 구현계획의 `soc-*` Data Stream과 기존 helper의 regular alias 제약 차이를 보완했다. `TargetSpec.layout`은 `TargetLayout.REGULAR_ALIAS`를 기본값으로 유지하며 `DATA_STREAM`을 명시적으로 선택할 수 있다. 자동 판별·migration·stream/alias 생성은 없다. `alias`라는 기존 필드명은 API 호환을 유지하며 DATA_STREAM에서는 정확한 stream 이름을 뜻한다. 이 소스 보완은 이미 승인된 저장 형태를 지원하는 구현이며 새로운 제품·포트·데이터 이전을 승인하는 변경이 아니다.

DATA_STREAM은 Elasticsearch 승인8.19.20에서만 준비한다. 호출자는 `backing_index_uuid`, 양의 정수 `data_stream_generation`, 정확한 write backing index를 추가로 명시한다. backing 이름은 안전한 opaque 이름으로 검사하며 날짜·접두어·generation에서 유도하지 않는다. shrink/restore 후 이름도 관측한 membership과 UUID로 결속한다. [Elastic8.19 backing index 규칙](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/data-streams.html).

`TargetObservation.data_stream_descriptor`는 운영자가 `GET /_data_stream/<exact-name>`에서 선별해 검토한 metadata이다. **전체 서버 응답이나 수집 attestation이 아니다.** 정확한 key는 `name`, 문자열 `timestamp_field`, `generation`, `index_mode`, `system`, `replicated`, `rollover_on_write`, `indices`다. `indices`는 `{index_name,index_uuid}` 항목1~128개이며 순서·전체 UUID를 외부 observation SHA에 결속한다. 마지막 항목이 승인 write index/UUID와 일치해야 한다. 이번 profile은 `timestamp_field='@timestamp'`, `index_mode='standard'`, 비system·비replicated·비rollover_on_write만 수용한다. 관측하지 않은 필드에 기본값을 채워 넣지 않는다. TSDS·system stream·복제·자동 rollover 예정 경로는 이 준비의 범위가 아니다. [Get Data Stream API](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/indices-get-data-stream.html).

쓰기 경로는 `PUT /<stream>/_create/<id>?require_data_stream=true`다. `require_alias=true`는 index alias 전용이므로 stream 경로와 혼용하지 않는다. 8.19 guide의 Index API 본문에는 stream 강제 파라미터가 빠져 있지만 **고정 v8.19.20 공식 create REST spec**의 `require_data_stream` 정의에서 지원을 확인했다. 이 파라미터는 대상이 stream임을 요구하며, 기존 stream만 허용한다는 권한 통제와는 별개다. writer에는 `auto_configure`·`create_index`·`manage`를 주지 않는다. [Index API](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/docs-index_.html), [v8.19.20 create 명세](https://raw.githubusercontent.com/elastic/elasticsearch/v8.19.20/rest-api-spec/src/main/resources/rest-api-spec/api/create.json).

DS writer role은 정확한 stream 이름의 `create_doc`와 승인 write backing index의 `read`를 분리한다. 생성 응답의 `_index`가 준비한 정확한 write index와 달라지면 rollover 가능성을 포함한 불확실 결과로 보존하고 새 index를 따라가거나 재시도하지 않는다. 재조회는 승인된 응답 index의 `GET /<backing>/_doc/<id>`다. `read`를 stream 자체에 주면 모든 현재·미래 backing에 상속되므로 raw readback writer는 한 backing으로 한정한다. metadata reader의 FLS와 실제 직접 backing 조회의 비노출은 별도 확인한다. [Data stream 권한 상속](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/securing-aliases.html), [create_doc 권한](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/security-privileges.html), [Get API](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/docs-get.html).

새 spec/observation 필드는 검토 hash에 포함된다. 과거 receipt를 새 계약의 PASS로 승계하지 않고 새 대상 관측과 검토를 요구한다. 소스·후행 시험 추가만으로 actual stream·기본/final pipeline의 원문 보존·라이선스/FLS·TLS·권한·create/readback 인수를 주장하지 않는다. 준비 경로의 문서화나 Data Stream 지원을 이유로 이전8.17.3 compose·보존 volume을 기동/교체하지 않는다.
