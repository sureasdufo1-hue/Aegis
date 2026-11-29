# ADR-CANDIDATE-015 — 원시 이벤트 참조의 wire 형태

Date: 2026-11-25 (Asia/Seoul)  
Status: **DRAFT — NOT APPROVED**  
Decision: **미결정. 안 A를 검토안으로 권고하며 승인된 기준선으로 적용하지 않는다.**  
Approval authority / signature: 미지정 / 없음. 작성·검토·문법 검사는 승인이나 runtime PASS가 아니다.  
Related issue: [DESIGN-ISSUE-006](DESIGN-ISSUE-006-RAW-EVENT-REFERENCE-WIRE-SHAPE.md)  
Affected gate: **raw_event_ref wire adapter / 실제 ECS 저장·재조회 BLOCKED**.

이 후보는 문서만 추가한다. 기존 기준선 본문·제품 코드·실제 mapping·index·query·Agent·Wazuh 포맷을 변경하지 않는다. 승인 전 실행·배포·마이그레이션은 0건이다. VMware4VM·3zone·passive IDS·Suricata8.0.6·Snort3.12.2.0/DAQ3.0.27·Wazuh4.14.7은 유지한다.

## 결정이 필요한 충돌

[05_SECURITY_EVENT_SCHEMA](05_SECURITY_EVENT_SCHEMA.md)의 공통 필드 표(원본303행)와 필드 사전(원본1803행)은 `aegis.raw_event_ref`를 **keyword / MUST / 증적 해시 키**로 선언한다. 같은 문서44절(원본1150–1157행)은 동일 필드에 위치·PCAP·hash를 가진 **객체**를 배치하고, JSON 예(원본1501행)는 `pcap:…#pkt…` 문자열을 사용한다. 44절이 별도 resolver manifest라는 기존 명시는 없다.

[구현계획38절](../04-deployment/10_IMPLEMENTATION_PLAN.md#38-raw-event-preservation-원칙-eventoriginal), [LLD18절](../03-design/08_LOW_LEVEL_DESIGN.md#18-parser-specification), [HLD13절](07_HIGH_LEVEL_DESIGN.md#13-raw-event-preservation-architecture)의 원문·위치·PCAP hash 보존 의무는 두 안 모두 유지한다. 충돌이 승인된 결정으로 해소되기 전에는 어느 형태도 ECS 적합 PASS로 선택하지 않는다.

| 의미 | 기존 충돌 상태 | 안 A — 권고 초안 | 안 B — 대안 초안 |
|---|---|---|---|
| wire 타입 | 표는 keyword, 44절은 object | keyword 유지 | object로 명시 변경 |
| wire 값 | 해시 키·위치 문자열·객체가 혼재 | `sha256:<전체 입력 record bytes의 소문자64hex>` | 명시적 hash·위치 하위 필드 |
| 위치·dev/inode·길이 | object 예와 일반 원문 참조 설명 | 기존 evidence 방식의 sidecar manifest에서 digest 키로 연결 | object 안의 typed 필드와 보관 artifact 참조 |
| 최초 원문 | 별도 불변 보존 의무 | `event.original`에 별도 보존 | 동일 |
| query/저장 영향 | 실제 일관된 배포 미인수 | keyword query 유지 가능; 값·resolver 계약은 새 검토 필요 | 필드 표·mapping·query·기존 데이터 migration 필요 |

## 안 A: digest keyword와 기존 증거 manifest 연결

권고 이유는 기존 **MUST keyword 타입을 유지**하면서 구조화 위치 정보를 별도로 표현할 수 있기 때문이다. 새 service·DB·registry daemon·네트워크 endpoint는 추가하지 않는다. 현재 내부 `RawEventEvidence.export_evidence()`를 승인된 wire adapter로 해석하지 않으며, 승인 후 별도 adapter와 resolver 검증이 필요하다.

규약 제안은 다음과 같다.

- wire 값은 정확히 `sha256:`와 소문자64hex를 잇는 문자열(71 ASCII bytes)이다. 생략부호·객체·URL·filename은 이 규약의 값이 아니다.
- digest 대상은 **reader가 받은 한 record 전체 bytes**다. 앞뒤 공백·탭·JSON 숫자의 표기·UTF-8·LF/CRLF·최종 framing 유무를 포함한다. record를 `strip()`·JSON 재직렬화·숫자 정규화한 뒤 hash하지 않는다. 전체 로그 파일·PCAP 파일·프레임 hash를 record hash로 대신하지 않는다.
- `event.original.encode("utf-8")`와 그 record bytes가 같아야 한다. 유효하지 않은 UTF-8을 replacement/ignore로 고쳐 성공시키지 않는다. JSON decode·정규화 결과는 별도 값이며 원문을 덮어쓰지 않는다.
- digest는 **내용 참조 키**다. 같은 bytes가 여러 파일/offset에 반복될 수 있으므로 사건 ID·발생 횟수·source identity를 digest 하나로 deduplicate하지 않는다. manifest는 한 key 아래 복수 관측 위치를 보존한다.
- 위치·dev/inode·길이는 그 reader의 **실제 입력 관측**이다. 알 수 없는 값은 null/미관측 상태로 남긴다. 현재 host 복사본의 inode/offset을 과거 guest 원천 파일 값으로 소급하지 않는다. 상위 원천 참조는 별도 assertion과 검증 상태로 기록한다.
- PCAP 전체 SHA와 packet number는 기존 PCAP evidence/manifest에 별도로 연결한다. record digest가 PCAP 무결성·패킷 일치·RUNTIME 출처·정식 gate를 증명하지 않는다.

다음 JSON은 **합성 문서 예시의 일부 필드**다. 전체 Unified Event의 필수 필드를 채운 실행용 문서나 실제 수집 증거가 아니다. 예시 bytes는 정확히 `{"value":1}\n`의 UTF-8 12B이며 SHA는 `3a37782e8974c48eebf2a0517c866ad15641c53b3d31993188796b56aeb79624`다.

```json
{
  "event": {
    "original": "{\"value\":1}\n"
  },
  "aegis": {
    "raw_event_ref": "sha256:3a37782e8974c48eebf2a0517c866ad15641c53b3d31993188796b56aeb79624"
  },
  "source_specific": {
    "example_kind": "SYNTHETIC_DOCUMENT_EXAMPLE_NOT_COLLECTED"
  }
}
```

### Sidecar resolver manifest 제안

아래 역시 **미관측 합성 예시**다. 필드 명세 제안이며 파일·서비스를 생성하지 않는다. 실제 운영 시 기존 evidence 저장소의 접근 통제·선별 반출·manifest 봉인 절차를 사용한다.

```json
{
  "manifest_version": 1,
  "status": "DRAFT_EXAMPLE_NOT_OBSERVED",
  "classification": "INTERNAL",
  "records": {
    "sha256:3a37782e8974c48eebf2a0517c866ad15641c53b3d31993188796b56aeb79624": {
      "record": {
        "hash_algorithm": "SHA-256",
        "hash_scope": "INPUT_RECORD_BYTES_INCLUDING_FRAMING",
        "encoding": "UTF-8",
        "byte_length": 12,
        "framing": "LF"
      },
      "observations": [
        {
          "observation_id": "example-only-01",
          "observed_input": {
            "observation_status": "NOT_OBSERVED_EXAMPLE",
            "source_namespace": "synthetic-example",
            "source_type": "synthetic_jsonl",
            "source_path": "fixtures/synthetic.jsonl",
            "byte_offset": 0,
            "source_device": null,
            "source_inode": null
          },
          "retained_artifact": {
            "materialization": "NOT_CREATED_EXAMPLE",
            "artifact_id": "example-raw-artifact",
            "relative_path": "raw/synthetic.jsonl",
            "byte_offset": 0,
            "byte_length": 12
          },
          "upstream_reference": null,
          "pcap_reference": null
        }
      ]
    }
  }
}
```

`observed_input`와 `retained_artifact`는 다른 대상이다. 실제 입력 원천의 위치/FD 관측과, 보관 사본을 다시 읽을 위치/길이를 각각 검증한다. artifact가 여러 record를 담으면 **artifact 전체 SHA와 해당 record SHA를 혼동하지 않고** 기존 artifact manifest와 지정 offset/length를 함께 검증한다. 예시의 offset0은 과거 센서 파일 offset을 뜻하지 않는다.

상위 참조를 알고 있는 경우에도 다음처럼 별도 상태를 둔다. 미검증 claim을 현재 reader의 관측 값이나 검증된 인과 관계로 합치지 않는다.

```json
{
  "observed_input": {
    "observation_status": "OBSERVED_BY_THIS_READER",
    "source_type": "wazuh_manager_alert_json",
    "source_namespace": "approved-manager-input",
    "source_path": "selected/sql-manager.ndjson",
    "byte_offset": 0,
    "source_device": null,
    "source_inode": null
  },
  "upstream_reference": {
    "claimed_source_type": "suricata_eve",
    "claimed_source_path": "/var/log/suricata/eve.json",
    "verification_status": "NOT VERIFIED",
    "source_device": null,
    "source_inode": null,
    "byte_offset": null,
    "exact_original_record_sha256": null
  }
}
```

위 두 번째 예시는 source/ref **구분 형식만** 설명하며 실제 관측을 주장하지 않는다. Wazuh reader가 받은 Manager 행을 `event.original`에 넣을 경우 ref는 그 **Manager 입력 record**의 digest다. 내부 `full_log` 또는 같은 사건의 별도 EVE digest를 그 Manager 행의 digest로 대신하지 않는다. [DESIGN-ISSUE-005](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 숫자 표현 진단은 별도 EVE/Manager 원문 관계의 한정 결과이며 두 원문을 같게 만들지 않는다.

Resolver는 digest를 데이터로 다룬다. `source_path` 문자열을 원격 fetch·명령 실행·임의 파일 열기 지시로 사용하지 않는다. 보관 artifact는 승인된 evidence root/manifest 안에서만 찾고 traversal·symlink/reparse·다른 source namespace·권한 위반·FD/path race·명시적 byte budget 초과를 거절한다. 읽은 record bytes/길이/SHA와 manifest 봉인을 다시 대조한다. hash 일치만으로 파일 위치·출처·시각이 검증됐다고 표기하지 않는다.

## 안 B: 구조화 object를 wire로 채택

44절의 구조를 wire로 명시하려면 keyword 표를 그대로 둘 수 없다. 아래는 대안의 일부 필드 예시이며 **승인되지 않았다**.

```json
{
  "event": {
    "original": "{\"value\":1}\n"
  },
  "aegis": {
    "raw_event_ref": {
      "source_type": "synthetic_jsonl",
      "storage_path": "raw/synthetic.jsonl",
      "file_offset": 0,
      "byte_length": 12,
      "source_device": null,
      "source_inode": null,
      "framing": "LF",
      "payload_sha256": "3a37782e8974c48eebf2a0517c866ad15641c53b3d31993188796b56aeb79624"
    }
  }
}
```

필수 후속 검토는 다음과 같다.

1. 스키마10·44·63절과 HLD/LLD/구현계획의 참조 설명을 일관되게 갱신한다. field 명칭·type·조건부/null·관측 출처를 명시한다. object가 불명확한 자동 dynamic mapping에 맡겨지지 않도록 한다.
2. 저장 mapping/template에서 object 및 각 leaf의 keyword/integer 타입, 허용 필드를 정한다. 기존 keyword field를 가진 index에 object를 그대로 쓰거나 field type을 안전하게 제자리 변경할 수 있다고 가정하지 않는다. 기존 mapping 인벤토리와 새 index/template 세대·alias/read 경로의 명시적 migration 계획이 필요하다.
3. `term`/집계/검색/삭제·보존 정책이 문자열 `aegis.raw_event_ref`와 object의 `payload_sha256` 등을 각각 어떻게 다루는지 변경한다. Dashboard·analyzer·AI evidence pointer·export/import·DLQ 소비자를 함께 검증한다.
4. 기존 문서는 원본 증거가 있을 때만 다시 계산한다. 원문이 없는 legacy path/PCAP 문자열에서 원래 record hash·inode·offset을 만들어내지 않는다. 기존 index/원문/manifest는 보존하고 migration 전후 대조와 실패 원복을 준비한다.

안 B도 최초 원문을 별도 보존해야 한다. object 안에 path와 hash를 넣었다는 이유로 `event.original`을 생략하거나 실제 저장·재조회를 인수하지 않는다.

## 정보 분류·PII·선별 반출 경계

[보안 이벤트 스키마45–46절](05_SECURITY_EVENT_SCHEMA.md#45-data-classification)과 [AI 보안정책](06_AI_SECURITY_POLICY.md), 구현계획38절의 마스킹 예외를 유지한다.

- `INTERNAL` 원문과 source path/dev/inode도 승인된 분석가/evidence 권한 범위에서만 제공한다. keyword ref나 명시적 `include_original` 선택은 접근 승인·DLP 완료를 뜻하지 않는다. 기본 UI/API/AI 출력에 원문을 자동 확장하지 않는다.
- `RESTRICTED` 비밀·개인키·자격증명은 원문 저장/반출 금지 정책을 우선 적용한다. DROP/HASH 정책 때문에 원문을 보관하지 않은 자료는 **해시만 있는 상태**를 정확히 기록하며 원문 복원·원문 보존 PASS를 주장하지 않는다.
- `CONFIDENTIAL` PII는 승인된 마스킹 정책을 적용한다. 마스킹된 표현은 그 **실제 표현 bytes의 별도 hash·representation·policy 참조**로 식별하고, 미마스킹 입력과 byte-identical이라고 표시하지 않는다. 기존 정책이 허용하지 않는 미마스킹 원문을 resolver 보관소에 우회 저장하지 않는다.
- 원천 입력 digest/상위 연결 metadata 자체의 보존 허용 여부도 해당 분류·정책에 따른다. 이 ADR은 분류·마스킹·인가 집행기를 구현하거나 정책 예외를 승인하지 않는다.
- 공개 포트폴리오는 작은 승인 Lab 표본·선택 metadata·hash만 반출한다. credentials/JWT/private key·전체 로그·관리자 원문·큰 PCAP·민감 원천 위치는 공개 payload로 자동 복제하지 않는다. 기존 actual secret 검사와 manifest·링크·원문 무결성 검토를 수행한다.

## 수락·거절 벡터와 필요한 증거

아래는 **승인 후 구현·검증할 기대값**이며 실행 결과가 아니다.

| 입력/상황 | 기대 판정과 범위 |
|---|---|
| A의 합성12B LF record, 정확71B keyword, 같은 bytes/길이/manifest | wire 형식·record commitment·해당 resolver 관측만 PASS |
| 같은 record bytes가 서로 다른 offset에 두 번 존재 | 내용 key는 같고 관측은 둘로 보존. 두 사건을 한 사건으로 강제 합치면 FAIL |
| CRLF13B 또는 framing 없는11B record에 LF12B digest 재사용 | FAIL. 각각 별도 SHA가 필요하며 framing 제거 금지 |
| 객체를 A의 keyword field에 전송, 또는 A 문자열을 B object로 강제 수용 | FAIL. 선택된 승인 schema와 다른 타입을 coercion하지 않음 |
| uppercase/short/ellipsis hash, `pcap:path#pkt`를 A 값으로 사용 | 새 A wire 형식 FAIL. legacy 값은 원문을 보존해 migration 대상임을 표시 |
| JSON 재직렬화·flow_id 표기 변경·공백 제거 후 원 ref 유지 | FAIL. semantic equality가 exact 원문 commitment를 대체하지 않음 |
| PCAP 전체 hash를 log record hash로 사용 | FAIL. 별도 PCAP ref와 record ref의 hash 범위가 다름 |
| 관측 source_path/offset/dev/inode 미상 | 미관측 값 유지. 임의 생성·과거 guest 값으로 소급하면 FAIL |
| 같은 사건 Manager 행을 원문으로 두고 원 EVE digest를 그 행의 ref로 사용 | FAIL. 입력 record와 upstream 참조를 구분해야 함 |
| manifest/원문 부재, 미검증 upstream claim만 존재 | resolver/원문 저장·재조회 BLOCKED. 문자열 형식만으로 승격하지 않음 |
| artifact content 변경 또는 새 index 조회값이 original bytes와 다름 | 무결성 FAIL. 성공한 원본으로 덮어쓰거나 새 hash로 은폐하지 않음 |
| traversal·symlink/reparse·권한 위반·race·byte budget 초과 | 접근/해당 검증 BLOCKED, 원문 노출 없이 이유와 소유 관측을 기록 |
| PII masking 정책 적용 | 정책 준수·마스킹 표현의 별도 commitment만 평가. 미마스킹 원문과 동일하다는 주장 FAIL |
| RESTRICTED raw export 또는 hash-only 자료의 원문 복원 성공 주장 | FAIL. 데이터 분류 정책과 원문 보존 상태를 분리 |

원문 회귀는 UTF-8·LF/CRLF·공백·숫자 lexical 차이를 포함한다. source/reference null·bool/int 혼동·중복 JSON key·잘못된 UTF-8·비유한 수·미검증 상위 위치도 거절/분리한다. [TC-SCHEMA-004](../05-testing/11_TEST_PLAN.md#19-raw-event-preservation-시험-tc-schema-004)의 원문 SHA 조건과 실제 저장/재조회 byte 대조, source→PCAP 연결, 일반 출력 비노출을 별도로 입증한다. 내부 reader의 로컬 회귀가 통과해도 승인5parser·Normalizer·Logstash/Elasticsearch 실제 mapping·UI/AI 소비자·DLQ의 완성 PASS가 아니다.

## 승인 후 변경·원복 범위

**현재:** 이 후보 문서 외 baseline/제품/mapping/query/데이터 변경은 없다. 안 선택 전에는 wire adapter와 실제 ECS 저장·재조회를 BLOCKED로 유지한다.

**A 선택 시 후속:** 스키마44절을 별도 manifest 의미로 명시하고 표/값 예/소비자 계약을 정합화할 승인 변경 목록을 만든다. 기존 keyword라도 path/PCAP 문자열이 있을 수 있으므로 실제 read-only inventory 후 원본을 보존한다. 검토한 adapter·sidecar 파일 규약·기존 evidence ACL·query만 좁게 구현한다. 새 service/VM/DB/권한 확장을 추가하지 않는다. 기존 raw reader/원문 수집과 무관한 Wazuh 내부 포맷·정규화 설정을 바꾸지 않는다.

**B 선택 시 후속:** 위 object mapping·versioned index/template/query·read/write 전환 계획과 검증·보관/retention 영향을 함께 승인받는다. 그 계획 없이 기존 index를 reindex·삭제·형식 변환하지 않는다.

**원복:** 후속 변경 전 adapter/config/template/query/alias·manifest 인벤토리와 원문·SHA·접근정책을 보존한다. 실패 시 새 adapter/export 또는 새 write 경로만 중단하고 검토한 직전 코드/config/read 경로로 되돌린다. 신규 manifest·index·실패 receipt·원문 증거는 보존하며 자동 삭제·덮어쓰기·Manager/EVE 재송출을 하지 않는다. 기존 index가 이미 변경됐거나 완료가 불명확하면 자동 재시도·역변환을 하지 않고 상태를 관측해 BLOCKED로 기록한다. 이 후보에는 실행 가능한 원복 명령이나 service 제어 권한을 포함하지 않는다.

## 미결정 항목과 승인 후 인수

안 A/B의 선택, canonical framing 계약, legacy 문자열 처리, sidecar resolver의 저장 범위/권한/보존과 provenance·masking 표현은 검토 후 명시해야 한다. 승인되더라도 개별 구현·actual 저장·재조회·소비자 시험의 근거가 필요하다. 승인자·서명·시각을 추정해 채우지 않는다.

**현 상태: SOURCE-OF-TRUTH CONFLICT / BLOCKED.** 이 DRAFT는 결정·배포·새 PASS가 아니며 [DESIGN-ISSUE-005](DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 원문 UTF-8 FAIL과 event.original 실제 인수 BLOCKED, 전체 SIEM/E2E/Final Release 상태를 해소하지 않는다.
