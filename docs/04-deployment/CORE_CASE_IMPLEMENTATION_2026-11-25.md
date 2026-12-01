# 관측 사건·호스트 입력·ECS 저장 코드 구현 — 2026-11-25

[구현 우선 계획](IMPLEMENTATION_FIRST_PLAN_2026-11-25.md)의 후속 코드 묶음이다. 사용자 요청대로 새 기능·회귀·실측 시험은 실행하지 않았다. **IMPLEMENTATION IN PROGRESS / 새 기능 인수 BLOCKED / NOT VERIFIED**다. 이 문서의 동작 설명은 작성한 코드의 계약이며 실제 실행 성공 기록이 아니다.

## Phase Result

Phase: 계획 1–3의 관측 보고서·명시적 호스트 입력·시각 계약 및 선택적 저장 경로 소스 구현  
Status: BLOCKED — 코드 구현과 정적 검토만 수행했으며 기능·운영 인수는 후행 시험 전이다.

### Completed

#### 1. 관측 경보를 조사 자료로 연결

[조사 adapter](../../analyzer/investigation.py)는 명시적으로 선택한 최대128개 경보에서 14단계 조사 자료를 만든다. 원천 시각·주소·포트·signature·SID/rev·원문 digest를 보존하고, 명시적으로 주어진 근거 참조와 분석가 판단을 별도로 표시한다. 기본 verdict는 **UNRESOLVED**다. 다른 판정에는 분석가·연결된 근거·명시적 이유가 필요하며 미판정용 기본 설명을 재사용하지 못하게 했다.

원문 envelope가 있으면 기존 EVE/Snort parser로 좌표·규칙을 다시 대조한다. source 분류·severity·ATT&CK label과 정규화 이후 선언을 구분한다. 원문 UNKNOWN을 정규화 RUNTIME 표식만으로 승격하지 않는다. raw content·source path·payload는 기본 보고서에 포함하지 않는다. 원문이 없으면 digest를 발명하지 않고, source에 없는 gid/rev/protocol은 모르는 값으로 남긴다.

PCAP·규칙 파일·SIEM 문서 참조는 caller가 제공한 metadata이며 이 builder가 검증한 증거로 바뀌지 않는다. 기존 합성 PCAP를 SID·시나리오명만으로 붙이지 않는다. correlation engine의 TRUE_POSITIVE·CONFIRMED_COMPROMISE heuristic을 최종 분석가 판정으로 복사하지 않는다.

#### 2. 관측 보고서 API·화면과 합성 예시 분리

[Dashboard API](../../dashboard/app.py)의 보고서 JSON·Markdown·HTML 경로는 기본 `source=observed`다. 현재 관측 사건의 **정확한 ID**만 조회하고, 사건이 없으면404, 중복 ID/잘못된 원문 결속은409로 거절한다. 합성 사건은 기본 제외하며 명시적 `include_synthetic=true`에서도 SYNTHETIC 출처를 유지한다. 기존 예시 생성기는 `source=template`를 지정한 경우만 호출한다.

```text
GET /api/incidents/{known-id}/report
GET /api/incidents/{known-id}/report/markdown
GET /api/incidents/{known-id}/report/print

GET /api/incidents/IR-06/report?source=template&scenario=MULTI
```

[화면](../../dashboard/templates/index.html)은 관측 보고서를 별도 textContent 패널로 렌더하도록 연결했다. 관측 데이터가 고정 CTI·PCAP·XAI 예시 renderer로 흘러가지 않는다. 예시는 별도 선택하고 SYNTHETIC으로 표시한다. 이전 사건의 늦은 응답이나 실패 후 예시 본문이 새 사건 자료처럼 남지 않도록 요청 순서와 패널 상태를 관리한다. 다운로드도 사건 ID·source를 고정해 응답 대기 중 다른 사건으로 이름이 바뀌지 않게 했다. 실제 브라우저·인증·세션 인수는 미실행이다.

#### 3. Wazuh·gateway·audit 입력과 기존 웹 corpus 준비

[호스트 source adapter](../../analyzer/parsers/host_observation.py)는 다음 **명시적인 offline JSON-line profile**을 별도 SourceObservation으로 읽는다. IP/SID가 없는 호스트 사건에 네트워크 좌표를 채워 넣지 않는다.

- `wazuh_alert`: source timestamp, rule/agent·선언 groups를 보존한다. 정확한 authentication_failed/authentication_success group만 선언 결과로 분류하며 연결 횟수·decoder 이름·로그 문장으로 인증 실패나 성공을 추정하지 않는다.
- `gateway_nftables`: caller가 준비한 timestamp/message JSON envelope를 읽는다. native kernel/syslog 문법·drop 판정·주소를 메시지에서 추측하지 않는다.
- `audit`: 명시 timestamp/action과 outcome 또는 기존 result를 보존한다. SUCCESS를 기본 생성하지 않으며 충돌하는 outcome/result는 거절한다.

원천 시각 UTC·원문 해시·UNKNOWN/SYNTHETIC/RUNTIME 선언을 구분하고 원문/message/actor/상세 설명은 기본 serialization에서 제외한다. 원문에 결속된 정규화 값의 변조를 재검증한다. 누락 파일·malformed·예산 초과는 실패로 중단한다. Windows UNC/device/부모 reparse 경계를 검사하며 실제 volume/권한·모든 race 제거를 입증한 것은 아니다.

[CLI 진입점](../../analyzer/main.py)에 선택적 `--wazuh`, `--gateway`, `--audit`를 연결했다. 세 입력을 합친 기본 상한은128관측/8MiB이며, 뒤쪽 입력이 실패하면 앞부분을 성공 결과로 출력하지 않는다. 이 경로는 IDS 경보나 runtime PASS·원문 저장 권한을 생성하지 않는다.

[기대값 카탈로그](../../analyzer/scenarios.py)는 기존 [Snort009 spec](../../evidence/EV-SNORT-009/spec-01-canonical.json)의4PCAP/27flow를 후행 시험 입력으로 투영한다. **역사 실측2 / 합성25** 표식·PCAP 참조/SHA·기대 family·wire SID/rev/count를 유지한다. JNDI family selector와 위치별 실제 wire SID를 구분한다. 고정 spec 외 PCAP·규칙·운영 경로는 열지 않으며 카탈로그의 무결성·수락 상태는 NOT VERIFIED다. 이 카탈로그를 실행하거나 새 기대값을 현재 관측 결과에서 다시 만들지 않았다.

#### 4. 승인 ADR-016과 ECS 변환

사용자 답변 **“A안 승인: 발생·수집 시각 분리 (권고)”**를 [ADR-016](../02-architecture/ADR-016-TIMESTAMP-AUTHORITY.md)에 기록했다. 승인 수신 후 도구 관측은06:37:02 UTC/한국15:37:02이며 메시지의 실제 전송 시각을 추정한 값이 아니다. 후보 DRAFT를 보존하고 Schema05·LLD·구현계획의 충돌 부분을 좁게 정합화했다. [ISSUE007](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)의 **계약 충돌**은 해소했으며 기능·운영 인수는 별도다.

[ECS adapter](../../analyzer/ecs.py)는 다음 field fragment를 작성한다. 전체 UnifiedSecurityEvent schema 완료는 아니다.

- `@timestamp`: 원천 발생 시각. `event.created`: source가 실제 제공한 값만. `event.ingested`: caller가 입력 수신 시 관측해 전달한 UTC.
- 필수 IngestContext는 ONLINE/OFFLINE_REPLAY와 실제 수신 관측을 명시한다. ONLINE ±600초 경계를 정수 microseconds로 비교하고, 명시 replay는 역사 시각을 유지한다. 오래된 입력을 자동 replay로 바꾸지 않는다.
- 5초 비교는 두 실제 source 값이 있을 때만 계산한다. NTP clock skew나 처리 지연의 증명으로 표현하지 않는다.
- 원문은 승인된 RawArchive export와 source evidence의 bytes/SHA/길이·manifest/observation 참조가 결속된 경우만 채택한다. 기본 wire copy·repr·model dump는 원문을 제외한다. 온라인 시간창 거부는 원문 없는 이유·시각·차이 receipt를 제공한다.

#### 5. 선택적 새 문서 저장·재조회 연결

[저장 writer](../../analyzer/ecs_store.py)는 명시적 destination·document ID·transport·정책 guard를 받아 **기존 별칭에 새 문서만** 요청한다. `event.original`의 정확한 UTF-8·ADR-015 digest가 필요하다. 전송 bytes를 고정한 뒤 생성 응답과 실제 backing index/document ID의 재조회 결과를 원문·시각·출처를 포함한 JSON 타입/값 전체와 대조한다. 같은 ID409는 충돌로 보존하며 덮어쓰기·fallback ID·재시도·삭제를 하지 않는다.

create는 `PUT /{alias}/_create/{id}?require_alias=true`, readback은 응답의 정확한 concrete index에 `GET /{index}/_doc/{id}`를 사용한다. alias와 actual index를 구분하며 index/template/alias는 생성하지 않는다. 이 REST 계약은 [공식 Index Document API](https://docs.opensearch.org/latest/api-reference/document-apis/index-document/)와 [Get Document API](https://docs.opensearch.org/latest/api-reference/document-apis/get-documents/)를 참조했다. 문서의 API 설명은 현재 Lab 동작 검증을 대신하지 않는다.

[TLS transport](../../analyzer/ecs_transport.py)는 loopback 관리 경로에만 연결하고 별도로 지정한 서버 identity를 CA·hostname 검증한다. 생성자는 통신하지 않는다. 실제 request에서만 CA/자격을 사용하며 proxy·redirect·자동 retry·인증서 검증 해제는 없다. 응답은 최대2MiB이고 명시 Content-Length 미달도 거절하며 response/socket을 닫도록 작성했다. socket timeout과 전체 실행 시간 상한은 다르다. 테스트 double은 실제 TLS·권한·관리 tunnel의 인수가 아니다.

[명시적 bridge](../../analyzer/ecs_pipeline.py)가 기존 ArchivedBatch의 한 경보 → archive의 인가된 원문 export → ECS fragment → create/readback을 연결한다. 자동 업로드·공개 저장 endpoint·상시 watcher는 추가하지 않았다. 송신 뒤 통신/확인 실패는 문서가 생성됐을 수 있으므로 원문 없는 불확실성 receipt를 유지한다.

```python
# These objects must already carry the reviewed policy/ACL/TLS configuration.
# received_at_observed is the actual input receipt time, not a replayed example.
context = IngestContext(mode=IngestMode.OFFLINE_REPLAY,
                        received_at=received_at_observed)
receipt = store_archived_alert(
    batch, archive=reviewed_archive, alert_id=selected_alert_id, context=context,
    index=reviewed_existing_alias, document_id=explicit_observation_document_id,
    transport=reviewed_tls_transport, policy_guard=reviewed_store_policy,
)
```

이 호출은 실제 저장을 수행할 수 있는 코드 예시이며 **이번 작업에서 실행하지 않았다**. policy/ACL·분류/DLP·최소권한 계정·기존 alias/mapping을 먼저 준비·인수해야 한다. 플래그·callback의 존재만으로 해당 통제를 구현·검증했다고 주장하지 않는다. native EVE→Wazuh Agent 경로는 교체하지 않았다.

### Runtime Values

로컬 source 읽기·작성과 변경 사본/해시 기록만 수행했다. 새 SSH·VM·네트워크·IDS·Wazuh/API·색인·모델·브라우저 동작은0이다. 실제 resource·서비스 상태를 새로 관측한 기록도 아니다. 기존 VMware/passive/무L3·Default Deny·고정 버전은 변경하지 않았다.

### Tests

**미실행:** 새/기존 pytest·compile/lint·모듈 기능 호출·CLI·앱 기동·native IDS·실제 TLS·archive roundtrip·저장/조회·브라우저·통합 시험. 사용자 요청에 따라 구현 묶음 뒤에 수행한다.

후행 회귀 소스는 investigation report, observed report API, host observation/parser·CLI, scenario catalogue, ECS adapter·store·TLS transport·archive bridge를 준비했다. 기존 template API 시험도 예시 선택을 명시하도록 갱신했다. fixture의 합성·mock/실제 운영 구분을 유지하며 작성 사례 수를 PASS 수로 보고하지 않는다. 정적 peer 검토에서 source grounding·예외 비노출·다운로드 ID·경로·HTTP 응답 종료 경계를 보완했으며 이는 시험 실행이 아니다.

### Evidence

private `runtime/implementation-core-2026-11-25/preimages/`에 기존 dirty source·문서의 bytes/SHA를 배타 보존했다. 새 실측 PASS evidence는 발행하지 않는다. 기존 sealed evidence·원본 PCAP/EVE·원장과 이전 검증의 시각/범위는 유지한다. 새 소스 checkpoint는 코드 inventory이며 운영 증거가 아니다.

### Issues

전체 UnifiedSecurityEvent의 도메인·필수 필드 인수, source별 실측 profile, durable DLQ, 실제 alias/mapping·최소권한·정책 guard, 실제 원문 저장/재조회, 원문/PCAP/SIEM의 검증된 사건 연결과 분석가 판단 보존은 남아 있다. 보고서 builder는 인가 서비스·증거 resolver·공식 ATT&CK 검증기가 아니다. 기존 합성 template 내부 예시는 실제 사건으로 승격하지 않는다.

[원 EVE→Manager UTF-8 표현 차이](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)는 기존 FAIL로 유지한다. 새 선택적 storage adapter를 native Agent 경로에 배포하거나 이 실패를 해소했다고 주장하지 않는다. 전체 GUI·조사·튜닝·AI·독립 복구·E2E/Release도 미인수다.

### Changes

새 관측 보고서·호스트 입력·카탈로그·ECS 변환/저장/transport/bridge와 회귀 소스, 기존 앱/CLI/화면의 선택 경로 및 승인된 시각 문서를 수정했다. 자동 기동·계정/인덱스 생성·정책 완화·제품/망 변경은 없다.

### Git

Branch: `main`  
Commit: 새 stage/commit/push 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d` — 기존 HEAD이며 새 source를 포함하는 commit이 아니다.

### Gate

새 코드 기능·배포 인수: **BLOCKED / NOT VERIFIED**. [정식 gate 원장](../../evidence/runtime-gates.json)의 기존 최소9 PASS/5 BLOCKED는 유지한다. 전체 SIEM/E2E/Release는 **BLOCKED**다. 시각 계약 승인과 코드 추가만으로 승격하지 않는다.

### Next Phase

남은 전체 schema/정책·실제 source와 destination 준비를 구현한 뒤 [Core 일괄 검증 A–D](IMPLEMENTATION_FIRST_PLAN_2026-11-25.md)를 수행한다. 적용할 구성의 복구·구문 검사와 네트워크/가시성 선행조건은 적용 시점에 확인한다. 실제 저장·관측 보고서·PCAP→EVE→동일 Wazuh/GUI·판정/튜닝의 증거가 확보된 범위만 인수한다. 신규 AI 확장은 필수 Core P0/P1 인수 뒤다.
