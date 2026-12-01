# EV-REPO-013 — PCAP 미지원 입력 묵살·API 형변환 우회 수정

Evidence ID: EV-REPO-013
Requirement: AGENTS9·16·17·18·24·28; [출처·PCAP 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md).
Design: 승인 VMware/passive IDS·고정 버전 유지. dashboard의 PCAP query/model 경계만 수정.
Implementation Phase: 기존 증거 조회 신뢰성 복구. 신규 guest 배포·native IDS·패킷 작업 아님.
Test: 실제 로컬 Python/pytest; SYNTHETIC query-schema fixtures와 이전 RUNTIME PCAP6원본의 오프라인 byte 비교를 구분한다.
Scenario: unknown/time키·port/proto 별칭·bool/float coercion; 동일23tuple/direction/header/record/timestamp·private 변조4거부·요청경계7·directhandler3.
Timestamp: 최초 offline 2026-11-24T18:54:19.755754+00:00–2026-11-24T18:54:21.835944+00:00; 수정후 offline 2026-11-24T19:02:55.531277+00:00–2026-11-24T19:02:56.230528+00:00; JUnit은각원문 timezone timestamp; publication 2026-11-24T19:13:15.911013+00:00. 원래 PCAP capture UTC는 [capture provenance](capture-provenance.json)의 별도 과거 관측이다.
Component: 현재 engineSHA93aa68d9…/AppSHAda1fe56e…; 과거 App1cefd600…은 보존된 before source bytes다.
Expected: 미지원 입력은 원본 read 전 거부, API 필터·type 보존, alias conflict 기존400, 원본·파생SHA/출처/record bytes 유지.
Actual: before36/38FAIL·actual묵살/coercionFAIL 보존; 최종38+기존70=108distinct local checksPASS; 실제원본6개/2990B/32record 동일23query와시간바이트/다운로드/출처/해시PASS.
Result: **PASS — 이 source fix와 명시한 로컬·기존 runtime-byte offline 처리 범위만.** 최초ASGI는BLOCKED, 실제HTTP·UI·live pipeline·global release는미인수.
PCAP: [SYN2 Sensor](../EV-PCAP-004/syn-negative-sensor.pcap)/[Victim](../EV-PCAP-004/syn-negative-victim.pcap), [SYN3 Sensor](../EV-PCAP-004/syn-positive-sensor.pcap)/[Victim](../EV-PCAP-004/syn-positive-victim.pcap), [ICMP Sensor](../EV-PCAP-004/diagnostic-sensor.pcap)/[Victim](../EV-PCAP-004/diagnostic-victim.pcap). 원본재복사0.
Rule / Incident / ATT&CK: 변경·신규 탐지·침해·기법 판정 없음. 원래 BENIGN capture의 관련 SID는 EV-PCAP-004 범위를 따른다.
Git Commit: existing main; 새stage/commit/push0. beforeHEAD3db8b8af434e824f664f72f4a31957a8afa9f00d.

## Phase Result

Phase: PCAP query rejection/API schema correction and bounded offline validation

Status: PASS — 위 Result 범위만.

### Completed / Changes

[Engine patch](pcap-carver.task-only.patch)는 unsupported keys를 원본 접근 전에 ValueError로 거부한다. 시간구간 카빙 기능을 추가하지 않았다. [Request model patch](request-model.task-only.patch)는 extra를 금지하고 기존 engine port/proto별칭을 명시하며 int/string/actualbool을 보존해 bool·float coercion 우회를 막는다. Alias conflict는 기존handler400을 유지한다. 다른App AST/provider선택과 engine의다른method는동일하다. [Contract diff](contract.task-only.patch)와 [새 test source](test-pcap-query-boundary.py)가 이 경계를 명시한다. 기존 dirty source/HEAD/diff는 private에 보존했다.

### Before / Regression history

[Before defects](before-defects.json)는 unsupported start/end가 matched_query에 남고 whole632B/8record scenario_inspection성공으로 반환된 사실, 실제API모델이 time키·port/proto를 묵살한 직접handler결과, float22.0→22·protocoltrue→ICMP1·bidirectional1→true의 실제 coercion 우회를 보존한다. 여기의 App1cefd600…은 그 당시 exact private preimage이며 현재 source라고 표기하지 않는다. 과거 [EV-REPO-012](../EV-REPO-012/metadata.md)를 수정하거나 결과를 소급 교체하지 않았다.

[Regression history](regression-history.json)는 before38중36FAIL과 중간after38중3NameError를 selected JUnit fields/실제failure본문으로 구분한다. 중간 오류는 AST fixture globals에 PcapIntegrityError가 빠진 하네스 결함이었다. testpreimage·원문은 보존했고 fixture namespace만 고쳤으며 product source나기대값은그때추가변경하지않았다. 최종 [전용38JUnit](final-dedicated.junit.xml)+[기존direct70JUnit](existing-direct-consumers.junit.xml)은 **108개 서로다른 local synthetic-fixture regression PASS**다. 이전실패/중간실행을합산하지않는다.

### Runtime Values / Offline original-byte tests

[Runtime original cases](runtime-original-cases.json)는 원래6capture를 새 collector의RUNTIME선언만으로 채택하지 않았다. 봉인 SHA·원전captureJSON/base64·public 원본 bytes를 재대조하고 stdlib독립parser로 각Sensor의 실제5tuple과원래record번호/헤더/packet/timestamp바이트로 기대값을 만들었다. 동일23query의download는 그 기대bytes와같았고 sourceSHA·derivedSHA·RUNTIME origin을 유지했다. 미관측UDP 사례를 만들지않았으며 UDP 요청은 실제 corpus의 no-match 검증이다. 무일치는 다른자료로fallback하지않았다.

통제된480B privatecopy만변조해 original/derived download·inspect·carve 네directmethod의hash거부를확인했다. 미지원enginequery2건은원본read0, actualmodel/handler경계7건과directResponse body다운로드3건은PASS다. recordtimestamp바이트보존은time-window filtering지원과다르다. 이 Python 실행은 새PCAP캡처/네트워크재생/nativeIDS/VM/모델통신이아니다.

### ASGI / Limitations

[ASGI status](asgi-status.json)는 최초Windows full-app attempt의strictaudit socket.bind차단을 **BLOCKED**로보존한다. 정확한freshsocketpair의fd/tuple·호출경로를별도인수하거나네트워크/write경계를완화·재시도하지않았다. 후속인수는 actualPydantic모델과정확한handler/directResponse본문이며HTTP transaction/ASGI pipeline/UI/auth를통과했다고하지않는다. API extra의422는계약기대값이지신규실측HTTP응답주장이아니다. 개별coercion명령시각은원래JSON에없어다른관측시각으로채우지않는다.

좁은상위docs/UI검색은time-window carving명시요구를찾지못했고UI는5tuple필드를보냈다. 이결과는모든문서에요구가없다는전역증명이아니다. 없는시간기능을발명하는대신미지원키의false-success를막았다. 저장소 source 변경전후·모든원본SHA는검증창내동일성을확인했으며현재Lab readiness/새탐지·Wazuh의증거로확대하지않는다.

### Evidence / Git / Gate / Next Phase

[Validation summary](validation-summary.json), [source changes](source-changes.json), [source index](source-index.json)는실제offline관측시각과과거capture시각, exact localJUnit/diff/testsource와명시JSONprojection을구분한다. 기존sealed evidence/원본PCAP/registry/VM/망은변경하지않았다. sourcefix에대한독립읽기review는blocker없음이었으며부모의최종보안검토·공개인수는별도다. 새commit없음.

Gate: local correction와기존runtime-byte 처리한정PASS. canonical gate변경0; 이collector의global_gates=BLOCKED로전체인수를승격하지않는다. 실제HTTP/ASGI및필요한후속통합·전체release는별도인수한다.

공개전actualWazuh8값·인코딩변형/private-key/JWT검사0건. 부모의Lab포함9값최종검토는별도다.
