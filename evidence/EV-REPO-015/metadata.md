# EV-REPO-015 — 로컬 원문 bytes 보존과 두 parser 회귀

Evidence ID: EV-REPO-015
Requirement: AGENTS17·18·24·28; Implementation Plan10:567–570 원문보존·PII 예외; HLD07:398–404 원문과 source reference; LLD08:447–468 승인5parser·원문보존.
Design: VMware/passive IDS·고정 버전 불변. Python 내부 raw envelope/reader만 개선한다. ECS raw_event_ref scalar/object 충돌은 해결·승인하지 않는다.
Implementation Phase: 기존 EVE/Snort stream→NormalizedAlert의 로컬 원문손실 수정·회귀. 실제 수집/저장 pipeline 인수 아님.
Test: 최종 동일6source에서 기존직접소비자34+전용25=59개, 0failure/0error/0skip. 이전개발24·25회귀를 더해 합산하지 않는다.
Scenario: SYNTHETIC 임시입력과 변형본; 과거 실제 EV-E2E-005 EVE1301B/Manager3435B 두 원문은 읽기전용 로컬해석만. 새 capture/traffic/replay 없음.
Timestamp: 최종 pytest 2026-11-25T00:10:31.739338+00:00–2026-11-25T00:10:38.760179+00:00; 발행 2026-11-25T00:15:28.209713+00:00. JUnit timestamp는 Asia/Seoul이다. 원 capture/EVE·Manager 시각은 기존 EV005를 따른다.
Component: 실제 로컬 .venv Python/pytest; analyzer.evidence·models·raw_json·EVE/Snort parser와 전용test. 원 IDS/VM/SIEM 버전 실측을 이 시험으로 갱신하지 않는다.
Expected: 입력 전체 UTF8 bytes·framing·SHA·byteoffset 유지, malformed 입력을 조용히 복구하지 않음, original 없는 dict를 재직렬화하지 않음, 기본 dump/repr 비노출.
Actual: 59/0/0/0, 최종 source6 SHA 전후 동일. 원문과 별도 normalized dict·internal export만 검증했다.
Result: **PASS — 로컬 reader/envelope·두 parser 회귀 범위만.** ECS wire schema/승인5parser 전체/실제 event.original 저장·재조회/전체 SIEM/E2E는 BLOCKED.
PCAP: 새 PCAP 없음. 원래 4PCAP·실측 관계는 [EV-E2E-005](../EV-E2E-005/metadata.md)에 남기며 중복 복사하지 않는다.
Rule / Incident / ATT&CK: 새 탐지·사건·기법 판정 없음. 기존 SQL 표식 사건의 raw 차이는 유지한다.
Git Commit: 새 commit 없음. 기존 main / HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push0.

## Phase Result

Phase: Local raw-input preservation and direct-consumer regression

Status: PASS

### Completed / Runtime Values / Tests

[최종 JUnit](final-03.junit.xml)은 test_parsers2, data_provenance16, ai_evidence_provenance8, phase31_e2e8, raw_event_preservation25의 실제 로컬 실행결과다. 이름에 E2E가 있는 기존 test도 fake/local 소비자 회귀이며 Lab 전체 인수가 아니다. [실행 receipt](final-03-execution.json), [stdout](final-03.stdout.txt), [stderr](final-03.stderr.txt)는 정확한 부모 출력 bytes다. source6의 실행 전후 SHA가 같다. [검증 분류](local-validation-summary.json)는 이 원문에서 선택·재계산한 JSON이며 guest 명령 출력이 아니다.

기존 phase31 회귀는 TestClient의 /api/health·/api/stats·/api/alerts·/api/incidents·/ GET **5회 local ASGI 호출**을 실제로 수행한다. 이는 통과한 testcase의5개 무조건 분기에서 계산한 값이고 별도 wire packet counter가 아니다. AI provenance 회귀의 Mock/capturing provider 메서드도 실행한다. 외부 VM/Wazuh/Indexer/Dashboard 조회·native IDS·실제 모델추론이0이라는 뜻이며 API/provider 함수 자체의 호출0이라는 뜻이 아니다. 원 receipt의 new_native_guest_API_or_model_calls=0 표기는 [부모 범위정확화](execution-scope-clarification.json)의 이 외부실행 범위로 한정해 읽고 원문을 고쳐 쓰지 않았다.

binary reader는 원래 UTF8·LF/CRLF/공백과 실제 byteoffset을 보존하고 badUTF8/중복키/nonfinite/불완전 JSON을 진단한다. max-record 초과행을 끝까지 한정 chunk로 drain하여 해시만 남기고 다음 정상행을 처리한다. private callback의 raw_bytes는 repr에서 제외하고 raw envelope는 기본 alert/incident dump·repr에서 제외한다. callback 메모리에는 원 bytes가 남으므로 호출자의 별도 취급이 필요하다. 실제 파일 축소와 합성 inode/type 관측을 구분하며 실제 FIFO·심볼릭 링크를 생성하지 않았다. initial end 뒤 append는 다음 reader로 남긴다. 같은inode·같은size의 모든 in-place 수정이나 모든 시점 원천불변을 입증한 것은 아니다.

dict-only 입력에는 원래 bytes가 없으므로 raw_evidence=None이며 원문을 json.dumps로 만들지 않는다. 원천선언 없는 입력은 경로·SHA만으로 RUNTIME이 되지 않고 SYNTHETIC 우선 정책을 유지한다. raw_data는 깊은 복사이고 frozen evidence와 별도다. model_copy와 명시 export/assert_record의 변조 commitment 거절은 시험했으나 임의 Python 코드 전체의 우회방어를 주장하지 않는다. 기본 alert/incident 직렬화의 기존 raw_data 필드는 유지되고 새 원문노출만 늘리지 않았다.

### Evidence / Changes

[Source map](source-map.json)의 ASCII 경로6개는 repository source/test와 **whole bytes·SHA가 같은 스냅샷**이다. 실행 출력으로 부르지 않는다. [Source index](source-index.json)는 소스·최종 JUnit·개발 revision·기존 실제 원문·승인 설계를 구분한다. 소스코드가 이후 변경되어도 이 증거의 정확한6스냅샷은 유지된다. 이 패키지를 독립 환경에 복사해 곧바로 전체앱을 재현할 수 있다는 의존성 완전성 주장은 없다.

기존 [EVE 원문](../EV-E2E-005/sql-eve.ndjson)1301B와 [Manager 원문](../EV-E2E-005/sql-manager.ndjson)3435B를 재작성하지 않았다. 이 시험의 로컬 offset0/device/inode는 과거 guest offset·identity를 입증하지 않는다. 원 guest 범위는 각각[256944158,256945459),[3027194,3030629)라는 **이전 수집 기록**이다. Manager full_log1304B와 EVE본문1300B는 숫자 token 표현이 다르다. [기존 UTF8 FAIL](../EV-E2E-005/correlation-and-representation-selected.json)과 [DESIGN-ISSUE-005](../../docs/02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)는 그대로다.

### Issues

새 API는 export_evidence()의 내부 {reference, original(opt-in)}이며 ECS event/aegis 필드를 출력하지 않는다. 승인 schema05:303·1803의 raw_event_ref keyword와1150–1157 object 예시 충돌은 [DESIGN-ISSUE-006](../../docs/02-architecture/DESIGN-ISSUE-006-RAW-EVENT-REFERENCE-WIRE-SHAPE.md)에 기록한 **SOURCE-OF-TRUTH CONFLICT / BLOCKED**다. 명시 export도 권한·DLP·마스킹을 수행하지 않으며 사전 통제한 호출자만 사용해야 한다. 원시비밀/PII의 자동 로그·외부 전송 허용이 아니다.

LLD의5parser는 SuricataEVE/WazuhAlert/FirewallSyslog/AIGatewayLog/AuditTrail이다. 이번 EVE/Snort 두 경로와 internal envelope를 승인5parser 구현·실제 ECS ingest/index/query의 event.original 완성으로 대체하지 않는다. 기존 finitefloat 정규화는 무손실 Decimal 인수가 아니고 lexical 원문보존과 별개다. 기존 timestamp fallback·누락IP default·일부 non-alert 미정규화는 미수정 P0다. persistent DLQ·불변저장소·보관권한 정책도 이 코드로 구현되지 않았다.

### Git / Gate / Next Phase

Branch: main. Commit/SHA: 새 commit 없음 / 기존 HEAD 위와 같음.

Gate: 이번 local regression 한정 PASS. 기존 정식 원장9개 최소조건 PASS/5 BLOCKED와 sealed 증거는 불변이다. event.original 실경로·schema wire/전체5parser·native Snort/GUI/조사·튜닝/AI/최종 release는 별도 인수 대상이다. 다음은 문서 충돌의 결정과 원문보존 실행 경로별 실제 roundtrip 검증이다.

Child는 공개 전 실제 Wazuh8값·encoded 변형/private-key/JWT를 검사한다. 부모 Lab 포함9값 최종 검토는 별도다. 발행 과정의 새 test/모델/native/게스트/API 실행은0이다.
