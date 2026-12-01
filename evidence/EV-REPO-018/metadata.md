# EV-REPO-018 — Snort source rule identity와 로컬 소비자 회귀

Evidence ID: EV-REPO-018  
Requirement: AGENTS9·13·17·18·24·28; source rule ID를 발명하지 않고 원문·출처와 일치 검증을 보존한다.  
Design: [승인 구현계획](../../docs/04-deployment/10_IMPLEMENTATION_PLAN.md), [LLD](../../docs/03-design/08_LOW_LEVEL_DESIGN.md), [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)·[ADR-015](../../docs/02-architecture/ADR-015-RAW-EVENT-REFERENCE.md). VMware/passive·고정 보안 제품 버전 유지.  
Implementation Phase: 기존 Snort parser의 compound/scalar ID 해석·일치 검증.  
Test: identity01 92개 + regression01 140개 = 중복 없는232개, 실패/오류/skip0. 이전 EV-REPO-017의140개를 더하지 않는다.  
Scenario: 구성된 SYNTHETIC 입력과 과거 합성 PCAP 기반 native Snort 출력의 읽기 전용 로컬 처리. 새 live capture/engine 실행이 아니다.  
Timestamp: 실제 identity01 2026-11-25T02:04:05.775824+00:00–02:04:06.775898+00:00; regression01 02:04:13.302640+00:00–02:04:15.206083+00:00. 공개 package 작성 2026-11-25T02:42:54.392126+00:00.  
Component: `snort_parser.py`·`snort_identity.py`·전용 identity test 및 선택 소비자.  
Expected: compound/scalar ID의 typed uint32 검증·일치, 누락 SID 거부, 기존 원문·출처 유지와 오류 뒤 복구.  
Actual: 최종232/0/0/0과 동일18개 source/hash map. Ruff는 기존 관측을 기록하며 새 lint 실행을 만들지 않았다.  
Result: PASS — 이 로컬 ID/소비자 검증 범위만. 실제 웹 PCAP의 별도 native 결과와 전체 SIEM/E2E/Release는 이 package의 인수가 아니다.  
PCAP: 새 캡처·송출·재생 없음. [EV-SNORT-006](../EV-SNORT-006/metadata.md)의 과거 합성 PCAP 기반 native 출력은 여기 다시 복사하지 않는다. [실제 웹 PCAP](../EV-E2E-005/metadata.md)의 새 native 대조는 Root의 별도 증거로 판정한다.  
Rule / Incident / ATT&CK: 새로운 탐지·침해·기법 판정 없음.  
Git Commit: 새 stage/commit/push 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d.

## Phase Result

Phase: Snort compound/scalar source identity and selected local consumers

Status: PASS

### Completed

`rule`이 있으면 `gid:sid:rev`의 세1–10 ASCII decimal component를 uint32로 읽는다. zero-padding을 허용하되 원문은 바꾸지 않는다. scalar가 함께 있으면 각 값이 독립적으로 정수·범위 검증을 통과하고 compound와 같아야 한다. 일부 scalar만 있어도 동일하다. present invalid/null/bool/float/string/음수/초과·충돌을 다른 표현이나 default로 가리지 않는다.

compound `rule`이 없는 legacy profile은 명시된 SID를 요구한다. gid/rev는 키가 없을 때만1이라는 기존 호환 규약을 유지한다. 이는 engine이 해당 값으로 관측했다는 증거가 아니다. 명시된0도 wire 값으로 보존하지만 구성된 signature나 rule-authoring 허용을 뜻하지 않는다. custom SID 대역은 모든 builtin event를 제거하는 ingest filter가 아니다.

### Runtime Values / Tests

[전용 JUnit](tests/identity01.xml)은92/0/0/0이고 [기존 소비자 JUnit](tests/regression01.xml)은140/0/0/0이다. [읽기 closure](validation-closure.json)는 testcase `(classname,name)`의 교집합 없이232개임과18개 source/hash의 실행 전후·현재 동일성을 검증했다. 이 closure는 새 시험 실행이 아니다.

전용 회귀는 compound-only·scalar-only·동시/부분 표현, explicit zero/최대/초과, malformed·타입·누락·충돌·custom-range 독립성, 원문·SHA·offset·기본 비노출과 거부 후 복구를 검사했다. 소비자 시험에는 in-process TestClient GET5회와 mock/capturing provider가 포함된다. 실제 모델·guest·native IDS 호출0은 검토된 호출 경로 기준이며 OS 네트워크 감시의 측정값이 아니다. Root의 별도 native 작업이 없었다는 주장도 아니다. Starlette/httpx 경고1건은 [소비자 stdout](tests/regression01.stdout)에 보존했다.

### Evidence

[현재 parser](sources/analyzer__parsers__snort_parser.py)·[helper](sources/analyzer__parsers__snort_identity.py)·[test](sources/tests__test_snort_identity.py)는 실제 시험 소스의 정확한 사본이다. [원본 실행 영수증](tests/identity01-receipt.json)과 [소비자 영수증](tests/regression01-receipt.json), 두 JUnit/stdout/stderr를 byte-exact로 보존한다. 원 receipt 안의 runtime argv/경로는 역사 실행 위치이며 공개 payload 경로와 혼동하지 않는다.

[고정 source 문맥](pinned-rule-identity-source-context.json)은 scalar/compound formatter의 같은 uint32 getter, SigInfo의 explicit zero와 rule-authoring 제약의 차이를 archive/member SHA·symbol anchor·pinned official URL로 연결한다. source 검토는 새 native 실행이 아니다. [Ruff 전사](ruff-observation-transcription.json)는 Parent tool chunk `e4431a`의 보고된 PASS와 기존 child static 관측을 구분하며 raw stdout을 발명하거나 다시 실행하지 않는다.

**[역사6행 선택 ID](historical-identity-selected.json)는 원래부터 scalar와 compound가 일치했다.** 기존 parser가 이6행의 SID를0으로 읽었다고 주장하지 않는다. 원본은 native 엔진이 합성 PCAP을 처리한 과거 출력이며, UNKNOWN 분류와 같은 ID·원문·SHA를 확인하는 하위 호환 fixture다. Compound-only 문제는 명시적으로 구성한 SYNTHETIC record에서 검사했다. [source index](source-index.json)는 기존 공개 증거의 불변 사본과 의존성에 연결한다.

### Issues

이 결과는 실제 웹 PCAP의 새 normal/SQL native 결과, 전체 Snort rule load/동작·엔진 동등성·실제 UI·조사/튜닝의 인수가 아니다. ID 구문·일치 검증은 실제 source 기원이나 rule load/detection의 단독 증거가 아니다. legacy default도 관측 값이 아니다. 기존 protocol/signature 기본값·공통 모델·5-parser·영속 DLQ는 남아 있다.

[원문 UTF-8 FAIL](../EV-E2E-005/correlation-and-representation-selected.json)과 [ECS 시간 권위 미결정](../../docs/02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md), 실제 ECS writer/저장·조회·전체 SIEM/E2E/Release BLOCKED는 유지한다. [정식 원장](../runtime-gates.json)의9개 최소조건 PASS/5개 BLOCKED와 SHA82e249…는 변경하지 않는다.

### Changes / Git / Gate / Next Phase

새 helper·test와 기존 parser ID 추출만 변경했다. 룰·Lua·서비스·VM·주소·방화벽·고정 버전·기존 봉인 증거를 이 로컬 변경에서 수정하지 않았다. Git은 main/기존 HEAD 유지, 새 stage/commit/push 없음이다. Gate는 로컬 source ID와 소비자 회귀에 한정해 PASS이며 전체 pipeline은 BLOCKED다. 실제 웹 PCAP 대조와 원문/룰 연결은 Root의 별도 실행 증거로 이어 간다. 최종 release 완료를 선언하지 않는다.
