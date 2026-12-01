# EV-INTEL-021 — 실제 인증 관측의 조사 연결

Evidence ID: EV-INTEL-021  
Requirement: 기존 인증 수집 경로를 실제 관제·조사·자산 맥락·보고서에 연결한다.  
Design: AUTHENTICATION_OBSERVATION_INTAKE_2026-11-29, 기존 observation/WorkStore/AI 입력 계약  
Implementation Phase: 표준 host 콘솔의 호스트 인증 관측 접수  
Test:310개 영향 검사, 실제 정상/단일 실패/정상·원 auth.log/Manager·CUA/API·TTL·표준 재실행  
Scenario: 승인 Attacker10.77.20.20→Victim10.77.30.20:22의 잘못된 password1회와 정상 대조2회  
Timestamp:2026-11-28T16:03:52–16:03:55Z의 Manager 수신 및 후행 관측; KST11월29일  
Component: 기존 Victim Agent002/Wazuh4.14.7·Manager·표준8878·로컬 WorkStore  
Expected: 실제 분류/주체·계정 가명·원천/시간/TTL 분리·조사/보고서 보존, 자동 조치0  
Actual: native-flow-summary/native-authentication-control/native-source-comparison/native-expiry/runtime-final 참조  
Result: PASS — 아래 기록된 한정 범위만. 전체 Core/AI/E2E/Release는 미인수.  
PCAP: 미수집. 암호화 SSH의 TCP 관측으로 인증 결과를 대체하지 않는다.  
Rule: 기존 Wazuh5715/3 SUCCESS·5760/5 FAILURE 실측;5716/5 지원은 소프트웨어 검사 범위. 운영 규칙 변경0.  
Incident: 시험 활동의 설명과 호스트 침해를 구분한다. 업무는 원천NOT_VERIFIED·accepted=false·침해UNRESOLVED.  
ATT&CK: 단일 승인 실패 시험에 강제 매핑하지 않는다. vendor MITRE 태그를 현재 행위 판정으로 전이하지 않는다.  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, worktree 변경, stage/commit/push 없음.

## 인정 범위

- 기존 수집 GET의 Agent002/auth.log/sshd 고정 scalar 원천만 별도로 접수하고 journald 중복을 제외한다. 계정 원문 대신 원천 범위 SHA 가명을 사용한다.
- 실제 정상→단일 실패→정상의 인증 결과와 원 auth.log/Manager3행·수집 화면의 분류가 일치했다. 실패1건의 조사·자산 후보/과거 사례·보고서·실제 TTL 거부·표준 재실행을 확인했다.
- 표준 원장의 기존14records와 private 자료5파일, B/C14933B·웹8105B 보고서 및 모델 lock/정식 원장을 보존했다. 실제 auth 업무1record만 추가했다.
- 같은 만료 상태의8350B 다운로드/API bytes가 같으며 SHA `a7101c38d2fb3bd50b387fa6bf3dbd107aa3efb76961cb5f351787225c18c89b`다.

## 한계·실패 보존

Indexer 문서/PCAP·현재 자산 신원/영향·반복 실패 catalogue·auth AI native 품질·실제 auth 중복 POST·전체 수집 건강은 미인수다. auth dedup과5716은 소프트웨어 fixture 범위다. 모델 생성·규칙/서비스/네트워크/계정 변경·운영 조치는0이다.

다른 TTL 상태를 비교한 최초 보고서 FAIL, ID lookup 준비 SyntaxError, 구버전 프로세스의 새 원천 원장 읽기503을 별도로 보존했다. 최종 상태의 성공으로 초기 결과를 덮어쓰지 않는다. 초기 lookup 기록은 도구 결과에 근거한 명시 관측이며 최초 stderr 전체를 재실행/복원한 자료가 아니다. preview journal 분리·호환 코드 선반영을 표준 전환 절차에 추가했다.

해시는 저장 bytes/원천 내 결속이며 원천 진실성·사람의 인증 서명이 아니다. raw username/password/full_log/원문·자격 파일은 공개하지 않는다. 이전 FAIL·정식9 PASS/5 BLOCKED는 유지한다.

[실행 기록](../../docs/04-deployment/AUTHENTICATION_OBSERVATION_EXECUTION_2026-11-29.md) · [조사 보고서](../../docs/07-investigation/INV-AUTH-20261129-01.md)
