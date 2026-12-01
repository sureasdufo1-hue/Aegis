# EV-REPO-027 — C2 분류만으로 침해를 확정하는 경로 제거

Evidence ID: EV-REPO-027  
Requirement: 경보·분류와 검증된 사건 판정 분리  
Design: AGENTS evidence/verdict policy / CandidateIncident 요구 / 승인 구조 유지  
Implementation Phase: Phase22 관제 상관 소비 경계  
Test: canonical focused02 / regression root01  
Scenario: 로컬 합성 이벤트; 원격·공격·모델 호출0  
Timestamp: 2026-11-26 KST  
Component: CorrelationEngine / BatchCorrelationEngine  
Expected: 네트워크 분류만으로 CONFIRMED_COMPROMISE를 부여하지 않음  
Actual: 미해결 후보 문구, 조사 우선순위·플레이북·대상·시각 보존  
Result: PASS — 저장소 구현과 로컬 합성 회귀 범위  
PCAP / Raw Event / Incident / ATT&CK: 실제 인수 NOT VERIFIED  
Git Commit: 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

core의 C2/유출 stage가 있다는 이유만으로 `CONFIRMED_COMPROMISE`를 반환하던 분기를 제거했다. 기존 모델의 `SUSPICIOUS_ATTEMPT`를 유지하고 verdict는 `UNRESOLVED: Correlation candidate`로 명시한다. batch도 속도/단계를 상관 후보로 표시한다. 실제 성공 실행·비인가 사용·침해 판정을 제공하는 검증된 provider는 연결되지 않았다. raw의 `verified=true`/`outcome=success` 같은 호출자 주장을 그 provider로 취급하지 않는다.

분류 규칙·상관 대상/키/창·candidate 생성 기준·심각도·플레이북·시각 계산·모델 스키마는 바꾸지 않았다. 단일 CRITICAL·차단된 reverse-shell 문구·서로 다른 대상·역순 도착·유출 SID·호출자 outcome·느린 패턴과 중립 volume을 검사했다. 승인900초/네 키/Redis 등의 잔여 구현은 이 수정으로 해소하지 않는다.

집중98개 PASS, 관련27모듈503개 PASS/실패0/오류0/skip0이다. 이 두 실행은 겹치는 회귀이므로 합산하지 않는다. 최초 집중 실행은 target 집합은 맞았지만 기존 verdict 문구 assertion3개가 남아3FAIL/95PASS였고 원문을 보존했다. 해당 문구와 미해결 prefix 검사를 정합화한 뒤 같은98개를 통과했다. 두 source와 새11개 테스트의 Ruff는 PASS다. 기존 test_correlation의 C40843건은 수정 전 사본과 현재에 동일하게 남으며 전체 lint PASS라고 주장하지 않는다.

기존 후보 core/batch와 canonical 결과가 정확한 byte로 같고, [REPO026](../EV-REPO-026/metadata.md)의9개 source 중 다른7개 핀은 유지했다. 실행 중인 API/대시보드를 reload하거나 배포하지 않았다. 수동 notification fixture와 legacy 화면의 다른 확정 문구까지 이 두 파일의 수정으로 제거했다고 주장하지 않는다.

## Phase Result

Phase: C2 판정 오판 수정. Status: PASS — 저장소·로컬 합성 회귀 한정.

### Completed

- 근거 없는 침해 확정 분기를 제거하고 상관 후보·조사 경로를 보존했다.
- 변경 전 사본·최초 실패·교정 후 시험을 구분해 보존했다.

### Runtime Values

새 운영 관측·원격 호출·provider 호출 없음. 입력은 SYNTHETIC이다.

### Tests

집중98개와 관련503개 회귀 PASS. 범위·실패 이력·기존 lint는 [selected](c2-claim-selected.json)를 따른다.

### Evidence

[Manifest](artifact-manifest.json)에 실제 source/test·JUnit·stdout·사본·Root 검토와 독립 검토를 결속한다.

### Issues

검증된 사건 판정 provider·운영 배포·전체 상관 계약·실제 조사/튜닝·SIEM/E2E/Release는 BLOCKED다.

### Changes

core/batch2개와 관련 assertion2개, 새 합성 회귀 모듈1개를 수정·추가했다. VMware·네트워크·IDS/SIEM·버전 변경 없음.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest.

### Gate

Gate: 실제 사건 판정 / SIEM / E2E / Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

auth 단일 파일의 실제 I/O·fresh Root admission을 완성한 뒤 제한 배포와 원 EVE/같은 Wazuh 문서를 별도 인수한다.
