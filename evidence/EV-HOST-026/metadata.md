# EV-HOST-026 — 센서 최신 원문과 별도 복구 사본

Evidence ID: EV-HOST-026  
Requirement: 운영 변경 전 원문·소유권·현재 identity와 복구 사본 확보  
Design: ADR-013 / ADR-014 / 단일 auth 승격 준비  
Implementation Phase: Phase10–12 운영 전제 확인  
Test: fresh-source01 / Root raw-binding review02  
Scenario: Sensor 관리 SSH를 통한 읽기 전용 수집, 시험 패킷0  
Timestamp: 2026-11-25 19:13:43–19:13:44 UTC / 2026-11-26 04:13 KST  
Component: soc-sensor / pinned readonly collector / 보호된 호스트 사본  
Expected: source6·support2·운영 auth 원문 일치, state와 auth 별도 사본  
Actual: 정확한12경로 FD·ancestor 관측, 게스트 원문 사본2개와 저장소 사본1개  
Result: PASS — 해당 시각의 수집·원문 결속·사본 범위만  
PCAP / Incident / ATT&CK: NOT VERIFIED; 새 캡처·공격·인증 시험 없음  
Rule: 운영374B와 저장소1,278B를 분리; 후보 운영 반영0  
Git Commit: 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

운영 auth374B SHA `43a38deec5478167e03032b9d874104f428f30b2bbc9aa4730649ead20d2166a`와 state18,399B 원문을 **호스트 private 사본**으로 보존했다. 저장소 auth1,278B는 별도 사본이다. 파일 본문·unit/proc 원문·자격증명은 이 증거 폴더에 공개하지 않는다. 큰 source의 해시는 게스트 FD 판독과 원시 SSH 출력에 결속된 관측이며, 큰 본문 전체를 호스트로 반출하거나 복원한 결과가 아니다.

12경로의 no-follow dirFD·열기 전/후 FD·마지막 named path와 전체 SHA, 완전한 ancestor identity를 기록했다. source6와 support2·운영 auth는 승인된 byte/길이 핀과 일치했다. 별도 고정 discovery의 source7 메타데이터·해시와 PID/시작 tick·argv/cgroup을 대조했다. 관측 PID48708/start_ticks5608092/UID110, unit 시작56080935307µs, NRestarts0이다. `Job` 원문은 빈 문자열이다. 최초 Root inline 검사가 이를 `0`으로만 가정하여 실패했으며, 기존 계약이 허용하는 빈 문자열/0의 no-job 조건으로 review02를 교정했다. 원문을 바꾸거나 재조회한 것이 아니다.

ONLINE15/finalized/unarmed·state SHA `d7badcbdae3bc5f4d60339e2436696fcfa6f3b35e89ea706f482330c430892d9`와 frozen359f fullguard를 확인했다. ens38에는 L3 주소가 없었다. 이 시각 이후의 identity나 서비스 기동 준비를 인수하지 않는다. 최종 unit/proc 재측정·SC kernel peer·lock 획득·양 role의 새 VALIDATION 전환·운영 복원은 별도다.

호스트 C 여유52,569,255,936B·메모리 여유12,229,232KiB, 게스트 디스크 여유 약4.71GB·MemAvailable2,269,348KiB/swap0을 관측했다. 향후 실행 시의 자원 admission이나 지속 여유 보장은 아니다. private 디렉터리는 상속을 차단하고 사용자/SYSTEM/Administrators 세 principal만 FullControl로 설정해 readback했다. SSH를 닫았으며 게스트 설정·서비스·망 변경은0이다. 관리 SSH/sudo 로그와 읽기 atime은 생길 수 있다.

## Phase Result

Phase: 변경 전 센서 원문·사본 확보. Status: PASS — 읽기 전용 수집 한정.

### Completed

- 운영 auth/state2개와 저장소 source1개를 create-only 사본으로 구분했다.
- 원시 stdout·JSON·파일 SHA·복구 사본 byte와 별도 discovery를 대조했다.

### Runtime Values

선택 수치와 정확한 관측 시각은 [selected](fresh-source-selected.json)를 따른다.

### Tests

실제 SSH 수집1회와 로컬 raw 결속 review02 PASS. 최초 no-job 표현 가정 오류는 이력으로 보존했다. 운영 쓰기·stop/start·실제 복구 시험은0이다.

### Evidence

[Manifest](artifact-manifest.json)에 collector·driver·검토 소스·원시 출력·private 사본·ACL/자원 영수증의 해시를 연결했다.

### Issues

이 ONLINE 사본은 후속 VALIDATION 모드에서 다시 확보할 변경 직전 사본을 대신하지 않는다. 실제 I/O transaction·기동/복구·SIEM/E2E 인수는 BLOCKED다.

### Changes

private 수집 소스와 호스트 사본만 추가했다. VMware·주소·고정 버전·운영 source는 유지했다.

### Git

Branch: main. Commit: 없음. SHA: 위 HEAD 및 manifest.

### Gate

Gate: 후보 운영 승격 / SIEM / E2E / Release. Result: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

실제 I/O component와 격리 파일 시험을 검토하고, 별도 Root admission·fresh 양 role/lock·최신 VALIDATION 사본을 갖춘 제한 transaction을 완성한다.
