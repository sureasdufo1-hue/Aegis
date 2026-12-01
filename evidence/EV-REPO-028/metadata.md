# EV-REPO-028 — 인증 빈도 규칙의 저장소 기준 반영

Evidence ID: EV-REPO-028. Requirement: AGENTS.md §§12/17/18/20 및 FR-CORR-001의 근거 있는 후보 판정. Design: DESIGN-ISSUE-009·AUTH_RULE_PROMOTION_PREPARATION_2026-11-26; 승인 VMware·고정 버전 유지. Implementation Phase: canonical detection-source correction. Test: 신규 source5개+기존 consumer/SID/API 회귀80개, 정적 SID 검사. Scenario: 저장소 규칙의 과장된 인증/ATT&CK 선언 제거. Timestamp:2026-11-26KST; 정확 publication UTC는 [선택 사실](selected-source-facts.json). Component: Suricata9020 source·repository catalog. Expected: 매칭 보존·중립 표현·source/runtime 구분. Actual: 아래 결과. Result:**PASS — 저장소 수정만**. PCAP: 기존SURI016의 SYNTHETIC14개 참조·새 PCAP 없음. Rule:9020001r3/9020010r3. Incident:N/A. ATT&CK: 자동T1110 매핑 제거·새 행동 매핑 없음. Git Commit:기존HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`;이번 commit없음.

## Phase Result

Phase: canonical 인증 트래픽 빈도 source 반영. Status:**PASS — local source와 명시한 회귀만**.

### Completed

- `suricata/rules/9020-auth-bruteforce.rules`를 실제 고정 엔진으로 검사한 후보와 바이트가 같은1,161B/SHA `4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469`로 교체했다.
- 두 SID와 header/flow/flags/content/URI/threshold를 유지하고 rev3·misc-activity·정확한 SYN 패킷/POST 요청 빈도 설명을 적용했다. 네트워크 빈도만으로 선언하던 T1110·Credential Access metadata를 제거했다.
- 전환 전 저장소1,278B/SHA `9c537ea1d938ba6caa30236d632caa42642e1b8fc1362dfd84bc842d74086b3f`와 diff를3ACE로 보호된 private 경로에 보존했다. 이 사본은 운영 auth374B의 원복 자료가 아니다.
- `.gitattributes`에 이 canonical 파일의 LF와 최신 봉인 증거의 byte 보존을 명시했다. `core.autocrlf=true` 필터의 blob와 원 bytes blob가 같음을 읽기 검사했다. 실제 checkout/index 변경 검사는 아니다.

### Runtime Values

이번 copy의 guest 접근·배포·서비스 제어는0이다. 운영374B/`43a38d…`는 [HOST031](../EV-HOST-031/metadata.md)의 마지막 실측이며, copy 뒤 새 guest 조회를 수행했다고 주장하지 않는다. 저장소1161B·전환 전 저장소1278B·운영374B를 구분한다.

### Tests

새 source5개와 consumer53/SID15/asset API7/MITRE API5의 **85개 로컬 회귀 PASS**. Root도 같은85개를 재실행했다. 기존 Starlette deprecation warning1개를 유지했다. 정적 source inventory는 Suricata26/Snort14/Wazuh9, 오류0/경고0이며 native 엔진 구성이 아니다. 새 테스트 Ruff·diff 검사 PASS.

초기85개 중2개는 claim 필드를 제거한 비교식의 끝 공백 차이로 실패했다. 실제 rule·매칭 조건은 바꾸지 않고 그 표기만 정규화했으며 초기 JUnit을 보존했다. 새5개는 private runtime 파일 없이 canonical exact bytes·매칭·rev·분류·실제 source catalog의 SOURCE_ONLY/NOT VERIFIED·MITRE 없음·live hit 없음·SID 소유를 확인한다.

후보 자체의 과거 native 근거는 [SURI016](../EV-SURI-016/metadata.md)의 전체14개 SYNTHETIC 작업/고정12조건 PASS·미정2행동 BLOCKED다. 이번 copy에 맞춰 새 `suricata -T`·탐지·PCAP·Wazuh·튜닝을 실행한 것은 아니다.

### Evidence

[불변 rule 사본](rule.rules), [선택 사실](selected-source-facts.json), [artifact 핀](artifact-manifest.json), private canonical-auth preimage/diff·초기/최종/Root JUnit·독립 검토·Git 필터 검사를 연결한다. 현재 수정 가능한 source/test/attributes의 이력 bytes는 별도 snapshot으로 보존한다.

### Issues

운영 Suricata/Wazuh 승격·실제 인증 결과·행동 기반 ATT&CK·실제 SIEM/E2E는 미인수다. source catalog를 live 활성화·hit·탐지 PASS로 표시하지 않는다. 실제 실패 로그인은 별도 안전 조건 입증 전 보내지 않는다.

### Changes

canonical rule2줄·신규 source 회귀·Git byte 보존 설정과 증거/문서를 수정했다. VMware 구조·주소·고정 버전·운영 source/서비스·방화벽을 이번 작업에서 변경하지 않았다.

### Git

Branch:main. 이번 작업의 stage/commit/push 없음. 기존 다른 작업의 변경은 보존했다.

### Gate

Gate: canonical source 수정/로컬 회귀 **PASS**. 운영 배포·실제 탐지/인증·SIEM/TUNE/E2E/Release **BLOCKED**. 원장9개 최소 PASS/5개 BLOCKED는 유지한다.

### Next Phase

실제 Root admission/core/operator·primary Ref·준비/재조정과 사본·복구를 먼저 구현한다. fresh 양 role VALIDATION 및 자원/원문을 재확인한 뒤 운영374B→후보1161B를 별도 적용하고 원 EVE/Wazuh를 검증한다. **IMPLEMENTATION IN PROGRESS**.
