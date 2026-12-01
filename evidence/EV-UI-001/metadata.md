# EV-UI-001 — 실측 전용 콘솔의 로컬 인수

Evidence ID: EV-UI-001  
Requirement: 사용자 승인 실측 전용 관제 화면, 근거 없는 값·합성 예시 제거  
Design: [콘솔 설계](../../docs/03-design/EVIDENCE_CONSOLE_DESIGN_2026-11-25.md)  
Implementation Phase: 새 UI/read-only API의 로컬 확인; 전체 Phase20/Wazuh 인수 아님  
Test: console_data/API/shell와 기존 root 문서 회귀55개, JavaScript 구문 검사, 실제 desktop browser 확인  
Scenario: 현재 미확인 → 보존 실측5/사례3 → SQL/진단 조사 → 현재 범위 복귀  
Timestamp: JUnit 시작2026-11-25 16:23:12 KST; browser 자료 조회16:25:18 KST; 기록07:33:04 UTC/한국16:33:04  
Component: FastAPI console view + vanilla HTML/CSS/JS  
Expected: 과거/현재 분리, 원문 기본 비노출, 정확한 PCAP/사례, 실패 보존, 예시 fallback 없음  
Actual: [결과](verification.json)의55/0/0/0과 실제 브라우저의 범위 전환·조사·미측정 표시 확인  
Result: **PASS — LOCAL READ-ONLY CONSOLE SCOPE ONLY**  
PCAP: 기존 승인 원본8개, source는 EV-PCAP-003 / EV-E2E-005. 새 capture 없음  
Rule: 기존 선택 SID/rev 표시; 새 runtime rule 인수 없음  
Incident: recon-20261124 / diagnostic-20261124 / web-sql-20261124의 역사 자료  
ATT&CK: 기존 자료의 분석/저장 분류만 표시; 새 technique 판정 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 commit 없음

원본 [JUnit](../../runtime/console-redesign-2026-11-25/pytest-01.xml)과 [출력](../../runtime/console-redesign-2026-11-25/pytest-01.log)은 private runtime에 보존한다. verification.json은 실제 결과와 소스 해시를 수동 선별한 metadata이며 시험 실행기를 대신하지 않는다. JUnit12.079초와 console12.14초는 서로 다른 측정 형식이며 합산하거나 같은 값이라고 표기하지 않는다.

브라우저는 임시 loopback preview에서 실제 페이지를 열어 확인했다. 스크린샷은 도구 응답에 표시했으며 존재하지 않는 screenshot 파일을 evidence로 참조하지 않는다. 자동화 label locator가 한 번 일치하지 않았고 실제 관측한 select ID로 전환했다. 앱 console error/warning은0이었다. 모바일·전체 접근성·모든 다운로드 조작을 브라우저에서 재현했다고 주장하지 않는다.

SQL 원문 UTF-8 **FAIL**, 현재 collector 미연결, 기존 최소조건9 PASS/5 BLOCKED와 전체 SIEM/E2E/Release BLOCKED는 그대로다. 이 새 콘솔의 브라우저 확인을 Wazuh Dashboard의 미인수 문서 화면 검증으로 승계하지 않는다.
