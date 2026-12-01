# EV-UI-003 — 새 실측 한 건의 현재 목록 표시

Evidence ID: EV-UI-003  
Requirement: 합성·출처 미확인 자료를 현재 실측 경보로 표시하지 않음  
Design: EVIDENCE_CONSOLE_DESIGN_2026-11-25 / ADR-015 / ADR-016  
Implementation Phase: 로컬 관제 화면의 제한 회귀 (native Wazuh Dashboard 인수와 별도)  
Test: TLS/최소권한 Wazuh read → 외부 검토 source commitment → 현재 목록  
Scenario: fresh-sql-20261125-02  
Timestamp: API21:59:07 / 브라우저 화면의 query21:59:38 KST, 2026-11-25  
Component: 127.0.0.1:8866 로컬 미리보기  
Expected: 원문·PCAP·동일 문서 검토를 통과한 한 건만 표시, 미확인 자료·집계 추정 금지  
Actual: API200, returned3/admitted1/withheld2; 브라우저에서 동일 tuple·SID/rev·문서 ID 한 건 표시  
Result: PASS — 기록한 시점의 API/브라우저 표시 범위만  
PCAP / Rule: EV-PCAP-005 / SID9010001 rev3  
Incident: 새 사건 등록·현재 조사 서비스 BLOCKED  
ATT&CK: 이 화면에서 별도 매핑 인수하지 않음  
Git Commit: 미커밋, 기준 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[EV-E2E-006](../EV-E2E-006/metadata.md)의 독립 원문·수신 시각·paired PCAP·Wazuh metadata 결합을 실제로 통과한 commitment만 trusted launcher에 연결했다. 원천 시각은21:53:14.710455 KST이며 쿼리 시각이나 현재 시각으로 대체하지 않았다. 전체 경보·EPS·차단 수는 null/`—`, severity는 `미확인`, 조사 서비스는 `미연결`, 전역 runtime_verified는 false를 유지했다. 출처 미확인2건을 위협·차단 수로 해석하지 않는다.

기존8865 미리보기는 보존하고 별도 loopback8866(PID23620 관측)를 실행했다. source payload·원문·PCAP·로컬 경로는 API로 노출하지 않는다. sourcecommitment 파일/원문이 바뀌면 재인수가 필요하다. 조회는 요청 시 제한적으로 수행하며 현재15분 구간 밖 사건이나 유효기간60초를 지난 결과를 현재로 붙잡지 않는다. reader 검토기한은2026-11-26 09:00 KST이며 이는 backend 계정의 자동 폐기를 뜻하지 않는다.

CUA로 실제 화면의 접근성 상태와 스크린샷을 확인했다. 스크린샷은 대화 도구 출력에 표시했으며 저장된 JPEG 파일을 주장하지 않는다. 공개 artifact는 선별 관측 JSON이고 원 API 응답은 private runtime에 보존했다. 자체 관제 화면 확인을 native Wazuh Dashboard의 새 문서 GUI·전체 SIEM/E2E/Release PASS로 대체하지 않는다.

추가 실제 관측: 원천 발생 후953.199985초 시점에 같은 문서가 현재15분 구간에서 제외됨을 새 API 응답으로 확인했다(geout-observation.json). 시각을 갱신하거나 과거 사건을 현재 목록에 고정하지 않았으며 전역 runtime_verified=false를 유지했다.
