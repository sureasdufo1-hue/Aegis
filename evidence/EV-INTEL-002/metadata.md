# EV-INTEL-002 — 공통 사건 인텔리전스와 자산·행동 탐색

Evidence ID: EV-INTEL-002.
Requirement: 새 실측 웹 사건의 공통 인텔리전스 카드, 자산·행동별 관련 사건 화면.
Design: 기존 FastAPI/vanilla 콘솔·검토된 보존 사건, 승인 VMware·고정 버전 유지.
Implementation Phase: 사용자 승인 인텔리전스 계획1–2단계.
Test: 묶음 뒤 관련 회귀·실제 보존 자료 HTTP8요청·별도 Chrome 메뉴/필터/조사/관련 사건·390/1280px.
Scenario: 새 web-sql-20261126-01과 기존 명시 등록 사건.
Timestamp: 실제 HTTP확인2026-11-26T12:37:47Z, source 시각은 각 원 기록 유지.
Component: 공통 카드·case_relations·console API·자산/행동/사건 탐색 화면.
Expected: 새 사건 카드·같은 보고서, 정확한 필터/연결 사유, 현재 집계와 기존 판정 유지.
Actual: 보존4사건/선택6경보/관측IP2/행동3, 웹 필터2건·새 웹 기준 관련3건·빈 결과·같은 카드/보고서, 실제 클릭·작은 화면·새로고침 확인.
Result: **PASS — 이 제품 구현과 기록된 보존 자료 API/화면 범위**.
PCAP: 기존 E2E007·E2E008 참조만 유지, 새 캡처·송출·엔진 실행 없음.
Rule: 실제 engine/SID와 revision 표시, 새 배포·튜닝 없음.
Incident: 등록 사건의 기존 판정·분류·분석가 귀속 보존, 새 악성/공격 주체 판정 없음.
ATT&CK: 새 공식 매핑 없음.
Git Commit: main / 기존3db8b8af434e824f664f72f4a31957a8afa9f00d, 이번 commit 없음.

[전체 작업대](workspace.png), [새 웹 공통 카드](new-web-card.png), [관련 사건](related-cases.png), [작은 화면](mobile.png), [선택 관측](selected-observations.json), [artifact manifest](artifact-manifest.json), [실행 기록](../../docs/04-deployment/INTELLIGENCE_WORKSPACE_EXECUTION_2026-11-26.md)을 연결한다.

최초243PASS/1FAIL은 미연결 current 키에 관한 시험 가정 오류이며 수정 후 해당 API·새 DOM13검사를 통과했다. 두 집합은 중복 합산하지 않는다. 기존 실패 출력·favicon404·첫 geometry CLI 인용 오류를 보존한다. 모델·VM·현재 reader·원문 저장 작업은0이며 원 자료와 기존 검토/AI 범위는 유지했다. 외부 CTI·새 AI 브리핑·전체 시스템 인수 결과로 확대하지 않는다.
