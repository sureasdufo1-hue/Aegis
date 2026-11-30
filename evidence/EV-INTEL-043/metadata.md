# EV-INTEL-043

Requirement: 제한된 현재 Wazuh 관제 조회 복구
Design: 기존 CORE23·Sensor 전용 DLS·동일 계정/매핑/TLS
Implementation Phase: 현재 UTC 날짜/유한 앱 검토 구성
Test: 실제 GET/PATCH후 대조·구성 검사·overview200·CUA현재 화면
Scenario: 최근15분 정확한 빈 조회창
Timestamp: 2026-12-01 KST / UTC2026-11-30
Component: 기존 Wazuh reader·표준8878 콘솔
Expected: 원 권한 보존·날짜1개·FLS/DLS동일·실제 결과 표시
Actual: PATCH1/200·QUERY_CONNECTED·반환0·UI0·journal동일
Result: PASS — 한정 읽기/표시 범위
PCAP: 없음
Rule: 변경 없음
Incident: 추가/판정 변경 없음
ATT&CK: 추가 없음
Git Commit: 기반20f12b8; 실행 기록 커밋 참조

앱 검토02:51 KST 종료는 server-side 날짜 권한 자동 만료가 아니다. exact-match 원복 계획을 보존했다. 새 경보·탐지·상관 조사 양성·전체 E2E/릴리스는 미인수이며 이전FAIL·원장은 유지한다.
