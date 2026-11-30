# EV-AI-CANARY-009

Requirement: 관제 홈의 보존 Canary 조사 요약과 기존 업무 연결

Design: docs/03-design/AI_CANARY_HOME_SUMMARY_2026-11-30.md

Implementation Phase: 보안 인텔리전스·AI 출력 경계 조사의 홈 통합

Timestamp: 2026-11-30 KST / 상세 observed_at_utc는 summary.json

Component: 기존 업무 목록·홈 helper·전용 JS/CSS·표준8878 콘솔

Expected: 보존 업무와 실시간 경보·합성 시험·침해 판정·검토/조치 승인을 구분

Actual: 미종결2·보존 UNKNOWN1·보존 후보 업무1, 합성1 제외. 막대는 검사 통과0/Canary 유출 분류2. 대상 개정2 드릴다운·홈 새로고침 확인.

Result: PASS — 집계·DOM·차트 속성·링크 동작 범위만. 스크린샷 시각 검토 NOT VERIFIED.

Tests: 최종52 PASS·0 FAIL·0 SKIP(1 warning), Node 구문·Ruff 통과. 실제 페이지 static404 수정 후 확인.

Evidence: summary.json / artifact-manifest.json / private browser-observation.json은 CUA 결과 전사이며 스크린샷이 아님

PCAP: 해당 없음

Rule: 보존 Wazuh100135/100136 분류, 새 규칙 변경 없음

Incident: 로컬 Canary 업무2건 / 원천 NOT_VERIFIED · 실제 영향 UNRESOLVED

ATT&CK: NOT VERIFIED

Git Commit: 이 파일의 구현 커밋 이력 참조 / 기반92968ea

Changes: 읽기 전용 홈 요약·검사 분류 막대·기존 업무 이동. 새 API·모델·원천 수집 없음.

Issues: 캡처2회 시간 초과·모바일 시각 검토 미수행. 보존 후보는 최신 검토/적용 상태의 승인 수가 아님.

Runtime Values: 56건 journal 바이트 불변·기존 gate SHA 불변. model-off8878 유지·ELK 중지.

Gate: 전체 IMPLEMENTATION IN PROGRESS. 이전 FAIL·기각·미확인 유지.

Next Phase: 미종결 조사와 기존 Core 완성 항목을 기존 흐름으로 계속 진행.
