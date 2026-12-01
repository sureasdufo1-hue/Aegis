# EV-REPO-020 — Data Stream 저장 계약의 로컬 회귀

Evidence ID: EV-REPO-020  
Requirement: 사용자 다음 저장 readiness/원문 보존 작업  
Design: ADR-013/015/016/017, 승인 Data Stream baseline  
Implementation Phase: 승인 Data Stream profile과 regular-alias 호환의 소스 검증; 전체 운영 인수 아님  
Test: [verification.json](verification.json)의 실제 기록·해시  
Scenario: 읽기 전용 발견·복구 준비·엄격한 저장 경계  
Timestamp: 2026-11-25, 정확한 관측 시각은 JSON 참조  
Component: 승인 Data Stream profile과 regular-alias 호환의 소스 검증  
Expected: 실제 관측·실패 보존·비밀/원문 비노출·범위 제한  
Actual: 418개 중416 PASS·2 SKIP·0 FAIL·0 ERROR; JUnit9.735초/출력9.87초, exit0  
Result: **PASS — 제목의 한정 범위만**  
PCAP: 새 capture/분석 없음  
Rule: 탐지 규칙 변경/배포 없음  
Incident: 새 공격/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d; 새 commit 없음

합성 fixture/transport 교체 시험이다. 생략2개는 Windows symlink 생성 불가이며 PASS로 바꾸지 않는다. 실제 Data Stream 생성·쓰기·재조회는 미실행이다.

원본은 private runtime/복구 경로에 보존하며 공개 JSON은 선별 metadata만 담는다. [readiness 실행 기록](../../docs/04-deployment/STORAGE_READINESS_EXECUTION_2026-11-25.md)과 [활성화 검토서](../../docs/04-deployment/ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)를 따른다. 새 ES server·Trial·writer·현재 dashboard 수집은 아직 활성화하지 않았다. 기존 원문 UTF-8 FAIL과 정식 원장9개 최소조건 PASS/5 BLOCKED·전체 SIEM/E2E/Release BLOCKED는 유지한다.
