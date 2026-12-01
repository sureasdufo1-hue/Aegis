# EV-HOST-021 — 기존 중지 ES 볼륨의 cold 사본과 파일 복원

Evidence ID: EV-HOST-021  
Requirement: 사용자 다음 저장 readiness/원문 보존 작업  
Design: ADR-013/015/016/017, 승인 Data Stream baseline  
Implementation Phase: 기존 soc-es-data의 읽기 전용 bytes 보존; 전체 운영 인수 아님  
Test: [verification.json](verification.json)의 실제 기록·해시  
Scenario: 읽기 전용 발견·복구 준비·엄격한 저장 경계  
Timestamp: 2026-11-25, 정확한 관측 시각은 JSON 참조  
Component: 기존 soc-es-data의 읽기 전용 bytes 보존  
Expected: 실제 관측·실패 보존·비밀/원문 비노출·범위 제한  
Actual: 1044 entry/15,211,773 source bytes, tar17,018,880 bytes; 전체 member SHA와115B 선택 파일 복원·Windows 독립 SHA 대조  
Result: **PASS — 제목의 한정 범위만**  
PCAP: 새 capture/분석 없음  
Rule: 탐지 규칙 변경/배포 없음  
Incident: 새 공격/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d; 새 commit 없음

첫 helper126은 image Python 경로의 group 접근 문제였고 collector 미시작이었다. 실제 관측한 gid999만 추가한 제한된 새 helper로 재시도했다. 기존 ES는 중지 상태이고 원본 volume identity는 유지됐다. C:/I:는 동일 Disk0이며 독립 DR·native ES 복구·역사 경보의 실측 출처 인수가 아니다.

원본은 private runtime/복구 경로에 보존하며 공개 JSON은 선별 metadata만 담는다. [readiness 실행 기록](../../docs/04-deployment/STORAGE_READINESS_EXECUTION_2026-11-25.md)과 [활성화 검토서](../../docs/04-deployment/ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)를 따른다. 새 ES server·Trial·writer·현재 dashboard 수집은 아직 활성화하지 않았다. 기존 원문 UTF-8 FAIL과 정식 원장9개 최소조건 PASS/5 BLOCKED·전체 SIEM/E2E/Release BLOCKED는 유지한다.
