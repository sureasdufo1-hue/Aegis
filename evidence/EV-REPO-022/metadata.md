# EV-REPO-022 — 정확한 측정값 정합화의 로컬 계약·원복 시험

Evidence ID: EV-REPO-022  
Requirement: 4개 값 외 변경·stale proof·불명확한 원복을 거부하는 인수 조건  
Design: [정합화 검토서](../../docs/04-deployment/SENSOR_IDENTITY_RECONCILIATION_REVIEW_2026-11-25.md)  
Implementation Phase: private 순수 후보 검증기·guest wrapper의 묶음 후 로컬 시험  
Test: pure contract57개 + transaction67개, 최종 Root124개  
Scenario: exact4field, proof/boot/source/process/mode/extrafield 거부, unknown state/metadata·부분 replace·정확한 원복, inactive file/socket 경계  
Timestamp: 최종 JUnit의 실제 시각·duration은 JSON 참조  
Component: pure candidate contract와 pinned one-shot transaction wrapper  
Expected: side effect 없는 후보 생성·조건부 write/backup/rollback과 명확한 불확실 결과  
Actual: 124 passed/0 failures/0 errors/0 skipped/0 warnings, console1.17초  
Result: **PASS — LOCAL MOCKED FILE/PROCESS TESTS ONLY**  
PCAP: 새 capture 없음  
Rule: 모의 native/source fixture만; 운영 룰 변경 없음  
Incident: 실제 새 사건/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

소스와 test의 동일 bytes 사본은 `sources/`에 있으며 원본 runtime SHA와 대조한다. 원격 실행·실제 lock/backup/fullguard는 [EV-HOST-023](../EV-HOST-023/metadata.md)과 구분한다. Windows 로컬 fixture의 fcntl/mock은 실제 guest lock의 증거가 아니다.

중간76/79/96과 child57/67/기타 cohort를 최종124에 합산하지 않는다. 초기 socket test 배치 오류4건/61 pass와 교정 후65/67 pass 이력도 보존했다. 두 peer 지적의 metadata-only 제3상태와 불확실 replace 결과를 보강했으며 상태를 false로 단정하거나 다른 변경을 덮어쓰지 않는다. 실제 restore 성공·출처 인증·새 탐지·E2E를 이 로컬 PASS로 승격하지 않는다.

[verification.json](verification.json)은 정확한 source/test commitment, [manifest](artifact-manifest.json)는 공개 사본과 metadata의 무결성을 기록한다. 실제 credential·원 state·raw journal은 복사하지 않았다.
