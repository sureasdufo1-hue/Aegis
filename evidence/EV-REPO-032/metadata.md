# EV-REPO-032 — 표준 host 소스의 Git 전달과 사본 실행

Requirement: 표준 관제의 재현 가능한 소스 전달.  
Design: 표준 host launcher·선택 private 구성·모델 기본 비활성·원 bytes 보존.  
Phase: 목적별 source delivery.  
Test: 임시 Git index/checkout204경로, 선택14시험 파일176 passed/skip0, native CLI/HTTP.  
Scenario: 기존 host 의존성을 사용하는 기본 사본 실행, private adapter 미사용.  
Timestamp: 시험 started/finished는 delivery-summary.json, 작성2026-11-29 KST.  
Expected: 명시 의존의 working/blob/checkout 같은 bytes와 기본 기능/부분 불가용 분리.  
Actual/Result: PASS — 해당204경로와 선택 시험·기본 사본 실행 범위만.  
PCAP: 기존 승인 소형 선택 자료만, 새 수집0.  
Rule/Incident/ATT&CK: 이번 전달로 loaded-state·사건 판정·mapping을 변경하지 않음.  
Git: policy `52476c794ade2e91d7826fb43cd9390788b9fa38`, source `0d0449ff7f0be6623ba7d6f0843f8ecf67cddb1e`.

[실행 기록](../../docs/04-deployment/STANDARD_OPERATIONS_DELIVERY_EXECUTION_2026-11-29.md)·[commit 대상 bytes](committed-source.json)·[결과](delivery-summary.json)·[seal](artifact-hashes.json)을 따른다. 이는 특정 source commit의 역사 pin이며 이후 가변 source의 기동 조건이 아니다. 빈 OS 설치·전체 private 운영 상태·전체 저장소/이력의 비밀 안전·새 Wazuh volume 배포·전체 Release는 미검증이다. 이전 FAIL·정식10 PASS/4 BLOCKED를 유지한다.
