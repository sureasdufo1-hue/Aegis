# EV-INTEL-037 — AI 차단 이력의 로컬 보존

Evidence ID: EV-INTEL-037  
Requirement: 기존 AI 입력/출력 차단의 제한된 이력을 재시작 후 읽고 기존 관제·검토 보존  
Design: 승인 ADR-020·[로컬 이력 계약](../../docs/03-design/AI_INSPECTION_HISTORY_2026-11-29.md)  
Implementation Phase: opt-in private journal·세 AI 서비스·기존 API/UI/보고서·표준 host 기동  
Test: 합성 영향296 passed/1 skipped; 최초 fixture3 FAIL 보존, 후속13/47은 중복  
Scenario: 합성 INPUT/OUTPUT 거부·서비스/프로세스 재조회, 실제 모델 없는 기존 auth 읽기  
Timestamp: 2026-11-29, 표준 PID24468 시작07:54:04.300614Z/후속 HTTP07:54:41Z  
Component: host console·기존 AI 검사·private local audit  
Expected: 원문 없이 대상 결속된 이력·실패 시 새 생성 중단·기존 자료 유지  
Actual: 합성 구성요소 통과·실제 빈 이력/생성 비활성·보호11파일 및 보고서 동일·화면 배치 수정 확인  
Result: PASS — 위 합성 구성요소/실제 표준 기동·보존 읽기만. 운영 차단 양성·native 모델·WORM/SIEM/전체 E2E는 NOT VERIFIED  
PCAP / Rule: 이 기능의 새 트래픽/규칙 변경 없음; EV-INTEL-036의 paired FAIL 유지  
Incident / ATT&CK: 새 판정·기법·조치 승인 없음  
Git Commit: 이 묶음의 전달 commit/Git 이력 참조. Private 원문·설정·이력은 commit하지 않음

[실행 기록](../../docs/04-deployment/AI_INSPECTION_HISTORY_EXECUTION_2026-11-29.md)·[선택 요약](summary.json)·[artifact manifest](artifact-manifest.json)·[실제 빈 이력 화면](screenshot.jpg)을 따른다. 공개 화면은 운영 이력0건을 ‘안전 판정 아님’으로 표시한다. 합성 거부 기록을 실제 사건의 관측/모델 실행으로 집계하지 않는다.

정식 원장10 PASS/4 BLOCKED·기존 모델/VMware/제품 pin과 이전 FAIL은 유지한다. 새 SSH 교훈은 기존 등록 시점부터30일이며 현재 업무 선택 해제를 자동 복구하지 않았다. 전체 구현은 진행 중이다.
