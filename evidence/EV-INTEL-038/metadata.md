# EV-INTEL-038 — 관련 등록 업무 읽기 탐색

Evidence ID: EV-INTEL-038  
Requirement: 실제 관제·인텔리전스 전달계획§3의 같은 자산/행동 관련 근거 탐색  
Design: 기존 bounded 타임라인 후보·출처/시각 역할·읽기 이동  
Implementation Phase: 명시 일치 이유·읽기 필터·CLOSED 탐색  
Test: 영향73 PASS·실제 IAB 필터/업무 이동·JS bytes·기존 원장 불변  
Scenario: 기존 SYN CLOSED/개정5에서 웹 CLOSED/개정3으로 이동  
Timestamp: 2026-11-29 UTC; 실제 클릭별 관측 시각은 별도 수집하지 않고 후행 기록 시각과 구분  
Component: investigation-work.js·기존 타임라인/업무 API  
Expected: 일치 근거로 탐색하되 신원·인과·승인/출처를 승격하지 않고 입력/기록 보존  
Actual: 관련5/다른 전체9/명시 출처0, 기존 업무 이동, journal SHA/131172B 불변  
Result: PASS — 위 구현·합성 영향·실제 읽기 화면 범위  
PCAP / Rule: 새 수집/규칙 변경 없음. 기존 원 사건과 이전 FAIL 보존  
Incident / ATT&CK: 원천 NOT_VERIFIED·침해 미확인·AI 검토·조치 승인 유지  
Git Commit: 실제 전달 이력 참조

[실행 기록](../../docs/04-deployment/REGISTERED_WORK_NAVIGATION_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[해시](artifact-manifest.json). UI의 실제 저장·새 모델 요청0. 미저장 입력 거부는 합성 DOM 회귀 범위다. 값 일치는 동일 신원·공격·관제 전체 수치가 아니며 공식10 PASS/4 BLOCKED와 승인 구조/모델/버전은 불변이다.
