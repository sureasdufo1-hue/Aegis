# EV-ELK-002 — 관제 첫 화면·동일 기간 조사 연결 소스

Evidence ID: EV-ELK-002  
Requirement: 실제 ELK SOC 첫 화면과 기존 조사 연결의 소스 구현  
Design: ADR024/025 승인 구조 유지; 서비스 정지 상태의 구현  
Implementation Phase: 첫 화면 및 기간 연결 보완  
Test: 신규 소스의 좁은 계약·기간/만료/고정 목적지 경계  
Scenario: 합성 소스/응답, 운영 경보 주입 없음  
Timestamp: 2026-11-29  
Component: 새 Kibana overview draft + 표준8878 수집 화면  
Expected: 수신문서 count/마지막 수신/한계·동선과 같은 기간의 선택 조회  
Actual: 최종 구현/검사 영수증은 artifact-manifest.json 참조  
Result: **BLOCKED** — 실제 화면·수치·업무/보고서 접수 기준  
PCAP: NOT VERIFIED / 이번 묶음의 범위 아님  
Rule: 새 규칙 변경 없음  
Incident: NOT VERIFIED; 원 판정 유지  
ATT&CK: NOT VERIFIED; 새 매핑 없음  
Git Commit: 기준 fca86d07ffec3c0abfe70b59e5dcfc98230b541b, 후속 미커밋

[구현 기록](../../docs/04-deployment/ELK_SOC_OVERVIEW_IMPLEMENTATION_2026-11-29.md)과 [운영 전환](../../docs/04-deployment/ELK_SOC_OPERATING_HANDOFF_2026-11-29.md)을 따른다. EV-ELK-001은 이전 실측 원본이며 수정하지 않는다. 실제 기동/지속 수집·overview 배포·Kibana 렌더링·연결된 조사 접수는 이 소스 확인으로 인수하지 않는다. 운영 업무/AI·원문·이전 FAIL·정식gate를 변경하지 않는다.
