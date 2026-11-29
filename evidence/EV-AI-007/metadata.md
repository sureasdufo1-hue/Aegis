# EV-AI-007 — 승인 티켓 수명과 거짓 모의 성공 수정

Evidence ID: EV-AI-007  
Requirement: 구현계획§76/79의900초·단회 소비, TC-HITL-005의 만료 거부  
Design: 기존 로컬 승인·DRY_RUN/TICKET_ONLY, HTTP 쓰기 비활성 유지  
Implementation Phase: 기존 저장·검토·실행·실패 격리 수정  
Test: 최신 고유121 PASS·영향 Ruff·표준 host 제한 적용 확인  
Scenario: 합성 로컬 승인·리뷰어/모드/정책·시간 경계·Windows 파일 잠금/프로세스 회귀  
Timestamp: 2026-11-29 UTC; XML·보호 영수증의 관측/기록 시각 참조  
Component: ApprovalRepository·DualControlManager·ActionExecutor·기존 HTTP 경계  
Expected: 최대900초·승인 후 만료/재사용 거부·기록 실패 성공0·모의 결과의 정확한 표시  
Actual: 원 FAIL(3600초·만료 성공·executor호출0)을 보존하고 모의 경로·지속성·거짓 성공·기존 상태 보존 확인  
Result: PASS — 로컬 구현·합성 영향·표준 콘솔 적용의 제한 범위  
PCAP / Rule: 비해당. IDS·실측 사건 gate를 대체하지 않음  
Incident / ATT&CK: 신규 침해/기법/실제 사람 승인·조치 없음  
Git Commit: 실제 전달 이력 참조

[실행 기록](../../docs/04-deployment/HITL_LIFECYCLE_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[해시](artifact-manifest.json). 중간26 FAIL/13 PASS와 최초 재기동 실패를 보존한다. 실제 방화벽·모델·외부 티켓0. JWT 승인·Redis Nonce·WORM/SIEM·전체 HITL/Release는 NOT VERIFIED. 공식10 PASS/4 BLOCKED·기존 FAIL·승인 구조/모델/버전을 유지한다.
