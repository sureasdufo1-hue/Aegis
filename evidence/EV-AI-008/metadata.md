# EV-AI-008 — JWT·논스 결속 제안 승인/거부

Evidence ID: EV-AI-008  
Requirement: 구현계획§76/77/79의 서명 주체·900초·단회 논스, 기존 승인/조치 분리  
Design: 기존 Gateway·승인 저장소·신뢰 구성과 선택 UI. [계약](../../docs/03-design/JWT_BOUND_APPROVAL_2026-11-29.md)  
Implementation Phase: 등록 제안→별도 JWT 주체 검토→원자 로컬 상태·감사 연결  
Test: 최신 고유421 PASS/1 SKIP·영향 Ruff·최종 실제 TLS HTTP25요청·표준 콘솔 보존  
Scenario: 합성 issuer/주체/제안의 실제 JWT 서명·session HMAC. 실제 사람·모델·방화벽 집행 시험 아님  
Timestamp: 2026-11-29 UTC. XML/클라이언트/OS 영수증의 시각 역할 참조  
Component: AuthenticatedApprovalService·JWT/HMAC HTTP 경계·schema3 로컬 감사·검토 UI  
Expected: 자기 승인·다른 tenant/role·변조·재사용·만료 거부, nonce 원문 비저장, legacy 노출/집행 거부  
Actual: 최종 TLS25개 기대 응답·TLS1.2 거부·감사65개/model flags false·private 상태 APPROVED1/REJECTED1/EXPIRED1. 최초21요청/감사56개는 보완 전 이력으로 보존  
Result: PASS — 구현·합성 회귀·임시 native TLS 기능·기존 콘솔 보존 범위  
PCAP / Rule: 새 IDS 시험/규칙 변경 없음. C2 양성은 승인 통신 정책 의존으로 미실행  
Incident / ATT&CK: 원 사건·판정·AI 검토·운영 조치 변경0  
Git Commit: 실제 전달 이력 참조

[실행 기록](../../docs/04-deployment/JWT_APPROVAL_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[source/영수증 해시](artifact-manifest.json). 두 임시 서버50097/PID348·63503/PID23820 모두 종료0·OS 부재 확인, 실제 모델/조치0이다. 새로운 실제 브라우저 양성 흐름·운영 issuer/역할·정식 Gateway 포트·Redis/WORM/SIEM·전체 HITL/Release는 NOT VERIFIED다. 브라우저 CA 설치·경고 우회0, 기존 FAIL·30일 지식·공식10 PASS/4 BLOCKED·승인 VMware/모델/고정 버전을 유지한다.
