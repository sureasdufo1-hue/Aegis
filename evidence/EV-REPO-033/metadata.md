# EV-REPO-033 — 승인 15분 상관창·CLI 출처 분리

Evidence ID: EV-REPO-033  
Requirement: 승인 구현계획·LLD의900초 창, TC-CORR-003 경계, 합성/미확인/선언 출처 분리  
Design: 기존 CorrelationEngine·CLI·incident HTTP API·telemetry; 신규 인프라 없음  
Implementation Phase: Core 조사·상관분석 정합화  
Test: 합성 로컬 입력의899/900/901초·역순/늦은 입력·출처 분리와 기존 영향 회귀  
Scenario: 격리된 fixture의 scan/web 분류 조합; 실제 공격·트래픽 실행 아님  
Timestamp: 2026-11-29 KST; 표준 콘솔 보존 확인2026-11-29T02:10:10.144521Z  
Component: analyzer/detection/correlation_engine.py, CLI, 기존 HTTP/telemetry  
Expected: 900초 포함·901초 제외, 만료 단계 재유입 방지, 서로 다른 출처의 단계 미병합  
Actual: 최종138 passed/0 failures/0 skipped, exact staged CLI15개 중첩 확인  
Result: PASS — 위 로컬 합성 검사 및 표준 콘솔 재기동 보존 범위만  
PCAP: 신규 생성/재생 없음  
Rule: 변경 없음; 무해9020001/9020010/100103의 공격 단계 제외 유지  
Incident: 분류 후보 UNRESOLVED/SUSPICIOUS_ATTEMPT; 침해 확인 아님  
ATT&CK: 새 매핑 없음  
Git Commit: 이 증거를 포함한 상관창 수정 commit; [exact 소스](source-hashes.json)

[검사 요약](verification-summary.json)은6회 실행의 각각의 XML SHA·결과를 보존한다. 최종138개와 staged CLI15개는 중첩되므로 합산하지 않는다. 앞선 실패2건은 옛30분 기대값과 provenance가 빠진 선택 보관 fixture를 정합화한 기록이며 원 실패 XML을 private 보존했다. 전체 app/main lint clean이 아니라 기존 지적9/3개 전후 동일·새 지적0이다.

모든 경계·출처 입력은 합성이다. fixture의 RUNTIME은 선언 필드이지 실측 승인 근거가 아니다. 실제 표준 host 콘솔에서는 모델 비활성·bootstrap 동일·업무 HTTP200·기존22개 journal bytes/SHA와82539B 자산 보고서 불변을 확인했다. 이는 현재 수집/자동 상관·원천 인수·E2E/Release 증명이 아니다. 승인 VMware·모델/제품 버전·이전 FAIL·정식10 PASS/4 BLOCKED는 유지한다.
