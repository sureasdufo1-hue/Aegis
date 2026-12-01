# EV-REPO-023 — 새 웹 수집기의 로컬 회귀

Evidence ID: EV-REPO-023  
Requirement: 잘못된 PASS 방지·수집/복원 경계  
Design: FRESH_WEB_CHAIN_REVIEW_2026-11-25  
Implementation Phase: 제한 회귀 도구 준비  
Test: preflight42 / EVE54 / driver12 = 108  
Scenario: 로컬 합성·모의 경계 시험  
Timestamp: 2026-11-25, Asia/Seoul  
Component: ignored runtime 수집 도구 (제품/탐지 규칙 변경 없음)  
Expected: 올바른 exact identity 허용·잘못된 조건 거부·불확실 RPC 보존·관측 기반 복원  
Actual: 108 passed, 실패0·오류0·skip0  
Result: PASS — 로컬 시험만  
PCAP / Rule / Incident / ATT&CK: 이 로컬 시험으로 인수하지 않음  
Git Commit: 미커밋, 기준 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

첫 실제 실행은 점검기가 Attacker의 hostname을 역할명과 같다고 가정해 사전 점검에서 BLOCKED됐다. SSH 읽기 전용7회만 수행했고 mode 변경·Lab HEAD는0이다. 이전 source/영수증은 보존했다. r02는 exact hostname mapping과 실제 관측값 영수증을 추가했고 해당 run()의 정방향·오거부 시험10개를 추가했다.

quiet는 실제 READY 이후 충분한 시간·drop0·child 정리와 전후 동일 상태를 요구한다. EVE는 checkpoint/append·source/PID/설정/native IPC·negative target SID0 또는 SQL exact1을 확인한다. Driver는 불완전 응답도 보존하고 모드·timer를 관측한 뒤 복원하며 중복 apply를 거부한다.

첫 준비 bundle98개와 이번108개는 누적하지 않는다. 합성 시험을 새 트래픽·서비스·PCAP·SIEM/E2E PASS로 승격하지 않는다. 실제 결과는 EV-PCAP-005·EV-E2E-006을 별도로 따른다.

## 별도 연결·원문 측정 도구 시험

이후 추가한 Wazuh source join 도구45개(0.35초)와 Manager exact read/UTF8·Decimal 비교 도구34개(0.19초)도 로컬 범위 PASS다. `auxiliary-test-summary.json`에 각 source/JUnit pin을 별도로 기록했다. 기존108개를 재집계한 결과가 아니며 실제 Wazuh·Manager 읽기는 EV-E2E-006의 별도 영수증을 따른다.
