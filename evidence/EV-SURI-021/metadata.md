# EV-SURI-021

Evidence ID: EV-SURI-021
Requirement: UA 문자열의 중립 관측·공격 단계 오승격 방지·실제 조사 연결
Design: USER_AGENT_OBSERVATION_BOUNDARY_2026-12-01, VMware passive IDS·기존 상관엔진
Implementation Phase: UA 두 규칙 운영 추가·선택 실제 요청
Test: 전체 후보 native-T exit0·단회SIGUSR2·정상/UA/UA+SQL5사례·동일 원문 해시 추적·소유 세션 종료
Scenario: 인위적 Nikto/ffuf UA와 SQL 표식을 사용한 실제 허가 Lab HEAD
Timestamp: 2026-11-30 19:07~19:14 UTC / 2026-12-01 KST
Component: Suricata8.0.6·Wazuh4.14.7·ELK8.19.20·기존 조사 콘솔
Expected: UA만으로 정찰/침해 승격 없음, 원 경보 보존, SQL 표식 탐지 유지
Actual: 9000010/11r3 각2건·9010001r4 2건·선택 창6보존/후보0·Manager6/동일해시 ES6·실제 Discover UA4문서·대표 업무revision2
Result: PASS — 선택 배포/5요청/기존 엔진 입력/수신/대표 업무 범위, 전체 스트림 E2E 아님
PCAP: 원본2개 각6038bytes/50records, SHA는 measured-summary 참조, 요청25프레임 동일
Rule: 운영9000-recon-validation.rules에9000010/11r3 추가;9010001r4 유지
Incident: 업무0ea51157-b89e-4c09-911f-ac48973575b0/CLOSED;원천NOT_VERIFIED·판정UNRESOLVED·accepted=false
ATT&CK: UA의 정찰 귀속 없음;실제 스캐너·SQL 실행·침해 판단 없음
Git Commit: 기반b2d8969, 최종 실제 이력 참조

복구 사본을 확보하고 다른5규칙 파일을 보존했다. PID1605 유지·52611/failed0/skipped0, suricatasc 실행/서비스 restart/모델 호출/자동 대응0. 기존 SYN/cache 경고·이전 FAIL 유지. 실제 화면은 CUA 관측이며 스크린샷 파일을 생성했다고 주장하지 않는다. 원복은 미실행. 민감 원문·PCAP·자격은 private에 두고 hash manifest로 참조한다.
