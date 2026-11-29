# EV-ELK-005 — 실제 Kibana 첫 화면·Discover 표시

Evidence ID: EV-ELK-005  
Requirement: 실측 경보 메타데이터의 동일 기간·출처 UI 표시 및 조사 연결  
Design: 승인 ADR024/025·동일 구성 후속 실행 승인  
Implementation Phase: window03 실제 overview/Discover 관측  
Test: root CUA의 로그인·8패널 렌더링·Inspect·Discover 대조  
Scenario: EV-ELK-004의 정상 인증5문서; 새 공격·모델 요청0  
Timestamp: 관측 창 UTC2026-11-29T22:20:30.180819Z~22:50:30.180819Z; 정확한 화면 관측 시각 미기록  
Component: Kibana/ES8.19.20, Wazuh4.14.7 hash-only metadata  
Expected: 선택 UTC15:10~15:20의 같은 source/NOT_VERIFIED5문서 표시  
Actual: count5·recent5·level Inspect3=5·Discover5행에서5501=2/5502=2/5715=1 직접 계수  
Result: **PASS** — 선택5문서의 실제 첫 화면/Discover UI 대조만  
PCAP: NOT VERIFIED / packet 동일성 대조 아님  
Rule: 원 Wazuh5501/5502/5715; 원level3  
Incident: UNRESOLVED; source review NOT_VERIFIED; accepted=false  
ATT&CK: NOT VERIFIED; 정상 인증에 공격 기법 강제 연결 없음  
Git Commit: 이번 신규 근거 미커밋; 확정 SHA 추정 없음

[실행 기록](../../docs/04-deployment/ELK_SOC_KIBANA_UI_EXECUTION_2026-11-30.md)과 `ui-observations.json`은 root의 실제 CUA 관측 보고와 작성자가 읽은 준비 영수증을 구분한다. 화면 본문을 작성자가 직접 채집했다고 주장하지 않는다. Screenshot 파일은 이 초안 시점 **미보존**이다. 규칙 막대의 상대 길이는 일치했지만 규칙별 Inspect 숫자는 미인수다. 기본 최근15분0건과 보존 기간5건을 현재 라이브 수집 활성 판정으로 합치지 않는다.

원5문서의 SHA/docID·Agent/시각·규칙 결속은 기존 [EV-ELK-004](../EV-ELK-004/metadata.md)를 참조하며 변경하지 않는다. 새 source/raw 입수 인수가 아니다. 표준8878의 같은 기간 조회는 만료 reader로 실패했고 실제 UI가 예시·이전값 대체 없이 실패를 표시했다. 접수 POST0·보고서0이다. 소유 콘솔 PID3724 종료/새 설정 기동 PowerShell 호출은 자동 승인 검토가 실행 전에 `blocked by policy`로 거부했으며 상세 이유는 제공하지 않았다. shell/Stop/Start 모두 실행0·원 PID유지다.

Logstash 기존 구성의 native `-t` exit0/Configuration OK·같은 exact ID Running은 별도 한정 사실이며 실제 계속 수집 인수는 아니다. 업무 접수/보고서와 전체 ELK 조사 동선은 **BLOCKED**; 계속 수집/중단·최종 정지/복귀는 **NOT VERIFIED**다. 과거 FAIL·원 판정·승인 pin·정식10 PASS/4 BLOCKED 유지. 차단을 우회하는 서비스·업무·포트 변경은 없다.

공개 자료는 제한된 상태·건수·시각·해시뿐이다. 암호/API key·원계정·raw/full_log/payload·개인신원·복구 tar를 포함하지 않는다.
