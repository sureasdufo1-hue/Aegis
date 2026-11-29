# EV-ELK-001 — 첫 ELK SOC 메타데이터 전달

Evidence ID: EV-ELK-001  
Requirement: FR-CORE-ELK-001의 선택 메타데이터 전달 일부; 전체 요구 인수 아님  
Design: ADR024 A / ADR025 A  
Implementation Phase: 실측 ELK SOC 첫 배포  
Test: strict TLS·선택5행 원천 SHA 대조·FLS/역할·Kibana 객체 readback·시간창 종료  
Scenario: 승인 Sensor 읽기 전용 SSH 로그인/세션 경보  
Timestamp: 2026-11-29 UTC; 상세 시각은 selected-observations.json  
Component: Wazuh4.14.7 → Logstash8.19.20 → ES8.19.20 → 제한 reader/Kibana8.19.20  
Expected: 원문 복사 없이 선택된 완성 Manager 레코드의 메타데이터가 결속됨  
Actual: 서로 다른5개 source SHA/ID·시각·Agent·규칙 일치; 이전 저장 거부5개는 별도 보존  
Result: **PASS** — 선택5행 메타데이터 전달·대조 범위만  
PCAP: NOT VERIFIED; 이번 정상 host 관측은 packet 동일성 인수 아님  
Rule: native Wazuh5715/5501/5502, level3; Suricata SID로 변환하지 않음  
Incident: UNRESOLVED; accepted alert=false; source profile NOT_VERIFIED  
ATT&CK: NOT VERIFIED; 임의 매핑 없음  
Git Commit: 구현 기준 fca86d07ffec3c0abfe70b59e5dcfc98230b541b, 후속 소스 미커밋

[실행 보고서](../../docs/04-deployment/ELK_SOC_ACTIVATION_EXECUTION_2026-11-29.md)의 범위를 따른다. **전체 ELK 관제 대시보드는 BLOCKED**다. 실제 Kibana 렌더링·패널/Discover 수치·운영 업무/보고서 접수·회전/중복/지속 운영은 이 PASS에 포함하지 않는다. 기존 FAIL·정식10 PASS/4 BLOCKED를 유지한다.

`selected-observations.json`은 선택된 비민감 필드/해시만 담는다. `artifact-manifest.json`은 소스와 private 근거의 SHA/길이만 담으며 private 파일 내용·자격·개인키·원문은 공개하지 않는다. private 근거는 로컬 Git 제외 경로에 남고 복제 저장소에서 자동 복원되지 않는다. 합성 시험의 성공과 실제 정상 host 관측·원천 승인·침해 판정을 구분한다.

후행 기본 off 화면 확인은 `console-defaultoff-ui.json`, 공개 CA/leaf 인증서 지문은 `certificate-identities.json`을 따른다. 표준 화면의 실제 실패 표시는 확인했지만 Kibana 양성 화면 인수를 대신하지 않는다. 인증서 파일 SHA와 DER 인증서 fingerprint는 별개 값으로 기록했다.
