# EV-ANALYSIS-004 — 실제 보존 웹 사건의 원문·PCAP·현재 문서 재조회 결합

Evidence ID: EV-ANALYSIS-004  
Requirement: 원 EVE와 실제 패킷·정확한 Wazuh 문서를 분리 보존하고 같은 사건만 결합  
Design: ADR-015/016, [source 결합 실행 기록](../../docs/04-deployment/SOURCE_ADMISSION_EXECUTION_2026-11-25.md)  
Implementation Phase: 보존된 실제 사건의 OFFLINE_REPLAY 결합; fresh capture 아님  
Test: 기존 pinned manifest·EVE/paired PCAP 전체 무결성·실제 최소권한 metadata 재조회·정확한 사건 대조  
Scenario: 기존 SQL 표식 HEAD 사건의 선택 ACK·원문·문서 연결  
Timestamp: 원 발생2026-11-24 23:20:13.448538Z; 새 결합2026-11-25 10:27:25.968857Z  
Component: source_admission builder / 보존 EVE·PCAP / 현재 Wazuh metadata reader  
Expected: 원문 framing·checksum·유일 packet·Sensor timestamp·native identity 일치, 역사/현재 분리  
Actual: EVE1301B, Sensor1203B/10records·Victim600B/5records, packet8/4의66B ACK, Victim 방향5frames 전체, 정확한 Wazuh 문서 결합  
Result: **PASS — ACTUAL RETAINED SOURCE JOIN ONLY**  
PCAP: 기존 EV-E2E-005의 sql-sensor.pcap/sql-victim-ingress.pcap; 새 capture 없음  
Rule: 기존 관측 SID9010001 rev3; 배포/튜닝 없음  
Incident: 기존 웹 사건의 metadata 결합, 새로운 침해/SQL 실행 판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

[검증 JSON](verification.json)은 실제 결합 결과와 private 원본 receipt hash를 선별한다. [source-manifest.json](source-manifest.json)은 실제 builder 입력 manifest의 동일 bytes 사본이며 기존 공개 EVE/PCAP 경로·길이·SHA만 포함한다. digest는 EVE LF 포함1301B 전체를 대상으로 한다. 원문·Manager full_log·payload·비밀을 새로 공개하지 않았다.

현재 Wazuh 읽기는 완결된 역사5초 구간의2개 metadata 중 정확한 한 문서를 선택한 것이다. 새 이벤트 수집이 아니고 source_received_at도 이번 로컬 artifact 수신 시각이다. 명시적인 OFFLINE_REPLAY이며 current console admissions는 그대로 비어 있다. ACK payload0을 완전 HEAD 요청으로 설명하지 않는다. Victim과 Sensor timestamp 차이를 NTP/지연으로 해석하지 않는다.

builder의 Manager raw fidelity는 NOT VERIFIED, 기존 사건의 EVE→Manager UTF-8은 **FAIL**로 유지한다. ECS event.original 실제 저장·재조회, 현재 조사와 전체 SIEM/E2E/Release는 BLOCKED다. 외부 pin의 무결성 검증을 upstream 출처 자체의 인증으로 주장하지 않는다. [manifest](artifact-manifest.json)는 이 새 공개 선별 자료의 무결성만 기록한다.
