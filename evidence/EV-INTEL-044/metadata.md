# EV-INTEL-044

Requirement: 새 Lab 관측의 수신→실제 조사 연결 및 상관 양성 확인
Design: VMware passive Sensor·기존 reader/업무/인텔리전스/보고서
Implementation Phase: fresh controlled web investigation
Test: 실제 양측tcpdump·EVE·reader·CUA접수/저장/보고서
Scenario: 무해 HEAD1회·인공 URI/UA표식; 실제 스캐너/SQL 실행 아님
Timestamp: 2026-12-01 02:31 KST / UTC2026-11-30 17:31
Component: Victim/Sensor/Suricata8.0.6/Wazuh4.14.7/8878
Expected: 실제 원천과 조사 연결; 없는 단계/침해 생성 금지
Actual: 웹9010001r3/양측10패킷/업무개정2/보고서; 상관후보0
Result: BLOCKED — 상관 양성 미인수; 단일 웹 연결만PASS
PCAP: private 원본2개; SHA와 완전성은 실행 기록/manifest 참조
Rule: Suricata9010001r3/Wazuh100102; 변경0
Incident: UNRESOLVED 유지; 인공 시험 의도 별도기록
ATT&CK: 신규 귀속/기법 매핑 없음
Git Commit: 기반4980bca; 실행 기록 커밋 참조

첫 수집 차단·전체 프레임 equality FAIL·미제공 flow 필드 비교 실패를 보존했다. 실제 SQL/침해·Nikto 실행·상관/AI/Snort/ELK 전체E2E는 미인수다. 전체 게이트·이전FAIL·고정 구조/버전을 유지한다.
