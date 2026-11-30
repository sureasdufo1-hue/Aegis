# EV-INTEL-052

Requirement: 실제 수집 경보의 시각·탐지 ID·통신 좌표를 조사에 전달하되 원천 검토와 침해 판정을 생성하지 않는다.

Design: DESIGN-ISSUE-ELK-DETECTION-COORDINATES-2026-12-01 / SURICATA_ALERT_COORDINATES_V1

Implementation Phase: ELK metadata → 조사 문맥·보고서

Test: 관련 pytest 213 PASS / 33 SKIP; pinned Logstash 전체 구성 검사; 승인 Lab HEAD 1건 전달 실측.

Scenario: 제어된 ffuf User-Agent 문자열을 담은 실제 Lab HEAD. scanner 실행 없음.

Timestamp: 2026-11-30T21:25:55.458057000Z (EVE); 실행일 KST 2026-12-01.

Component: Suricata 8.0.6 / Wazuh 4.14.7 / Logstash·ES 8.19.20 / 제한 reader / 조사 문맥·보고서.

Expected: 원천 시각·SID/rev·정수 포트·protocol 전달, Manager/수신 시각 분리, 기존 provenance/판정 유지.

Actual: SID 9000011/rev3, TCP 50655→80, 원 레코드 해시 일치. NOT_VERIFIED / accepted=false / UNRESOLVED 유지. 새 문서 덮어쓰기·재색인·AI 호출·조사 journal 쓰기 없음.

Result: PASS — 한 건의 typed 좌표 전달만. 전체 프로젝트·브라우저 화면·상관분석/AI 결과의 PASS가 아님.

PCAP: 이번 전달 검사는 새 PCAP를 수집하지 않았으며 PCAP 무결성/동일 트래픽 gate의 신규 통과로 계산하지 않는다.

Rule: Suricata SID 9000011 rev3 (변경하지 않음).

Incident: 새 사건/침해 판정 없음.

ATT&CK: 신규 매핑 없음.

Git Commit: 이 근거를 포함한 변경 commit의 Git 이력 참조. 검증 이후 다른 commit을 실행 근거로 소급하지 않음.

이전 FAIL과 첫 배포 중단을 보존했다. [실행 결과·제한·복구 범위](../../docs/04-deployment/ELK_DETECTION_COORDINATES_EXECUTION_2026-12-01.md), [실측 요약](live-summary.json), [검사·보존 자료 해시](artifacts.json).
