# EV-NET-013 — 종료 원본 paired 캡처와 전체 feature 복귀

Evidence ID: EV-NET-013  
Requirement: 승인 Attack→Victim 동일 traffic을 양쪽 PCAP 원본으로 대조하고 실패·원복을 추적  
Design: VMware/패시브 Sensor·무L3·고정 버전·기존 packet visibility 계약  
Implementation Phase: create-only run03·소유 transient capture unit의 TX 임시 off/on  
Test: 실제 HEAD3/retry0·전체 EOF/checksum·IPv4 멀티셋·방향별 flow TCP sequence·요청 SHA·EVE packet·feature65개 복귀  
Scenario: 정상 HEAD2+무해 SQL 문자열 표식 HEAD1, 10.77.20.20→10.77.30.20:80, ports45160~45162  
Timestamp: 2026-11-29; source EVE08:19:57.446197Z/08:19:57.449095Z. VM 간 시각 동기화·지연 주장 없음  
Component: tcpdump4.99.4/libpcap1.10.4, systemd255.4-1ubuntu8.18, 기존 Suricata8.0.6·Wazuh4.14.7 경로  
Expected: 양방향 원본 records·무결성·동일 traffic·선택 EVE와 원복 보존  
Actual: 양쪽3531B/30records checksum/EOF·원 IPv4 멀티셋·방향별 TCP 순서·요청3개 SHA·EVE2건 packet exact, 최종65feature 전체 값/text·NIC/boot 사전 상태와 동일  
Result: **PASS — 단회 paired 캡처·원복 범위만**  
PCAP: Sensor SHA `f4b3e73144d7e5c3502839e433e48d88e1965e045dd48326a73e2d1c9ec183c5`; Victim SHA `35aa903eb2d4316760a684ca8d90c4a13211c298a5c511de9a9894df49a42c8f`; 원본 비공개  
Rule: 9000005/r1(SYN 빈도)·9010001/r3(URI 문자열), 실제 운영 규칙 변경0  
Incident / ATT&CK: UNKNOWN/NOT_VERIFIED·accepted=false·UNRESOLVED. 실제 정찰·SQL 실행·침해·상관 품질·신규 ATT&CK 판정 없음  
Git Commit: 이 문서를 포함한 전달 commit/Git 이력 참조. 작성 중 stage0

[실행 기록](../../docs/04-deployment/PAIRED_CAPTURE_RECOVERY_EXECUTION_2026-11-29.md)·[선택 요약](summary.json)·[artifact manifest](artifact-manifest.json)을 연결한다. 원문 PCAP/EVE/HTTP/credential·private 경로는 공개하지 않는다.

run01의 Victim24B/0records FAIL과 run02의 Victim15개 TCP checksum FAIL을 보존한다. run02의 immediate mode·기록 대기로 빈 PCAP 증상이 재현되지 않았으나 입력 buffer 단독 원인을 확정하지 않았다. 이번 TX off 시 TSO도 자동 종속 변경됐고 StopPost 후 전체65개 feature가 정확 복귀했다. TX 단독 인과관계·일반 무손실·전체 서비스 정상은 주장하지 않는다.

전역 record 순서는 양쪽이 달랐으며 원본 그대로 보존했다. 동일 IPv4 멀티셋과 방향별 flow sequence를 구분하며 전역 index 순서를 새 gate로 만들지 않았다. 기존 reader 후보1/HIGH는 단일 port SYN 빈도의 기존 오분류를 포함하므로 해당 정찰·상관 품질 성공으로 인수하지 않는다.

전후6가드/ONLINE23·cohort10파일·PID/socket·monitor 무L3 동일, 소유 unit 정리·SSH 종료를 확인했다. 새 모델/Snort/송출 반복/업무 작성·VM/방화벽/IDS 설정 변경0. 공식10 PASS/4 BLOCKED·이전 FAIL 유지, 전체 구현 진행 중이다.
