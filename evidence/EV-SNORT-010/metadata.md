# EV-SNORT-010 — 새 실측 정상·SQL PCAP의 canonical offline 대조

Evidence ID: EV-SNORT-010  
Requirement: 실제 동일 PCAP으로 보조 IDS 검증·엔진별 SID identity 보존  
Design: ADR-013 / SNORT_DEFAULT_DEPLOYMENT_EXECUTION_2026-11-25  
Implementation Phase: Phase13–14 제한 회귀  
Test: fresh-normal-20261125-02 / fresh-sql-20261125-02, 새 native run default-02  
Scenario: 보존된 무해 Lab HEAD2회의 같은 Sensor PCAP (새 트래픽0)  
Timestamp: source2026-11-25 21:52/21:53 KST; native6명령22:31:47.108256–22:31:48.131737 KST  
Component: Snort3.12.2.0 / libDAQ3.0.27 / canonical snort.lua·인접 defaults·12custom rules  
Expected: -T 통과 후 전체 정상 경보0 / SQL 1:9100010:5 한 건  
Actual: 6명령 exit0, 659=12text+647builtin, 각10/총20record 완전 readback, 실제0/1·기타0  
Result: PASS — 이 두 원본 PCAP과 승인된 기본 구성 범위만  
PCAP: EV-PCAP-005의 Sensor 원본과 byte/SHA 동일, 합성 입력0  
Rule: Snort9100010r5 ↔ Suricata9010001r3 (wire SID는 서로 별개)  
Incident: web-sql-20261125 / 승인된 Lab 시험의 BENIGN 판정은 EV-ANALYSIS-005  
ATT&CK: 자동 공식 매핑 없음 / NOT VERIFIED  
Git Commit: 미커밋, 기준 main 3db8b8af434e824f664f72f4a31957a8afa9f00d

기존 canonical3파일과 pinned prefix를 읽고 private source 사본을 실행 구성으로 쓰지 않았다. --lua/--include-path/live interface를 사용하지 않았고 운영 설정·서비스·VM·CIDR·버전을 변경하지 않았다. source/캐시/socket/PID·prefix·canonical identity를 전후 fullguard와 대조했다. MemoryMax1GiB/Swap0/Tasks64/Runtime180초/CPU120초/8MiB 제한, capless·PrivateNetwork·RO source 보호와 소유 READY→단일GO를 유지했다.

정상 PCAP은1188B SHA241a7d538b1b27d6f572219adc26be59d358faa97e607c8f26b85c500044059c, SQL은1203B SHA39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10이다. host verifier는 전체 EOF·IP/TCP checksum·양방향flow·native 모든 경보·정확SID/rev·원 JSON framing/hash·packet epoch와 native packet counters를 대조했다. Native exit0만으로 탐지 성공을 판정하지 않았다.

Child job은 native operation만 PASS이며 behavior_result=BLOCKED(원래 host verifier 대기 계약)를 그대로 보존했다. 독립 host verifier가 실제 alert 전체/기대값을 대조해 두 사례 behavior를 PASS로 인수했다. 이를 전체 gate BLOCKED 해소나 실패 gate 우회로 해석하지 않는다.

Snort packet epoch12:53:14.708196Z는 원 PCAP record4의 요청 프레임에 해당하지만 내부 pkt_num5를 capture ordinal로 사용하지 않았다. native b64_data는 그 payload의75B 부분이다. Suricata는 record8의66B ACK/payload0·12:53:14.710455Z로 별개이며 엔진 간 같은 packet/time·지연 성능을 주장하지 않는다. native alert 원640B와 base64/payload는 private runtime에 보존하고 공개 요약에는 hash와 선별 좌표만 둔다.

소유 unit은 수집 뒤 not-found/MainPID0, cgroup empty를 확인했다. production action·삭제0, Sensor ONLINE15/finalized/unarmed/fullguard 유지, SSH종료를 확인했다. 독립 검토164개 비교는 명령·원 출력·23artifact·packet/HTTP왕복bytes·자원·정리를 추가 대조했으며 새 VM/API/엔진 실행은0이다. 이 수치는 고유 탐지 시험164개가 아니다.

전체 Snort catalogue·새 Wazuh native GUI·조사/튜닝·E2E/Release와 원장9/5는 별도다. 원 PCAP 처리 시각을 traffic 발생 시각으로 바꾸지 않는다.
