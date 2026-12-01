# 승인된 웹 표식 탐지의 보존 조사 — web-sql-20261125

Date: 2026-11-25, Asia/Seoul. Verdict: **BENIGN — 승인된 무해 Lab 시험의 이 한 흐름만**. 판정 작성자: Codex 증거 기반 분석. 사용자의 추가 분석가 승인이나 실제 악성 침해 성공은 추정하지 않는다.

[고정된14단계 조사 사실](../../evidence/EV-ANALYSIS-005/reviewed-case-facts.json)·[전체 보고서](../../evidence/EV-ANALYSIS-005/investigation-report.md)·[인수 범위](../../evidence/EV-ANALYSIS-005/metadata.md)를 따른다. 이 보고서는 원문 전체나 private 경로를 공개하지 않는다.

| 연결 | 실제 근거 |
|---|---|
| 송출·요청 | soc-attacker의 승인된 HEAD 표식1회, 10.77.20.20:45130 → 10.77.30.20:80 TCP |
| 패시브 가시성·PCAP | [PCAP005](../../evidence/EV-PCAP-005/metadata.md), Sensor10records/Victim ingress5개 같은 요청 bytes·checksum/EOF |
| 주 탐지 | Suricata8.0.6/SID9010001rev3, 실제 URI q=union+select 표식, 원천21:53:14.710455 KST |
| 원문·수신 | LF포함1300B/SHA b92b2d…fa804, 원 Root 수신21:53:22.053727 KST, ONLINE 문맥 유지 |
| 같은 SIEM 문서 | [E2E006](../../evidence/EV-E2E-006/metadata.md), wazuh-alerts-4.x-2026.11.25 / L2LEEqIBdv-_rbnYkCyK / Manager1795611195.462603 |
| 보조 IDS | [SNORT010](../../evidence/EV-SNORT-010/metadata.md), 같은 Sensor PCAP·고정3.12.2.0/DAQ3.0.27·정상0/9100010r5 SQL1 |
| 원문 비교 | 해당 Manager full_log1299B는 LF제외 원 EVE본문과 byte 동일. 과거 E2E005 FAIL·전체 event.original 저장은 별도 |
| 행위·판정 | 승인된 정적 endpoint의 무해 표식을 탐지했다. 응답200/body0은 SQL 실행 증거가 아니며 해당 시험의 맥락을 BENIGN으로 판정 |
| 대응·튜닝 | 증거 보존·소유 검증 작업 정리, 규칙/차단/격리 변경0. 대응 효과·튜닝 전후 개선은 NOT VERIFIED |

조사 작업대는 **보존된 실측**을 선택한 뒤 새 웹 표식 사례를 열면 원문 digest·같은 문서·PCAP hash·14단계·보고서를 표시한다. 매 API 읽기마다 원본과 facts pin을 다시 확인한다. 파일 변조·다른 source/doc/SID 결합은 고정 오류로 거부하고 과거 자료를 현재에 fallback하지 않는다.

Snort 내부 pkt_num5를 PCAP ordinal로 쓰지 않았다. Snort alert는 request record4의 시각12:53:14.708196Z이며 Suricata 첨부는 record8의 ACK/payload0·12:53:14.710455Z로 별개다. 같은 흐름을 대조했으며 동일 packet/time·탐지 지연 성능을 주장하지 않는다.

T1190은 source rule metadata다. 승인된 정적 서비스의 표식 시험만으로 공식 행위 매핑이나 초기 접근/침해 성공을 주장하지 않는다. reverse banner 문서 MGLEEqIBdv-_rbnYkCyK는 metadata 관련 후보로만 보존하고 원문/packet 독립 인수 전까지 새 선택 경보로 추가하지 않는다.

Phase22의 이 한 사례 연결은 PASS이나 전체 ANALYSIS·SIEM/TUNE/E2E/Release는 BLOCKED다. 현재의 원장9 minimum PASS/5 BLOCKED·VMware 구조·버전은 변경하지 않았다. native Wazuh Dashboard의 새 문서 화면 인수·다른 사례/인증 coverage·튜닝/원문 저장의 남은 작업을 이 결과로 대체하지 않는다.
