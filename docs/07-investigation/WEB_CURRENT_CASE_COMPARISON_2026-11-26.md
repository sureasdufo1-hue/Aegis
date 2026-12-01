# web-sql-20261126-01 — Snort·Manager 대조 보충

Date: 2026-11-26 KST. Case: `web-sql-20261126-01`. [원 조사·현재 연결](../04-deployment/CURRENT_READER_AND_CASE_EXECUTION_2026-11-26.md)의 후속이다. 원 EVE·PCAP·원 시각·판정·이전 봉인 facts는 그대로 보존한다.

| 근거 | 새 실측 대조 | 판정 |
|---|---|---|
| 정상 대조 | 기존 원 Sensor PCAP10records를 canonical Snort3.12.2.0/DAQ3.0.27로 offline 읽기, 전체 경보0 | 이 입력 PASS |
| SQL 표식 | 같은 source의 원 Sensor PCAP10records, `1:9100010:5` 정확1건·기타0 | 이 입력 PASS |
| 같은 흐름 | Snort request 시각10:53:43.472603Z/원 record4, Suricata66B ACK 시각10:53:43.474708Z/record7 | 같은 TCP 흐름, 서로 다른 packet/buffer |
| 원문 | EVE 마지막 LF1개를 제외한1,300B와 native Manager full_log UTF8가 전체 bytes/SHA 동일 | 새 경보1건 PASS |
| 문서 결속 | Manager ID1795690423.268366과 보존 `.26 / lWJ9F6IBdv-_rbnYfkFy`의23metadata 일치 | 같은 보존 문서 metadata 범위 PASS |

원문 참조는 `sha256:89a6a2a66eeecf74aac97d44736d123f7b9b13209be861ec6a0619100f500d76`이며 source manifest는 `36f988113bc2e7e5b8af5e546798411294da5025626d49149aabf8d503e2987a`다. 원천 시각은 `2026-11-26T10:53:43.474708Z`, 원 수신은 `10:53:51.570526Z`다. 오늘21:12/21:16 KST의 후속 처리 시각으로 바꾸지 않는다.

판정은 기존 **BENIGN — 승인된 Lab의 자체 무해 HEAD 표식 한 흐름**을 유지한다. 탐지 성공은 SQL 실행·침해 성공·공격 의도·차단 효과의 증거가 아니다. Snort 내부 pkt_num5는 capture record 번호가 아니고 stream_tcp의75B 출력도 원 요청 프레임224B와 다르다. 공식 ATT&CK 매핑·대응·튜닝 효과·전체 원문 저장은 미인수다.

과거 UTF8 FAIL은 유지하며 이번1건 PASS로 해소하지 않는다. 새 native GUI나 Indexer full_log 재조회는 하지 않았다. 보존 조사 앱의 이전 facts를 수정하거나 이 사건을 현재로 재승격하지 않았다. 자세한 native 명령·정리·framing/원문 SHA는 [실행 기록](../04-deployment/CURRENT_CASE_SNORT_MANAGER_EXECUTION_2026-11-26.md)과 [EV-E2E-008](../../evidence/EV-E2E-008/metadata.md)을 따른다.
