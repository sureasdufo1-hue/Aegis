# SOC Playbook 03: 웹 경보의 근거 확인과 보존 사례 조사

갱신일: 2026-11-26. 이 절차는 웹 문자열 탐지, 관측한 행위, 분석가 판정과 조치를 구분한다. 기준 사례는 **`web-sql-20261125`의 보존된 실제 Lab 표식 시험**이다. 이 문서 수정은 새로운 탐지 시험·규칙 배포·현재 서비스 상태의 인수가 아니다.

## 1. 적용 범위와 규칙 identity

승인된 VMware Workstation 3개 zone·수동 Sensor 구조를 유지한다. 고정 버전은 Suricata **8.0.6**, Snort **3.12.2.0** / libDAQ **3.0.27**, Wazuh **4.14.7**, ATT&CK **19.2**다. Snort는 같은 PCAP을 사용하는 보조 검증이며 주 실시간 IDS는 Suricata다.

| 항목 | 근거가 있는 범위 |
|---|---|
| 사례 | `web-sql-20261125`, 승인된 무해 HEAD 표식 1회, `10.77.20.20:45130 → 10.77.30.20:80` |
| Suricata | **SID `9010001`, rev `3`** — URI의 UNION SELECT 조건. [저장소 규칙](../suricata/rules/9010-web-attacks.rules)과 [당시 실측](../evidence/EV-ANALYSIS-005/metadata.md)을 각각 확인한다. |
| Snort | **SID `9100010`, rev `5`** — 같은 Sensor PCAP의 URI 조건. [저장소 규칙](../snort/rules/9100-local.rules)·[동일 PCAP 검증](../evidence/EV-SNORT-010/metadata.md). |
| SIEM 연결 | index `wazuh-alerts-4.x-2026.11.25`, 문서 `L2LEEqIBdv-_rbnYkCyK`, Manager 경보 `1795611195.462603` |
| 기존 사례 판정 | **BENIGN**, 이 승인된 무해 시험 한 흐름의 맥락에 한정. 작성 주체는 Codex 증거 기반 분석이며 인증된 사람의 추가 승인을 추정하지 않는다. |
| ATT&CK | source rule의 `T1190` metadata는 규칙 작성 정보다. 이 정적 endpoint의 표식만으로 공식 행위 매핑·초기 접근·침해 성공을 확정하지 않는다. |

다른 웹 SID가 소스에 존재한다는 사실은 SQLi·XSS·RCE·Log4j 전체 탐지 범위를 실증하지 않는다. 새 사례에서는 실제 로드된 SID/rev·규칙 bytes·엔진 버전을 별도로 결속한다. 이 표의 과거 identity를 현재 배포값으로 대체하지 않는다.

## 2. 조사 절차

1. **범위와 시각을 고정한다.** 현재 수집과 보존 실측을 구분하고 원천 발생 시각·수신 관측 시각·offline replay 여부를 각각 기록한다. 현재 자료가 없으면 `NOT VERIFIED`로 남기며 과거 결과로 채우지 않는다.
2. **출발지·목적지·프로토콜/포트를 확인한다.** IP 역할과 승인 시험 여부를 실행 기록으로 대조한다. Lab VM 이름·주소·signature만으로 악성 행위자를 정하지 않는다. 시험은 승인된 Lab 대역 또는 승인된 offline PCAP으로 제한한다.
3. **signature와 SID/rev를 원 EVE에서 읽는다.** 저장소 규칙과 당시 runtime rule/config 해시를 구분한다. `flow:established,to_server`와 URI 조건은 매치 전제이며 취약점 실행 성공의 증거가 아니다.
4. **선택 Raw EVE를 보존한다.** 원문 byte 길이·SHA-256·LF 포함 여부·flow/community ID를 기록한다. 원 대형 로그를 공개하지 않으며 정규화된 JSON 재직렬화를 원문 bytes로 간주하지 않는다.
5. **PCAP 무결성과 패킷 관계를 확인한다.** PCAP SHA-256·record 경계/EOF·길이·관측 방향을 확인한 뒤 선택 EVE에 연결된 패킷과 실제 HTTP 요청 record를 각각 찾는다. Victim ingress와 Sensor의 같은 방향 부분집합을 대조한다. 별도 첨부 ACK를 요청 payload로 읽거나 Snort의 내부 `pkt_num`을 PCAP ordinal로 쓰지 않는다.
6. **같은 Wazuh 이벤트를 추적한다.** EVE → Agent → Manager `full_log` → Indexer → Dashboard의 같은 문서를 경보 ID·index/문서 ID·원문 해시로 결속한다. 해당 사례의 LF 제외 EVE 본문과 Manager 원문 동일성 범위를 명시한다. 원문이나 문서 identity가 다르면 유사 signature를 연결해 통과시키지 않는다.
7. **요청·응답과 서버 근거를 분리한다.** URI 문자열, HTTP method/status/body의 실제 관측 범위를 기록한다. `200`은 SQL 실행을, `400/403/404`는 WAF 차단을, `500`은 SQL 취약점을 단독 입증하지 않는다. response body가 수집되지 않았으면 빈 결과와 구분한다. 성공·차단·영향을 판단하려면 해당 서버/애플리케이션 로그 등 추가 근거가 필요하다.
8. **관련 이벤트를 검토한다.** 같은 자산·시간창의 다른 경보·서버 변경·후속 연결을 각각 원문과 연결한다. 포트 번호나 outbound 연결만으로 C2·역접속·침해 성공을 확정하지 않는다. 원문/패킷 결속 전 관련 문서는 후보로 둔다.
9. **ATT&CK와 판정을 별도로 작성한다.** 실제 행동이 승인된 ATT&CK 기준에 부합하는 경우에만 근거를 연결한다. 불충분하면 `NOT VERIFIED`다. 판정은 `TRUE_POSITIVE` / `FALSE_POSITIVE` / `BENIGN` / `UNRESOLVED` 중 근거와 범위에 맞게 기록한다. 승인된 표식의 BENIGN은 문자열 탐지 자체가 오탐이라는 뜻이 아니다.
10. **검토·대응·튜닝을 구분한다.** 원 판정과 모델 원문은 유지하고 AI 초안의 수락/기각·수정 이유·실제 검토 주체를 별도 기록한다. 로컬 위임 검토를 인증된 사람의 승인으로 표시하지 않는다. 증거 보존 이후의 차단·격리·규칙 변경은 영향·승인 범위·복구 방안을 별도로 정하며 이 플레이북이나 AI 초안으로 실행하지 않는다.

## 3. 기준 사례의 해석과 미확인 사항

[보존 조사서](../docs/07-investigation/WEB_MARKER_CASE_INVESTIGATION_2026-11-25.md)·[14단계 사실](../evidence/EV-ANALYSIS-005/reviewed-case-facts.json)·[보고서](../evidence/EV-ANALYSIS-005/investigation-report.md)를 기준으로 읽는다.

- [PCAP005](../evidence/EV-PCAP-005/metadata.md)는 Sensor 10 records / Victim ingress 5 records의 같은 요청 bytes·checksum/EOF를 결속한다. 전체 망의 무손실을 증명한 것은 아니다.
- [E2E006](../evidence/EV-E2E-006/metadata.md)은 선택 원 EVE와 위 Wazuh 문서를 연결한다. 이전 [E2E005](../evidence/EV-E2E-005/metadata.md)의 UTF-8 원문 동일성 FAIL을 덮어쓰지 않는다.
- Snort 경보는 request record 4, Suricata 첨부는 ACK/payload 0인 record 8이다. 동일 흐름의 검증이며 동일 packet/time이나 엔진 지연 성능의 대조가 아니다.
- 기존 판정은 승인된 정적 서비스의 무해 표식에 대한 BENIGN이다. SQL 실행·데이터 유출·실제 침해·새 대응 효과·튜닝 개선은 이 사례에서 `NOT VERIFIED`다.
- 보존된 사례 인수와 현재 서비스·전체 SIEM/E2E/Release 인수는 분리한다. 이 문서로 정식 gate를 승격하지 않는다.

## 4. 검토 후 개선 후보와 다음 비교 기준

이 사례의 후속 후보는 **`PLAYBOOK_UPDATE`**로 제한한다. 개선 내용은 “탐지된 URI 표식, 무해 Lab 맥락, 기존 BENIGN, ATT&CK metadata와 미확인 영향”을 구분하는 조사 문구다. source case/evidence SHA·모델 draft/input SHA·runtime proof·검토 ID·검토 주체·대상 playbook SHA에 연결된 제안으로 보존한다. 후보 등록·채택은 규칙 배포, 원 사건 판정 변경, 지식 자동 등록이나 조치 승인이 아니다.

다음 검증의 기대값은 실행 전에 고정한다. 같은 승인 PCAP의 **정상 HTTP 대조에서는 target 웹 SID 0건**, **승인된 UNION SELECT 표식에서는 Suricata `9010001/r3`와 Snort `9100010/r5` 각 1건**을 기대한다. 이 수치는 해당 표본과 target SID에만 적용하며 전체 경보 수·일반 정확도·침해 판정 기준이 아니다. 엔진·규칙이 승인 절차로 바뀌면 비교의 source/revision과 기대값도 별도로 검토한다.

개선 후보의 수용에는 같은 Raw EVE·PCAP·Wazuh 문서 연결, 원 판정·이전 FAIL 유지, 근거 없는 T1190/SQL 성공/차단 단정과 자동 조치가 없는 검토 문구가 필요하다. 새 실행 결과·증거가 없으면 재검증과 운영 인수는 `NOT VERIFIED`다. PASS/FAIL/BLOCKED는 실제 비교 결과를 확보한 범위에만 부여한다.
