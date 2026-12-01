# 승인된 웹 표식 탐지 조사 · 2026\-11\-25

범위: 보존된 승인 Lab 실측. 현재 운영 인수 아님.

판정: BENIGN

판정은 BENIGN이다\. 근거는 사용자가 승인한 격리 Lab의 정적 endpoint에 무해한 HEAD 표식을 정확1회 보냈다는 실행 영수증·PCAP·원 EVE·동일 Wazuh 문서다\. 패턴 탐지는 시험 의도에 맞게 발생했으므로 정상 요청을 잘못 잡은 FALSE\_POSITIVE로 부르지 않는다\. 이 판정은 본 시험 한 흐름의 맥락에 한정하며 실제 환경의 같은 서명이나 다른 세션이 안전하다는 결론이 아니다\.

## 1. 발생 시각

원천 발생 시각은 2026\-11\-25T12:53:14\.710455Z, 원 EVE 수신은 12:53:22\.053727Z다\. 원 수신 문맥은 ONLINE이며 현재 조회나 보고서 생성 시각으로 바꾸지 않았다\. NTP나 호스트 간 전송 지연을 측정한 결과는 아니다\.

## 2. 출발지

출발지는 승인된 Lab의 soc\-attacker 10\.77\.20\.20이며 TCP source port45130을 사용했다\. 사용자가 승인한 무해 표식 시험의 송출 주체로 확인됐으며 외부 악성 IP나 실제 공격자 attribution으로 해석하지 않는다\.

## 3. 목적지

목적지는 격리된 soc\-victim 10\.77\.30\.20:80이다\. 기존 정적 endpoint에 표식 HEAD 한 번을 보냈다\. 응답200만으로 SQL 실행이나 서비스 침해 성공을 판정하지 않는다\.

## 4. 프로토콜·포트

원 EVE와 양쪽 PCAP의 TCP 10\.77\.20\.20:45130 → 10\.77\.30\.20:80 흐름을 대조했다\. Sensor 10records 중 요청5/응답5, Victim ingress5개는 같은 요청 프레임이다\. 전체 망 손실률과 두 호스트 시계 동기화는 미검증이다\.

## 5. 탐지 서명

원천 서명은 SOC\-ATTACK: Web SQL Injection \- UNION SELECT Pattern Attempt다\. 실제 HEAD URI에서 q=union\+select 표식을 관측했고 HTTP200, HEAD response body0을 확인했다\. 표식 탐지와 실제 SQL 실행을 구분한다\.

## 6. SID·규칙 revision

Suricata SID9010001 rev3이며 별도 Snort offline 규칙은 GID1/SID9100010 rev5다\. 서로 다른 엔진의 wire SID를 같은 번호로 바꾸지 않았다\. 같은 Sensor PCAP으로 정상0/SQL1을 각각 확인했다\.

## 7. 원문 참조

LF 포함 원 EVE는 1300B이고 raw\_event\_ref는 sha256:b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804다\. EV\-E2E\-006의 독립 Manager 비교는 이 한 건의 LF 제외 본문과 full\_log 각1299B의 SHA 3ef9373708f0bb158342712cbbd8976ddd3ae3e6e914dcaee84ff5caeadd034b 동일성을 확인했다\. source builder의 비교 미검증 표시는 그대로이며 과거 EV\-E2E\-005의 UTF8 FAIL과 전체 ECS 원문 저장 미인수를 별도로 유지한다\.

## 8. PCAP

SQL Sensor PCAP은 1203B/10records, SHA39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10이다\. Victim ingress PCAP은 600B/5records, SHAbd717fe41a33a6f1414c0caaacb3df2ca45d3d1b7a72468f887b98cc59d402de다\. 전체 EOF/checksum을 검사했고 EVE 첨부66B ACK/payload0는 Sensor8/Victim4에 유일하게 일치한다\. ACK를 전체 HTTP 요청이라고 부르지 않는다\.

## 9. 탐지 규칙

Suricata HTTP URI의 union/select 단어 경계 규칙과 Snort의 승인된 HTTP URI 규칙을 대조했다\. 새 native Snort 3\.12\.2\.0/libDAQ3\.0\.27의6명령·구성 검사·20record readback 및 전체 경보 대조는 EV\-SNORT\-010에 결속한다\. SQL은 1:9100010:5 한 건, 다른 custom/builtin0이다\. Snort packet timestamp12:53:14\.708196Z는 원 PCAP flow 구간 안이며 Suricata 시각·packet ordinal이나 엔진 지연과 동일시하지 않는다\.

## 10. 관련 사건

같은 Wazuh 문서는 wazuh\-alerts\-4\.x\-2026\.11\.25의 L2LEEqIBdv\-\_rbnYkCyK, Manager ID1795611195\.462603이며 native flow785739221916646과 일치한다\. 같은 구간의 MGLEEqIBdv\-\_rbnYkCyK는 역방향 SID2034636 rev2 ET INFO Python SimpleHTTP ServerBanner metadata 후보다\. 후보 원문과 패킷을 독립 인수하지 않아 두 번째 실측 경보나 별도 침해로 승격하지 않았다\.

## 11. ATT&amp;CK

T1190은 원천 규칙에 포함된 metadata다\. 이 승인된 정적 서비스 표식 시험을 실제 공개 서비스 악용·초기 접근·침해 성공의 공식 ATT&amp;CK 매핑으로 자동 승격하지 않았다\. 행위 기반 기법 매핑은 NOT VERIFIED로 남긴다\.

## 12. 분석가 판정

판정은 BENIGN이다\. 근거는 사용자가 승인한 격리 Lab의 정적 endpoint에 무해한 HEAD 표식을 정확1회 보냈다는 실행 영수증·PCAP·원 EVE·동일 Wazuh 문서다\. 패턴 탐지는 시험 의도에 맞게 발생했으므로 정상 요청을 잘못 잡은 FALSE\_POSITIVE로 부르지 않는다\. 이 판정은 본 시험 한 흐름의 맥락에 한정하며 실제 환경의 같은 서명이나 다른 세션이 안전하다는 결론이 아니다\.

## 13. 대응

원 EVE·PCAP·Manager 원문·문서 조회 결과·규칙 hash를 보존했다\. 실제 차단·호스트 격리·정책 변경은 사건 대응으로 수행하지 않았다\. 검증용 소유 unit을 정리하고 ONLINE15 운영 guard를 확인했으며 대응 효과는 NOT VERIFIED다\.

## 14. 탐지 튜닝

새 정상 요청의 Suricata 대상SID0/SQL1, 같은 PCAP의 Snort 전체 경보0/1을 확인했다\. Suricata 정상 구간의 모든 규칙 경보0이나 전체 오탐률을 뜻하지 않는다\. 이번에는 규칙을 변경하지 않았고 before/after 튜닝 개선·전체 coverage·GATE\-TUNE 인수는 NOT VERIFIED다\.
