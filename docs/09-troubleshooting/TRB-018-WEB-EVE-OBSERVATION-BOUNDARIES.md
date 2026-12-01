# TRB-018 — 웹 실측에서 드러난 EVE·Wazuh 관측기 계약

Date: 2026-11-25 (Asia/Seoul)  
Phase: 제한된 웹 PCAP→EVE→Wazuh 검증  
Status: **BLOCKED — 전체 원문 보존·SIEM 인수는 별도**

## Symptom / Environment

VMware의 승인4VM·3zone·고정 주소와 Suricata8.0.6/Wazuh4.14.7을 유지했다. 정상 HEAD와 무해한 SQL 표식 HEAD를 각각 한 번만 송출했다. 요청·응답은 정적 `/index.html`의 HTTP200, Content-Length27, HEAD 본문0이다. 각 사례의 Sensor 양방향 원본10 records와 Victim ingress 원본5 records를 수집했다.

## Layer / Expected / Actual

| 계층 | 최초 관측기 기대 | 실측 |
|---|---|---|
| EVE 첨부 패킷 | 경보의 `packet`에 완전한 HEAD 요청 데이터가 있어야 함 | SQL 경보의 첨부는 같은 연결의 payload0 ACK. Sensor record8·Victim ingress record4·EVE timestamp가 정확히 일치 |
| 실제 HTTP 요청 | 원 요청과 EVE의 HTTP 정보가 같은 사건에 속해야 함 | 완전한 요청은 Sensor record4의158B TCP stream. HTTP URL/marker/HEAD/200/length0, tx0, 최초 SYN 시각 및 첨부까지의4/4 packets·430/457 frame bytes가 EVE와 일치 |
| Manager 원문 | `full_log` UTF-8가 EVE LF 제외 원문과 같아야 함 | top-level flow ID 한 토큰만 정수→지수 표기로 바뀜. 원문 일치 **FAIL**, 숫자의 정확한 동등성과 같은 이벤트 전달은 별도 진단 |

## Verified Cause

첫 EVE 수집기는 `packet`의 TCP payload에 HEAD가 있을 것을 필수로 검사해 원문 선택 전에 BLOCKED가 됐다. 실측은 해당 전제와 달랐다. 첨부 프레임과 요청 스트림을 별도 검증하는 후속 관측기가 필요했다. Suricata 내부의 경보 발생 함수·인과까지 추정하지 않는다.

Manager에서는 원본 `1632104176930560`이 `1.63210417693056e+15`로 표현됐다. 다른 바이트는 같고 Decimal에서 동일 정수지만 원문 바이트·SHA는 다르다. 변환이 발생한 내부 구간은 NOT VERIFIED다. 원문 요구와 후속 조치는 [DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)를 따른다.

## Single Change / Re-test

운영 서비스·규칙·버전·네트워크는 바꾸지 않았다. 실패한 관측기와 보고서는 그대로 보존했다. 원래 EVE checkpoint의 같은 inode와 엔진을 다시 확인한 읽기 전용 진단으로 선택 원문을 확보했다. 재송출·이벤트 주입·EVE 재생은0이다.

후속 로컬 결합은 원 PCAP의 전체 EOF/checksum·양방향 TCP stream·Victim ingress multiset, 실제 첨부 ACK의 바이트·시각, HTTP 정보와 flow prefix를 검증한다. 이것은 원 수집기의 BLOCKED 이력을 PASS로 덮어쓰지 않는다. Manager의 원문 일치 FAIL도 그대로 유지하며, 정확한 숫자·같은 사건 진단과 Manager→API의 실제 문자열 일치는 각각 한정 범위로만 보고한다.

## Evidence / Result

- EVE 최초 BLOCKED 보고서 SHA: `e83991d53b857216cc669e067eeacaeb648e039f0a7adbd32547d02c539ffc2b`.
- 같은 EVE checkpoint의 실제 원문 진단 SHA: `034ed0ce6a6d895199e4c589d3b666298178bbd3acde7083e727c68742facc6f`.
- 원 PCAP→실제 EVE 첨부·HTTP 결합 PASS SHA: `3c488e171c1595a16bf0474e1034b689b80a5ba88ef392d1b60c7267562f35d6`.
- Manager 최초 BLOCKED 보고서 SHA: `e8d1e1b32a84744028bf867df9fca97a53a85216ecc5109a43581bb9aed0e04e`.
- 독립 원문 표현 진단 SHA: `83e8f300243818fa9727008fb22b1ce2c855eb8682835da5a4e4bf9cfbae7c23`.
- 선별 원본·구간별 실제 결과: [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md).

정상 사례의 대상 SID9010001r3은 새 EVE 구간0건이다. 별도 SID2034636은 각 새 구간에1건씩 관측됐으나 해당 원문을 반출하지 않았다. 이를 정상 HEAD와 같은 flow의 오탐·전체 경보0·SIEM0으로 해석하지 않는다. 전체 EVE/Manager append range의 SHA는 수집기 보고값이며 반출하지 않은 원문 전체를 독립 재해시했다고 주장하지 않는다.

새 실제 PCAP의 Snort 검증, 전체 웹 catalogue·인증 시험, GUI·조사·튜닝·event.original 실제 저장과 전체 SIEM/E2E/Release 인수는 이 기록의 PASS 범위가 아니다.
