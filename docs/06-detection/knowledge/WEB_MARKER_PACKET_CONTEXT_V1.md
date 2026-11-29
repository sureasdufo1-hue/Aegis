# Web marker packet context v1

범위: web-sql-20261125의 과거 Lab 실측. 검토: Codex 증거 대조. 모델 검증·사람의 추가 승인 아님.

## 사실·교훈
승인된 HEAD 표식1회에 Suricata SID9010001r3가 반응했다. EVE 첨부는66B ACK(payload0)로 Sensor record8/Victim ingress4와 일치하며 HTTP 요청 전체가 아니다. 기존 BENIGN은 시험 한 흐름의 판정이다. 의도한 표식 탐지를 FALSE_POSITIVE로 부르지 않는다.

## 한계·읽기 전용 다음 조사
HTTP200/body0은 SQL 실행·침해 성공의 증거가 아니다. T1190은 규칙 metadata이며 공식 행위 매핑은 NOT VERIFIED다. 원 PCAP 요청과 ACK, 같은 EVE·Wazuh 문서·SID/rev를 대조한다. 현재 운영·전체 원문 저장·튜닝 효과는 미인수다.

## 근거
- [EV-ANALYSIS-005 사실](../../../evidence/EV-ANALYSIS-005/reviewed-case-facts.json)
- [EV-PCAP-005](../../../evidence/EV-PCAP-005/metadata.md)
- [EV-E2E-006](../../../evidence/EV-E2E-006/metadata.md)
