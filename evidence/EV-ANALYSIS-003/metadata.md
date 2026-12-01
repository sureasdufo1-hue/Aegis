# EV-ANALYSIS-003

Evidence ID: EV-ANALYSIS-003  
Requirement: AGENTS.md §18–21, 실제 증거에 근거한 SOC 조사·판정·ATT&CK 연결  
Design: 승인 ADR-013·ADR-014, 기존 네 역할·3개 zone·무L3 패시브 Sensor·고정 버전  
Implementation Phase: 22–23, 단일 사례 조사  
Test: 실제 baseline SYN2/SYN3/ICMP3의 PCAP→EVE→Manager→Indexer→Dashboard 검색 API·native Snort 대조  
Scenario: RECON-CASE-20261124-01  
Timestamp: 2026-11-24 UTC10:33:50–10:41:17, KST19:33:50–19:41:17의 명시된 관측  
Component: Suricata8.0.6, Snort3.12.2.0/libDAQ3.0.27, Wazuh4.14.7  
Expected: 같은 실제 패킷·원문·규칙·문서로 판정을 재현하고 승인 시험·정상 진단·악성 추정을 구분  
Actual: SYN3개/패턴 경보1개 추적, baseline SYN2개/경보0, 정상 진단3건의 잘못된 정찰 분류 확인  
Result: PASS — 아래 단일 조사 범위  
PCAP: [pcap-reference.json](pcap-reference.json), 원본 SHA·방향·길이·private source 경로만 참조  
Rule: Suricata9000005/rev1·9000020/rev2, Snort9100023/rev1·9100001/rev2, 당시 Wazuh100101/level6  
Incident: RECON-CASE-20261124-01, 승인된 시험 사례이며 확인된 악성 침해사고가 아님  
ATT&CK: 기준19.2 T1046 / Discovery를 실제 SYN 서비스 탐색 행동에만 연결; 정상 ICMP에는 매핑하지 않음  
Git Commit: 신규 커밋 없음; 기반 main `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 판정

- 전체 승인된 Lab 사례: **BENIGN**. 제한된 SYN 패턴 매치의 정확성은 실제 원본으로 검증됐다.
- 정상 ICMP 트래픽: **BENIGN**. 이를 정찰/T1046으로 분류한 당시 SIEM 경보3건: **FALSE_POSITIVE**.
- 악성 행위자·인증 성공·취약점 악용·침해 성공은 확인되지 않았다. 이 증거에서 해당 주장을 하지 않는다.

## 산출물

- [조사서](../../docs/07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md): 14단계, 세 포트·시각·원문·규칙·판정·대응·미완료 항목.
- [investigation-summary.json](investigation-summary.json): 범위와 판정, 고정 소스·엔진·단일 사례 한계.
- [timeline.json](timeline.json): 원본 PCAP의 decimal microsecond UTC/KST 시각과 packet identity.
- [event-document-links.json](event-document-links.json): 같은 원문·패킷의 Manager Alert ID와 Indexer=Dashboard document ID.
- [eve-selected.jsonl](eve-selected.jsonl), [manager-selected.jsonl](manager-selected.jsonl): 무해한 승인 시험의 선택된 원문 각4줄. 당시 잘못된 MITRE 분류도 수정하지 않았다.
- [source-references.json](source-references.json): private 원문 참조와 수집·상관분석 SHA. 전체 로그·자격증명·JWT·키·인증서는 포함하지 않았다.

이 새 네 문서에 대해서는 실제 Dashboard **검색 API**의 동일 문서를 검증했다. 브라우저 시각 확인은 NOT VERIFIED다. 앞선 canary GUI 증거를 새 사례의 화면 증거로 재사용하지 않는다.

Victim ingress 전용과 Sensor 양방향 원본의 비대칭 수량을 명시한다. 모든 보존 record의 checksum·EOF 검증과 같은 방향 whole-frame 대조를 통과했다. 전체 네트워크 손실은 NOT VERIFIED다. 미공개 append 구간 전체 SHA의 독립 재계산도 주장하지 않는다.

## Gate와 후속

이 단일 사례의 조사 인수: **PASS**. 전체 GATE-ANALYSIS-01, GATE-TUNE-01, GATE-E2E-01, 최종 Release는 **BLOCKED**다. 새 live 튜닝 재시험은 root의 별도 실행·증거 인수 전까지 **NOT VERIFIED**로 남긴다.
