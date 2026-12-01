# EV-PCAP-002 — 실제 benign canary 양성·음성 PCAP4개

Evidence ID: EV-PCAP-002  
Requirement: AGENTS §17/18의 실제 PCAP 출처·전체 구조·SHA·탐지 원문 연결  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [EV-MIRROR-001](../EV-MIRROR-001/metadata.md)  
Implementation Phase: Suricata benign canary의 bounded 실제 PCAP 증거 보존  
Test / Scenario: `suri-pos-20261124-01` 및 `suri-neg-20261124-01`, 각각 sensor/victim ICMP3왕복  
Timestamp: 2026-11-24 UTC — 양성07:34:01.931602~05.840688, 음성07:35:04.613366~08.299875; 세부 guest 시각은 summary 참조  
Component: soc-sensor ens38 / soc-victim ens33, canonical `10.77.20.20↔10.77.30.20`  
Expected: 각 원본6records·756bytes·ICMP seq1~3 요청/응답·third-party BLUE Ethernet·전체 원본 SHA 일치  
Actual: 네 원본 모두6records·756bytes, captured/filter/drop 각각6/6/0, 중복0·checksum PASS·양단 frame/payload 일치  
Result: **PASS — 아래 실제4개 소형 PCAP의 무결성·출처·canary 연결 한정**. 전체 탐지/PCAP 시나리오 완료 아님  
PCAP: 아래4개, 합계3024bytes  
Rule: [EV-SURI-002 canary](../EV-SURI-002/canary.rules), SID9039001/rev1  
Incident / Verdict: 해당 없음 / BENIGN  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

| 실제 공개 원본 | bytes / records | SHA256 |
|---|---|---|
| [positive-sensor.pcap](positive-sensor.pcap) | 756 / 6 | `97c7bdf69d53842b51acc6499b01a9007f547f763e70d429c86871ab33b348da` |
| [positive-victim.pcap](positive-victim.pcap) | 756 / 6 | `455c4ec1da1681f48f80706cbbc46e5ed9b7e8d6d75a87e3f8386ec82e830a6a` |
| [negative-sensor.pcap](negative-sensor.pcap) | 756 / 6 | `ea0f8dcc0869d5916c675c7afcbd44813bfbe6885d64c471372faaedbb6f5577` |
| [negative-victim.pcap](negative-victim.pcap) | 756 / 6 | `2e168f75e390043f74a936d63d7a8b16ca65b5ed1eb2b52b77b22cc7e6a504dd` |

출처는 **RUNTIME / CONTROLLED_LAB_ICMP / ORIGINAL_LIVE_CAPTURE**다. 각 원본 guest 경로는 `/var/lib/soc-lab-visibility/<scenario>/capture.pcap`이며 scenario는 위 두 run ID다. 원격 종료 후 SHA·수신 embedded bytes·공개 사본의 SHA를 모두 대조했다. 전체 EOF·record 경계·caplen/origlen·IPv4/ICMP checksum을 검사했고 원본의 시각·패킷을 고치거나 카빙·합성으로 보충하지 않았다.

양성은 ICMP ID49330 / marker `SOC-LAB-EVE-TEST`, 음성은 ID49331 / `SOC-LAB-EVE-NOPE`다. 양성 EVE 요청3개와 실제 positive sensor frame SHA가 일대일 연결되며 음성 target SID 경보는 관측 창에서0개다. 요청 Ethernet은 gateway BLUE `00:0c:29:1f:df:5a`→victim `00:0c:29:92:fa:65`, 응답은 반대이고 monitor MAC은 endpoint가 아니다.

[summary.json](summary.json)에 각 PCAP ID·실제 원문 경로·SHA·시각·frame·통계를, [EV-SURI-002](../EV-SURI-002/metadata.md)에 실제 EVE3줄과 검증 경계를 연결한다. 기존 합성/역사 자료 EV-PCAP-001과 별도 ID로 보존한다. 해당4개 무결성 PASS를 전체 GATE-PCAP-01·탐지 커버리지·Snort·Wazuh/E2E PASS로 확대하지 않는다. 공개 작업 중 새 guest/host/network 시험은 실행하지 않았다.
