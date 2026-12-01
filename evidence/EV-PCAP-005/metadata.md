# EV-PCAP-005 — 새 정상·SQL 표식 웹 캡처

Evidence ID: EV-PCAP-005  
Requirement: 실제 출처·패시브 가시성·PCAP 무결성  
Design: ADR-013 / FRESH_WEB_CHAIN_REVIEW_2026-11-25  
Implementation Phase: 8 / 11 / 12의 제한 회귀  
Test: fresh-normal-20261125-02 / fresh-sql-20261125-02  
Scenario: 격리 Lab 정적 HTTP endpoint에 무해한 HEAD 각각1회  
Timestamp: 2026-11-25 21:52–21:53 KST (원본 관측은 UTC)  
Component: 기존 VMware victim segment / Sensor ens38 / Victim ens33  
Expected: 양쪽 capture READY 후 요청, Victim ingress와 Sensor 요청 프레임 동일  
Actual: 각 사례 ingress5개 전부 동일, Sensor reverse5개 별도 보존. HTTP200/HEAD body0  
Result: PASS — 이 두 사례의 캡처·무결성 범위만  
Rule: Suricata SID9010001 rev3의 EVE 결과는 별도 EV-E2E-006  
Incident: NOT VERIFIED (침해 성공 시험 아님)  
ATT&CK: NOT VERIFIED (이 캡처 인수에서 별도 mapping 안 함)  
Git Commit: 미커밋, 기준 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

| 사례 / 위치 | bytes | records | SHA-256 |
|---|---:|---:|---|
| normal / sensor | 1188 | 10 | `241a7d538b1b27d6f572219adc26be59d358faa97e607c8f26b85c500044059c` |
| normal / victim | 585 | 5 | `5b3c2a47103233e89dbdab2205426a5e2fa6f74c17d6ac7c2b9a5ee09df83332` |
| sql-marker / sensor | 1203 | 10 | `39e495cf914d63c463826fa447673469bc56d870daa80075b949315a22c15c10` |
| sql-marker / victim | 600 | 5 | `bd717fe41a33a6f1414c0caaacb3df2ca45d3d1b7a72468f887b98cc59d402de` |

전체 EOF·record 길이·IP/TCP checksum을 검증했다. tcpdump kernel drop은 네 capture 모두0이며 Victim은 ingress 방향으로5개를 보존했다. `received_by_filter=10`을 ingress 손실로 해석하지 않는다. 전체 망 손실률·호스트 간 지연/시계 동기화는 NOT VERIFIED다. 카빙·수선·재작성·record 제거는0이다.

원본 PCAP은 ACL-private ignored runtime 경로에 보존하고 이 공개 evidence에는 선별 metadata와 SHA만 둔다. 캡처의 RUNTIME 판정은 Root의 실제 SSH 실행·mode proof·READY/GO/STOP 영수증 검토에 근거한다. offline verifier의 label 자체를 실측 인증으로 사용하지 않았다. 합성 로컬 시험과 구분한다.

VMware 구조·고정 주소·monitor 무L3·버전은 유지했다. 새 Snort 검증·GUI·전체 SIEM/E2E/Release는 이 PASS에 포함하지 않는다.
