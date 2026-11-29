# EV-TUNE-004 — SYN 수량의 스캔 오분류 수정

Evidence ID: EV-TUNE-004  
Requirement: 유효한 관측 보존·근거 없는 정찰/기법 승격 제거·정상/표식 대조·고정 버전 유지  
Design: 승인 VMware 패시브 Suricata·보조 offline Snort·Wazuh·표준 host 콘솔  
Implementation Phase: 정확한 SID 분류 수정·복구 사본·한정 운영 반영·단일 실측 재시험  
Test: 합성 회귀287개, 실제 두 보존 PCAP 전후·canonical Snort, Manager 합성12입력 전후, 새 HEAD3개·양쪽 캡처·EVE→Manager→Indexer→화면  
Scenario: 정상 HEAD2개와 무해 SQL 문자열 HEAD1개, 같은 목적지80포트. 실제 SQL 실행·침해 시험 아님  
Timestamp: 2026-11-29 UTC. 새 EVE08:43:56.937483/08:43:56.939543Z, Manager08:43:57.429Z, UI 조회08:45:28Z. 서로 다른 역할의 시각이며 지연 측정 아님  
Component: Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·상관 엔진·한국어 설명  
Expected: 수량 관측1 유지·정상 웹0/표식1 유지·잘못된 두 단계 후보0·임시 설정 복구  
Actual: 9000005/r2→100122/6, 9010001/r3→100102/10. 수신5행·후보0. 양쪽30records 무결성·같은 트래픽 확인, feature65개 복구  
Result: **PASS — 해당 분류 수정·한정 배포·새 단일 시험 범위**  
PCAP: Sensor/Victim 각3,531B·30records, SHA는 [선택 결과](summary.json). 원본은 private 보존  
Rule: 9000005/r1→r2, matcher/threshold·priority2 유지. Wazuh100101은9000001–4, 새100122는9000005만 선택  
Incident: 원천 NOT_VERIFIED·침해 UNRESOLVED·승인 경보 집계 false. 기존 사건·FAIL·검토·조치 승인 유지  
ATT&CK: 수량 관측의 T1046 제거를 실제 Manager 기록에서 확인. 웹 원문의 T1190 보존은 기법 수행·SQL 실행·침해 확정이 아님  
Git Commit: 이 기록을 포함한 실제 전달 Git 이력 참조

[실행 기록](../../docs/04-deployment/SYN_VOLUME_CLASSIFICATION_EXECUTION_2026-11-29.md)·[선택 결과](summary.json)·[출처/영수증 해시](artifact-manifest.json)를 따른다. 새 시험의 최초 reader0행으로 PASS를 판정하지 않고 후속 완결5행과 같은 두 경보를 확인했다. 원 before helper의 입력 의미 오해로 생긴 `BLOCKED/WEB_MARKER_COUNT_DIFFERED`, 앞선 capture run01·02 FAIL과 원문을 보존한다. before 엔진을 재실행하거나 PCAP·체크섬·기존 결과를 덮어쓰지 않았다.

실제 Manager 두 ID의 제한된 읽기1회와 `full_log`/EVE 결속은 이번 분류 확인의 일부다. 새 원문 저장·재조회 인수나 reader 권한 확장은 없다. UI도 원천 미검토·후보 없음으로 표시하며 현재 시스템의 안전·지속 수집을 보장하지 않는다. 모델 호출·새 업무/AI 검토/조치 승인 변경0이다.

**IMPLEMENTATION IN PROGRESS.** 정식10 PASS/4 BLOCKED와 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`를 유지한다. GATE-TUNE-01·ANALYSIS·E2E·PORTFOLIO의 전체 인수는 별도다.
