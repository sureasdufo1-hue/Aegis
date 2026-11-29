# EV-INTEL-028 — 운영일 전환·실제 관측 접수·절차 문안 게시

Requirement: 표준 경로의 실제 관제와 근거 기반 수동 조사 환류.  
Design: 승인 VMware/고정 버전·현재 metadata/보존 업무·판정/승인 분리.  
Phase: 표준 관제 운영 전달.  
Scenario: 승인 Lab 정상 HEAD1건, 기존 관측 후보의 별도 수동 보충문서.  
Timestamp: native 관측은 각 JSON의 원 시각, 기록 작성은2026-11-29 KST.  
Expected: 같은 새 metadata의 현재 목록/업무·보존, 정확한 최소권한, 원 후보/FAIL을 보존한 별도 문안.  
Actual/Result: PASS — 이 묶음의 실제 읽기·UI·보고서/문안 게시 범위만.  
PCAP: 새 수집0·원문 저장 인수0.  
Rule: 관측2034636/rev2·100100/level3, 변경0.  
Incident: UNRESOLVED, source NOT_VERIFIED/accepted=false.  
ATT&CK: 이번 정상 INFO에 새 mapping 없음.  
Git: source `0d0449ff7f0be6623ba7d6f0843f8ecf67cddb1e`.

[실행 기록](../../docs/04-deployment/STANDARD_OPERATIONS_DELIVERY_EXECUTION_2026-11-29.md)과 [payload seal](artifact-hashes.json)을 따른다. 실제 새 Manager 원문·새 PCAP·원천 실측 승인·현재 자산 영향·침해·규칙 적용·지식 등록·모델 품질·전체 gate의 인수가 아니다. 서로 다른 source binding에서 보고서 동일 bytes를 잘못 요구한 첫 FAIL과 별도 시점 출력을 보존했다.
