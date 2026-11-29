# EV-ELK-004 — 후속 새 정상 인증 경보의 ELK 전달

Evidence ID: EV-ELK-004  
Requirement: 같은 승인 구성에서 새 실제 로그의 전달과 조사 연결 준비  
Design: ADR024/025 및 후속 사용자 승인, 고정 VMware/버전 유지  
Implementation Phase: 후속30분 관측·같은 구성 재시도  
Test: native config/readiness, bounded Manager 완성 레코드↔제한 reader5행 대조  
Scenario: 승인 Sensor 읽기 전용 SSH/date1회; 공격0  
Timestamp: 2026-11-30 KST; 원 UTC 시각은 selected-observations.json  
Component: Wazuh4.14.7 → Logstash/ES8.19.20 → 제한 reader  
Expected: 새 원천5행의 SHA/길이/ID·시각·Agent·규칙 일치  
Actual: 선택 새5행 일치, 이전 성공5행과 source SHA 중복0  
Result: **PASS** — 선택 새5행 메타데이터 전달·대조 한정  
PCAP: NOT VERIFIED / 이번 host 관측은 packet 동일성 인수 아님  
Rule: 원 Wazuh5715/5501/5502, level3; 새 IDS 규칙 없음  
Incident: UNRESOLVED, source review NOT_VERIFIED, accepted=false  
ATT&CK: NOT VERIFIED; 정상 인증을 공격 기법에 강제 연결하지 않음  
Git Commit: source494db005e16a6dff6908125cb7b50ab12f543fa7, 전달근거28a8b1c6b53a8a96cee65a33668876f607a7c56e

[실행 기록](../../docs/04-deployment/ELK_SOC_FOLLOWUP_EXECUTION_2026-11-30.md)의 범위를 따른다. 전체 실제 화면·Discover·새 업무/보고서·지속 운영은 **BLOCKED / NOT VERIFIED**다. source origin 라벨을 실측 승인/침해로 승격하지 않으며 기존 FAIL·정식gate를 유지한다.

공개 자료는 선택된 안전한 메타데이터·SHA/길이뿐이다. private 자격·raw/body·복구 tar·원 source 파일은 Git 제외 경로에만 보존하고 공개 근거에 담지 않는다.
