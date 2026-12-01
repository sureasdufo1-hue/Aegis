# EV-INTEL-017

Evidence ID: EV-INTEL-017

Requirement: 표준 실행 경로의 현재 관제 조회·분포 표시와 미검토 수신 기록의 조사 업무 접수/보고서

Design: [후속 전달 계획 묶음A](../../docs/04-deployment/OPERATIONAL_SOC_INTELLIGENCE_DELIVERY_PLAN_2026-11-28.md), [관측 접수 계약](../../docs/03-design/CURRENT_OBSERVATION_INTAKE_2026-11-28.md), [정확한 날짜 reader 검토](../../docs/04-deployment/OPERATIONAL_READER_SCOPE_REVIEW_2026-11-28.md)

Implementation Phase: 현재 관제와 신규 조사 접수. 기존 인텔리전스/AI의 후속 연결을 위한 실제 사용 경로

Test: 기존 reader TLS/FLS/DLS 실제 제한 조회, 정상 Lab HEAD1회→Sensor alert→Indexer metadata→표준8878 목록/세 그래프→명시 업무 접수/중복/보고서/실제 TTL

Scenario: operational-console-web-20261128-01. 정상 웹 INFO 수신을 미확인 관측으로 접수. 공격·침해 성공 시험이나 새 실측 경보 admission이 아님.

Timestamp: Sensor2026-11-28T14:05:20.203592+0000, Manager14:05:21.978+0000, 화면23:08:57 KST, 업무 생성14:09:12.134759Z, 실제 만료 후 확인14:11:51.285829Z. 시계 동기화/NTP를 추정하지 않는다.

Component: 승인 VMware Lab·Suricata8.0.6/기존 Agent·Wazuh4.14.7 Indexer·표준 host bootstrap/8878·기존 WorkStore·관제 UI

Expected: 현재 metadata와 승인 경보를 구분하고 안정적인 원천 식별자로 미검토 조사 업무를 접수·중복 방지·보고서 보존. 만료되면 현재 행/그래프/신규 접수만 비우기.

Actual: 실제 index `.28` CORE23 leaf의 기존 reader를 명시 구성했다. 원문 강제 projection은 빈 source, 실제 타 원천 문서는404, 관리/cluster/다음 날짜는403. 새 Sensor INFO1건의 같은 시각·SID2034636/rev2·tuple·signature와 공개 metadata를 대조했다. 실제 목록1/규칙1/Agent1/시간합1, UI 업무1건 생성·같은 entry 중복 반환,4175B download와 API 보고서 UTF8/SHA 동일. 원래60초 만료 뒤 source binding UNAVAILABLE이나 업무revision1/metadata/보고서는 유지. 화면의 실제 만료·명시 refresh 복귀도 확인.

Result: **PASS — 선언한 현재 metadata/로컬 업무 경로의 한정 인수**. 새 source 승인·침해 판정·모든 SIEM 로그·전체 운영/AI/E2E/Release PASS가 아니다.

PCAP: 신규 capture/replay/carving0. 기존 실제 EVE/정상 요청/Indexer metadata를 사용했으며 PCAP 기반 새 admission은 생성하지 않았다.

Rule: Suricata/Snort/Wazuh 탐지 규칙 변경0. 관측은 정보성 Python SimpleHTTP ServerBanner, 응답 방향 Victim10.77.30.20:80→Attacker10.77.20.20:54625. 정상 요청 방향과 응답 탐지 방향을 구분.

Incident: 원천 `NOT_VERIFIED`, `counts_as_accepted_alert=false`, 접수 `UNRESOLVED`, signals빈배열. work ID50b41d07-a8ae-4058-805e-4ccac64b38cb. 이전 case·AI 검토/업무records·FAIL 보존. 모델 호출/자동 조치0.

ATT&CK: 새 매핑 없음

Git Commit: main / 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d / 이번 stage·commit·push 없음

[선별 결과·SHA manifest](summary.json)와 [실행 기록](../../docs/04-deployment/OPERATIONAL_CONSOLE_INTAKE_EXECUTION_2026-11-28.md)을 따른다. 원문/자격/복구 사본·초기 helper/소프트웨어 실패는 private runtime에 보존한다. 기존 정식 gate9 PASS/5 BLOCKED·승인 구조/모델/고정 버전은 유지했다. reader 검토는2026-11-29T00:00:00Z에 종료하며 자동 연장/인덱스 확대/admin fallback은 없다.
