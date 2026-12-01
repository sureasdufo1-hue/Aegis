# EV-WAZUH-013 — C2 지표의 실행·침해 단정 제거

Evidence ID: EV-WAZUH-013  
Requirement: AGENTS§17/19/20/28, 근거 없는 실행/침해·강제 ATT&CK 금지  
Design: DESIGN-ISSUE-012-C2-INDICATOR-CLAIMS  
Implementation Phase:100104·한국어 해석의 의미 수정과 기존 Manager/Host 반영  
Test:124 local regressions, native config/restart/readback, SYNTHETIC sandbox4입력, 실제 dictionary GET  
Scenario: 긴 DNS 지표 fixture의 변경 전후 대조; 새 공격/모델 요청0  
Timestamp:2026-11-28T23:03Z source edit,23:07:29Z Manager 후행 관측  
Component: Wazuh4.14.7 Manager·표준 Host8878·한국어 dictionary/interpreter  
Expected: 지표/우선순위와 실행·침해·승인 구분  
Actual:100104/13·조건 유지·중립 설명/no MITRE, 한국어 단정/즉시 격리 제거  
Result: PASS — 위 소스/배포·합성 native/로컬 회귀·실제 사전 조회만  
PCAP: 신규 없음  
Rule:100104만 의미 변경;100103/100120/100121 등 보존  
Incident: 새 확정/운영 조치/승인0  
ATT&CK:100104의 포괄 T1071/T1059.004 제거. 실제 행위 매핑 NOT VERIFIED  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit 없음

[실행 기록](../../docs/04-deployment/C2_INDICATOR_CLASSIFICATION_EXECUTION_2026-11-29.md)의 범위를 따른다. 모든 native 입력은 SYNTHETIC이며 실제 측정한 것은 고정 binary의 sandbox 동작이다. fixture 시각/주소는 실제 공격 관측이 아니다. transcript는 stdout 뒤에 stderr를 연결한 bytes다. 변경 전 Unit test OK와 의미 FAIL은 함께 보존한다.

[배포 요약](deployment-and-native-summary.json)은 기존 container ID/image/port/network·key/설정 보존·daemon10/Agent001002와 소유 재시작을 확인한다. client.keys inode 변경은 별도다. XML snapshot3329B/b00f와 b911의 이전 WAZUH012는 서로 다른 시점이다.

[124개 소프트웨어](software-checks.json)는 로컬 합성 범위다. [실제 사전 조회](runtime-localization-dictionary.json)는 모델 출력이 아니다. [기존 POST403](retired-route-boundary.json)은 유지했으며 실제 HTTP 해석 성공을 주장하지 않는다. 앞선116개와 합산하지 않는다. 선택 lint의 문자열 괄호2건과 문서 패치 첫 대상 문단 불일치는 무관한 제품/원장 변경 없이 보완했다.

실제 C2/셸/유출·전체 탐지/튜닝·새 Agent/Indexer 전송·AI V2 native·Release는 미인수다. private env/key bytes/실제 원문은 공개하지 않았다. 이전 FAIL과 정식10 PASS/4 BLOCKED를 유지한다. IMPLEMENTATION IN PROGRESS.
