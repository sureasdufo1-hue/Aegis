# EV-CORR-002

Requirement:UA 표식과 독립 공격 단계 구분
Design:USER_AGENT_OBSERVATION_BOUNDARY_2026-12-01
Implementation Phase:기존 분류·규칙·정적 검사 수정
Test:126PASS/선택3규칙 native-T/-r/원 PCAP 비교
Scenario:EV-INTEL-044의 인공 UA/URI HEAD 재생, 새 트래픽0
Timestamp:2026-12-01 KST
Component:Suricata8.0.6/CorrelationEngine/console8878
Expected:표식 보존·근거 없는 다단계 승격 방지
Actual:UA/SQL 같은flow/tuple/time, 전후 후보있음→없음, 창의경보2개보존
Result:PASS — 선택 범위, 운영 규칙 미배포
PCAP:SHA5a7ff98399e0f62cd481182d5faff7d75611806f5c46b1f3644b771d3385e0d9
Rule:9000010/11r3정정, 9010001r3유지/경고보존
Incident:새 접수·침해 판정·조치0
ATT&CK:UA만의T1595자동귀속제거
Git Commit:기반d32ff17; 최종 실제 이력 참조

첫 native-T FAIL·중간 정적1FAIL·기존 lint/웹 경고를 보존한다. 전후 비교는 새 재생 EVE를 동일 입력으로 적용한 결과이며 과거 운영 오탐 발생의 증거가 아니다.
