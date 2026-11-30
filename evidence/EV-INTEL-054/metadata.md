# EV-INTEL-054

Requirement: 관련 원관측의 선택 개정을 기존 조사 타임라인에 보존하고 보고서·AI 입력 준비로 연결한다.

Design: [보존 비교 관측 AI 입력](../../docs/03-design/RETAINED_OBSERVATION_COMPARISON_AI_INPUT_2026-12-01.md)

Implementation Phase: 원관측 명시 등록 → 선택 개정 저장 → 인텔리전스/T1 → 보고서·전송용 입력 준비

Test: 관련185 PASS/기존 경고1건; Ruff/JS구문; 실제 HEAD1건·Manager/ES 해시·기존 API 저장·CUA 표시/다운로드·실제 형식의 준비 JSON.

Scenario: 승인 Lab의 제어된 UA+SQL 문자열 HEAD, SID9000011/r3와9010001/r4. 실제 scanner/SQL 실행 증명 아님.

Timestamp: 원천 `2026-11-30T22:00:00.848906000Z`, KST 실행일2026-12-01.

Component: 기존 Suricata/Wazuh/ELK8.19.20·WorkStore/타임라인·관측 인텔리전스/보고서·AI 준비 함수. 모델 미기동.

Expected: 선택 개정/원천 SHA 유지, T1 별도 근거, 분석가 자유 메모/결론 미전달, source/침해/AI/조치 승인 분리.

Actual: 기존77 records 유지·신규3기록. SQL업무 개정2와 UA선택 개정1 보존, API/화면/보고서/T1 전송용 JSON 확인. 다운로드18,869B가 현재 API와 동일. source NOT_VERIFIED·침해 UNRESOLVED 유지.

Result: PASS — 저장·표시·보고서 다운로드·모델 입력 준비만. 실제 모델 답변/검토/전체 E2E/릴리스 PASS 아님.

PCAP: 신규 수집 없음. PCAP/가시성 gate 신규 통과로 계산하지 않음.

Rule: 기존9000011 rev3 / 9010001 rev4, 변경 없음.

Incident: 조사 업무2건을 명시 등록했으며 침해 판정/조치 승인 없음.

ATT&CK: 신규 매핑 없음.

Git Commit: 이 근거를 포함한 commit 이력 참조. 실행 파일/비공개 근거 SHA는 artifacts.json.

초기3 FAIL과 이전 FAIL 보존. [실행·제한·종료](../../docs/04-deployment/RETAINED_OBSERVATION_COMPARISON_EXECUTION_2026-12-01.md) / [실측 요약](summary.json) / [근거 SHA](artifacts.json). CUA 화면 확인은 반환된 visible text와 실제 다운로드 경로의 관측이며 스크린샷으로 표시하지 않는다.
