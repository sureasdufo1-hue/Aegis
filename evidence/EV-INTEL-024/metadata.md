# EV-INTEL-024 — AI 실패와 독립된 수동 조사 안내·기록

Evidence ID: EV-INTEL-024  
Requirement: 기존 조사·인텔리전스의 사용 흐름, AGENTS§9/17/19/28  
Design: docs/03-design/MANUAL_OBSERVATION_GUIDE_2026-11-29.md  
Implementation Phase: auth 고정 next_questions→기존 업무 입력/저장/보고서 연결  
Test:104 합성 영향 검사·JS 구문·실제 CUA 저장/재열기/다운로드·API/journal/hash 대조  
Scenario: 기존 auth 업무2e236805-04ad-450c-94fb-2759323cb68b, 신규 수집/공격/모델 요청0  
Timestamp:2026-11-28T22:54:31.057988Z 업무 저장,22:57:43Z 후행 파일 대조  
Component: 표준127.0.0.1:8878 host console와 기존 WorkStore/보존 auth 인텔리전스  
Expected: AI OFF/FAILED에서도 원천을 확정하지 않고 고정 안내와 분석가 기록을 보존  
Actual: 개정1→2/WAITING, 기존15records prefix 보존·16번째 기록,11290B 동일 다운로드  
Result: PASS — 수동 UI/저장/보고서와104개 영향 검사 범위만  
PCAP: 새 수집 없음  
Rule: 원 auth5760 맥락 유지; 이 묶음에서 규칙 변경0  
Incident: NOT_VERIFIED·accepted=false·UNRESOLVED·조치/승인0 유지  
ATT&CK: 새 매핑 없음; NOT VERIFIED  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 stage/commit/push 없음

[실행 기록](../../docs/04-deployment/MANUAL_OBSERVATION_GUIDE_EXECUTION_2026-11-29.md)의 범위를 따른다. [기록된 조사](recorded-investigation-change.json)는 Codex의 로컬 자기기재 기록이며 인증된 사람·원천 승인·AI ACCEPT·침해 판정이 아니다. H1 수집 시각과 O1 Manager 시각을 구분하고 사건 시점 신원과 현재 자산 영향을 미확인으로 유지했다.

[흐름 요약](manual-flow-summary.json)은 실제 UI 개정2 재열기·기존 API·journal·브라우저 다운로드 bytes/hash 대조다. 원 source context·AI cache7개·private 표준 구성·model lock·정식 원장과 기존 B/C·웹 보고서는 그대로다. auth 보고서는 새 개정 이력을 포함하므로 이전 전체 보고서와 같은 bytes/prefix라고 주장하지 않으며9963B 이전 사본도 private에 보존했다.

AI는 NOT_REQUESTED/model_started=false이고 auth 저장 상태는 OBSERVATION_PREVIOUS_GENERATION_FAILED/briefing_draft=null이다. EV-INTEL-023의 실제3회 FAIL·두 REJECT·저장 전 차단을 고정 안내로 대체하거나 성공 처리하지 않았다. AI ACCEPT를 요구하는 체크리스트/후보 조건은 유지한다.

[104개 검사](software-checks.json)는 합성 fixture 범위다. [두 후행 확인 오류](preserved-check-failures.json)는 기존 Markdown escaping과 API 필드 이름의 확인 기대 오류이며 제품·원 보고서·업무를 고쳐 숨기지 않았다. native 모델·새 경보 전송·원천 인수·자산 영향·전체 Release를 이 결과로 인수하지 않는다. 정식10 PASS/4 BLOCKED와 기존 FAIL을 유지하며 전체 IMPLEMENTATION IN PROGRESS.
