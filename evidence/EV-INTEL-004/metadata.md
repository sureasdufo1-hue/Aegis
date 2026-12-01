# EV-INTEL-004 — 자산 AI 신원 재확인·근거 범위 수정

Evidence ID: EV-INTEL-004  
Requirement: 신원 재확인과 근거 오류 수정, 실제 생성·로컬 검토·보고서, 이전 FAIL/승인 기준 유지  
Design: [DESIGN-ISSUE-011](../../docs/02-architecture/DESIGN-ISSUE-011-ASSET-BRIEFING-SOURCE-SCOPE.md), [v7 출력 계약](../../docs/ai/ASSET_BRIEFING_V2_CONTRACT_2026-11-27.md)  
Implementation Phase: 통합 자산 AI 수정  
Test: 구현 묶음 후 영향 회귀와 보존 실측 입력의 실제 모델·브라우저  
Scenario: patch-demo-web 보존 실측 1사례  
Timestamp: 2026-11-27 KST; 개별 JSON의 UTC 관측 시각 참조  
Component: Win32 runtime identity / asset briefing / existing review journal / Markdown report  
Expected: 승인 모델의 요청 전후 신원, 사실·발췌 범위와 질문 역할, 원문 보존·명시적 검토·동일 보고서  
Actual: v9 실제 생성1·내용 검토·LOCAL_SELF_REPORTED ACCEPT1·동일 보고서·소유 모델 종료  
Result: PASS — 이 한 보존 실측 자산의 위 흐름에 한정  
PCAP: 이번 작업에서 생성·수정 없음; PCAP 인수 아님  
Rule: 변경 없음  
Incident: patch-demo-web의 보존 대응 사례; 현재 배포·침해 사건으로 승격하지 않음  
ATT&CK: NOT VERIFIED; 새 mapping 없음  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d 유지

## 범위와 증거 읽기

[실행 기록](../../docs/04-deployment/ASSET_AI_RECHECK_EXECUTION_2026-11-27.md)에 Phase Result·실측값·시험·문제·변경·gate·후속 작업을 기록한다. 초기320 PASS/1 SKIP, v7 영향170 PASS, 질문 입력만 보정한 v8 영향80 PASS, 기술 식별자의 점을 허용한 최종 v9 영향82 PASS는 각 로컬 fixture 회귀 범위이며 중복 합산하지 않는다. 실제 모델 의미 검증과 구분한다. 공용 app 린트23개 기존 진단은 변경 전과 같고 전체 린트 성공으로 표시하지 않는다. [v7 코드/시험](v7-code-validation.json) · [v8 코드/시험](v8-code-validation.json) · [v9 최종 코드/시험](v9-code-validation.json).

v7부터 실측값에서 코드가 정리한 요약·범위 설명·미확인 문장 중 모델 선택과 자유 작성 조사 질문을 구분한다. 최종 v9도 같은 출력 계약이다. 선택지 SHA·선택 ID·원 native를 남기고 화면/보고서에도 이 작성 방식을 명시한다. 자유 생성 요약의 품질 보증이나 전체 모델 인수가 아니다.

## 이전 실패 보존

[이전 EV-INTEL-003](../EV-INTEL-003/metadata.md)의 FAIL·manifest30항목은 변경하지 않는다. v2–v8의 원 신원·native·독립 의미 검토·브라우저 결과는 각각 별도 파일이다. v2/v3/v4는 HTTP503이고 v5/v6/v7/v8은 HTTP200이지만 내용 FAIL이다. HTTP200·신원 PASS가 내용 PASS를 뜻하지 않는다. v8은 질문 역할이 통과했지만 버전 표기를 바꾼 literal FAIL이며 이 원문도 수정하지 않았다.

[v5 실제 검토/보고서](v5-review-report-outcome.json)는 LOCAL_SELF_REPORTED REJECT·별도 수정 의견·원 native 보존과 같은 보고서의 UI/API/다운로드 SHA 일치에만 PASS다. [v6 미검토](v6-not-reviewed-outcome.json)는 내용 FAIL/NOT_REVIEWED를 보존한다. 최종 v9의 PASS로 이를 바꾸지 않는다.

## v9 실제 결과

[독립 의미 검토](v9-semantic-review.json)는 실제 source-selected S1/C2/E2/U3와 정확한 minimist1.2.6/CVE, 기록 연결·현재 관측 시각의 별도 질문에 이 사례 범위 PASS를 기록한다. [전](v9-identity-before.json)209.10ms/[후](v9-identity-after.json)301.96ms 신원 proof는 같고 승인 lock/가중치/runtime에 결속됐다. 실제 CPU 생성 지연은220.40초다.

[실제 브라우저](v9-browser-audit.json)와 [검토/보고서 결과](v9-review-report-outcome.json)는 명시적 생성1회·ACCEPT1회/각HTTP200, 원 native·초안·입력/source hash·원 판정/승인 보존, actions0/approval[]를 기록한다. 검토 주체는 `Codex 위임 검토`/LOCAL_SELF_REPORTED이며 운영자 승인·인증된 사람 신원이 아니다. 수정 요약은 null이다. [같은 보고서](v9-reviewed-report.md)는 UI/API/다운로드4,158B·SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`로 같다. [검토 화면](v9-review-result.png).

[소유 실행 종료](v9-native-lifecycle.json)는 모델 서버26148 종료·listener0·cache 보존·generate1/자동 재시도0/추가 다운로드0을 기록한다. [역사 초안 복원](retained-history.json)과 [모델 없는 미리보기](retained-preview-readiness.json)는 실제 검토 뒤 GET 원 bytes를 보호된 pin으로 복원하며 generation_available=false다. 생성 당시의 runtime identity를 현재 실행 중인 모델로 표시하지 않는다.

[복원 뒤 실제 화면](restore-browser-audit.json)은 같은 초안·ACCEPT·source 사실·작성 방식 표시·보고서 SHA와 생성 불가를 확인했다. 이 확인의 POST는0건이다. 로컬 검토 양식은 계속 쓸 수 있으므로 모든 쓰기가 비활성이라는 뜻은 아니다. [복원 화면](restored-asset-briefing.png).

## 무결성과 제한

공개 native output은 원 response 문자열·종결·token 수와 private 원 파일 SHA를 보존한 projection이며 전체 token context·생산자 DB/state·credential은 공개하지 않는다. 실제 원 bytes·journal·복구 사본은 보호된 로컬 runtime에 보존한다. [기준/이전 FAIL/생산자 파일 보존](final-preservation.json), [최종 구현 파일 SHA](final-implementation-file-pins.json), [공개 artifact manifest](artifact-manifest.json)로 범위를 결속한다. 모델/VMware/고정 버전·원 판정·조치 승인·정식 gate9 PASS/5 BLOCKED는 유지한다. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.
