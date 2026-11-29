# TRB-021 — 보존 사건의 질문 범위 표식 거절

Date: 2026-11-29 KST. Phase: SOC investigation / dashboard.

## Symptom / Layer

실제 웹 조사 업무 `cf22b265-d06c-4a0c-b1e1-6308073f2005`를 revision10 CLOSED로 저장한 뒤 체크리스트를 열자 화면에 “자료 형식이나 실측 출처의 연결을 확인할 수 없습니다.”가 표시됐다. 질문 답·결론 저장 실패가 아니라 브라우저 응답 검사 계층의 문제였다.

## Observed / Expected

같은 GET `/api/console/investigation-work/{work_id}/questions`는 HTTP200, `basis_scope=REVIEWED_RETAINED_CASE_AI_QUESTIONS`, checklist AVAILABLE/writable=false와 기존 EVIDENCE_RECORDED·UNKNOWN 답을 반환했다. 종료 업무의 답은 읽을 수 있어야 하며 편집은 명시 재개 전까지 차단돼야 한다. 이 표식은 열린 사건에도 사용되므로 원인은 CLOSED 조건 자체가 아니다.

## Root Cause

`dashboard/static/console.js`의 `validateWorkQuestions`는 범위 표식 생략 또는 관측 전용 `RETAINED_OBSERVATION_AI_REVIEW_ONLY`만 허용했다. 서버가 이미 반환하는 사건 전용 표식을 허용하지 않아 이후의 정상 결속 검사 전에 거절했다. 기존 UI fixture에는 사건 표식이 빠져 있어 실제 계약과 차이가 가려졌다.

## Single Change

`subject_type=case`에 한해 정확한 사건 표식을 허용한다. 다른 문자열·null·관측 업무의 사건 표식 차용은 거부한다. AVAILABLE의 measured/CURRENT, case ID·해시·검토·참조 검사와 CLOSED 쓰기 거부는 유지한다. 기존 표식 없는 응답의 호환도 유지한다. 서버·저장 형식·원천·권한·모델은 바꾸지 않는다.

## Re-test / Evidence

기본 fixture를 실제 사건 표식으로 바꾸고 열린/종료 사건 조회·보존 답·편집 차단·잘못된 범위 전이를 좁게 확인한다. 첫 실행26 passed/3 failed는 새 관측 음성 fixture의 native metadata 결손이었다. 오류를 보존하고 실제 관측 구조에 맞게 fixture만 보완했다. 최종 실행과 실제 UI 결과는 [웹 조사 종결 기록](../07-investigation/WEB_CASE_BOUNDED_CLOSURE_2026-11-29.md)·[EV-ANALYSIS-006](../../evidence/EV-ANALYSIS-006/metadata.md)에 기록한다.

## Rollback

변경 전 JS·시험 파일은 private 복구 사본에 보존한다. JS 조건을 원복해도 journal·원천·기존 답을 덮어쓰지 않는다. 원복 시 같은 사건 표식의 화면 거절이 다시 나타날 수 있으나 저장된 종료/미확인 답은 그대로다. 원천·침해·AI/운영 승인·정식 게이트의 변경은 없다.
