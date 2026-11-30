# 인증·웹 후속 조사 안내 실행 기록

Status: PASS — 변경 소프트웨어 시험과 기존 보존 업무의 실제 loopback 화면·저장·보고서 범위. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.

기존 일반 source-review 안내에 머물던 인증·웹 업무를 고정 원천 metadata에 맞는 조사 질문과 향후 재시험 기준으로 연결했다. 보존 metadata를 재인증하지 않고 reader UNAVAILABLE·원천 NOT_VERIFIED를 유지한다. [계약](../03-design/HOST_OBSERVATION_FOLLOWUP_2026-12-01.md).

## 확인 결과

- 합성 단위/ASGI/renderer/shell/Canary/auth-work 회귀 묶음 최종 104 PASS / 0 FAIL / 0 SKIP, deprecation warning1. 최초 21 FAIL/83 PASS는 Markdown이 정상 escape한 FALSE_POSITIVE의 assertion 오류였으며 tests01 XML을 보존했다. tests02만 최종 분모로 사용한다. 소유 Python 두 파일 Ruff와 whitespace 검사 통과.
- 표준 실행기·동일8878 loopback/journal·model/ELK 비활성 설정으로 재실행했다. 새 VM/SSH/트래픽·ELK/모델 기동·규칙/방화벽/버전 변경은 없다.
- 실제 GET200: 인증5개/웹4개 안내, 각각 향후 기준2개, source UNAVAILABLE·actions_created0·재시험 결과 없음. 인증 업무 0f4a0574-d2e1-4e45-aefd-a2b9cdf0e93b의 auth-frequency를 화면에서 입력하고 사유와 함께 개정4/WAITING으로 저장했다. 저장 후 잘못된 #work-root selector 조회가 timeout했으나 재클릭하지 않고 화면의 개정4·성공 안내로 저장을 확인했다.
- journal66→67개, 기존66개 레코드 동일. 새 개정의 원천 context와 비교 타임라인3개 전체가 직전과 동일하며 원 판정/조치/승인 요청은 바뀌지 않았다. 웹 업무74bc4818-dd48-486b-b0c7-93591019f660은 개정2 유지, 화면에 맞춤4단계 표시.
- 실제 버튼으로 인증20643bytes·웹14797bytes Markdown을 내려받아 새 안내 포함과 SHA를 확인했다. 읽기 직후0개를 반환한 UI count는 비동기 로딩 전 관측이며 완료 DOM의 웹4단계로 정정한다. 원문 로그·계정·전체 업무 journal·보고서는 private runtime에 보존하고 Git에는 해시/요약만 둔다.

## 한계와 다음 작업

새 실측 경보·AI 생성·인증 임계값·SQL 실행·서비스 침해·탐지 튜닝 결과는 이번에 검증하지 않았다. 현재 수집 연결도 UNAVAILABLE다. 향후 기준을 실행 결과나 PASS로 승격하지 않는다. 기존 FAIL과 정식 Core/릴리스 게이트를 유지한다. 다음은 남은 실제 조사 답변의 근거를 기존 플레이북 후보 흐름에 연결하는 작업이며 신규 검증 체계나 원문 저장 인수로 범위를 돌리지 않는다.

Evidence: [EV-INTEL-040](../../evidence/EV-INTEL-040/metadata.md). Git: main, 기반 e196a09, 추가 커밋 이력 참조.
