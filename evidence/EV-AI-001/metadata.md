# EV-AI-001 — 고정 실제 모델 연동과 의미 오류의 분리

## Phase Result

Phase: ADR-019 C안·실측 보존2사례의 실제 모델 생성.
Status: BLOCKED

### Completed

승인 runtime/모델의 실제 전체 SHA·소유 서버/cache·native 생성2건과 별도 API 초안 보존을 확인했다. 두 초안 의미 품질은 FAIL로 판정했고 원 사건 판정은 보존했다. 이후 두 사례의 미승인 ATT&CK를 새 응답·캐시에서 거절하는 코드를 구현했다.

### Runtime Values

Ollama0.33.3/Qwen2.5 7B-Instruct Q4_K_M/context8,192. Native03 PID13208, 웹508/진단459출력 토큰, provider 관측171.043/174.463초. 종료 후11434 LISTEN0·소유 PID0, 기존 모델 manifest 유지. 원장9/5 유지.

### Tests

구현 묶음452개와 실제 결함 뒤 영향28·1·29·85·41·20개 로컬 검사. 중복 합산 금지. 실제02 웹180초 timeout FAIL을 보존했다. 실제03 신원·완성 응답·별도 초안 전달은 PASS이나 의미는 FAIL이다. 사후 guard의 native 재실행은 BLOCKED다. 최종 관련 Ruff 한정 PASS, app 기존11진단 동일.

### Evidence

[실행 결과](../../docs/04-deployment/LOCAL_MODEL_INTEGRATION_EXECUTION_2026-11-26.md), [선택 관측](selected-observations.json), [artifact manifest](artifact-manifest.json). 원본 native 응답·로그·소스 시점·JUnit은 ignored private runtime에 보존하며 Git에 raw 자료를 넣지 않는다.

Evidence ID: EV-AI-001. Requirement: 사용자 고정 버전/실제 모델 연동/추가 웹1·진단1 승인, AGENTS §§9/16–20/25/28. Design: ADR-019 및 인텔리전스 전달 계획 C. Implementation Phase: 분석 전용 실제 모델 연동. Test: 위 로컬 회귀·전체 파일 SHA·native API·실측 근거 의미 대조. Scenario: web-sql-20261125 / diagnostic-20261124, HISTORICAL_MEASURED. Timestamp: 선택 관측의 UTC. Component: native Ollama/AIOrchestrator/FastAPI. Expected: 승인 단일 모델 신원과 근거에 부합하는 초안, 기존 판정 보존/행동0. Actual: 생성 확인, 웹 FP/T1190·진단 안전성/판정 귀속/T1046 오류. Result: BLOCKED(전체), FAIL(의미). PCAP: 기존 보존 실측, 새 캡처 없음. Rule: 변경0. Incident: 위2사례. ATT&CK: 새 공식 행위 매핑 없음. Git Commit: 아래 기존 HEAD.

### Issues

생성 성공과 분석 적합성을 구분한다. 두 초안은 Codex 의미 검토에서 채택하지 않았고 사람의 채택/승인·지식 승격은0이다. 현 최종 소스의 실제 모델 품질·상시 UI 배포·전체 Release는 미인수다.

### Changes

승인 lock·activation·provider/사례 API 및 좁은 출력 거절/캐시 보완. 전 사본·실패 기록을 보존했다. 소유 서버만 종료했고 cache를 보존했다. VMware·고정 IDS/SIEM·원장·서비스 변경 없음.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD).

### Gate

Gate: 실제 AI 기능 전체 인수. Result: BLOCKED. 신원·생성/초안 전달만 PASS, 의미 FAIL. 정식 runtime gate9/5 유지.

### Next Phase

기존 provider에서 관측/판정 귀속·미확인·한국어 초안과 분석가 검토 동선을 좁히고 해당 사례만 후속 확인한다. 추가 모델 호출·다른 모델 채택으로 범위를 넓히지 않는다.
