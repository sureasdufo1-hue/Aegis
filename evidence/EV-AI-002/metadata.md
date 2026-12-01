# EV-AI-002 — 한국어 초안·로컬 검토의 실측과 판정 분리

## Phase Result

Phase: 보존 웹·진단 초안의 한국어/근거 제한과 분리된 분석가 검토.
Status: BLOCKED

### Completed

`reviewed-ko-v4` source 문장 선택·한국어 요약·출력 금지 경계와 채택/기각/수정 의견 journal/UI를 구현했다. 고정 실제 모델2사례의 응답과 Chrome 검토 저장을 확인했다. 웹 원 요약은 한정 수용했고 진단 원 요약은 의미 명료성 FAIL로 기각했다.

### Runtime Values

Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192. 웹433/진단404생성 토큰, provider181.521/176.197초. model PID19784 종료·11434 LISTEN0. 보존 초안 local preview127.0.0.1:8870/PID32240, 상시 모델 아님. 추가 download/자동 retry/fallback/조치0.

### Tests

310회귀 PASS/1미실행(Windows symlink 권한), 후속 API15 PASS(중복). 최종 관련 Ruff 한정 PASS/app기존11진단 동일. Native2건의 고정 신원·생성·한국어/문장선택·미승인 결론 제한을 대조했다. 웹 ACCEPT·진단 REJECT와 수정 요약의 실제 HTTP200·화면·별도 journal 재조회를 확인했다. 원 model/case·14단계·보고서 동일, 조치·지식 승격0이다.

### Evidence

[실행 결과](../../docs/04-deployment/KOREAN_AI_DRAFT_REVIEW_EXECUTION_2026-11-26.md), [검토 계약](../../docs/ai/CASE_AI_REVIEW_CONTRACT.md), [선택 관측](selected-observations.json), [artifact manifest](artifact-manifest.json), [웹](web-review.png)·[진단](diagnostic-review.png)·[390px](diagnostic-mobile.png). raw 응답·로그·원 사례·journal 사본·소스 시점/JUnit은 ignored private runtime에 있다.

Evidence ID: EV-AI-002. Requirement: 사용자 한국어/오판 수정·분석가 검토·묶음 후2사례 재검증, AGENTS §§9/16–20/25/28. Design: 승인 ADR-019·CASE_AI_REVIEW_CONTRACT, 기존 VMware/고정 버전 유지. Implementation Phase: 기존 AI 연결의 근거/검토 보완. Test: 위 관련 회귀·full SHA/native API·근거 의미 대조·Chrome/API/journal. Scenario: web-sql-20261125, diagnostic-20261124(HISTORICAL_MEASURED). Timestamp: 실제 UTC는 선택 관측. Component: 기존 FastAPI/vanilla UI/native Ollama/제한된 local journal. Expected: 근거·주체·미확인 보존, 한국어/분리된 검토, 오판을 PASS로 승격하지 않음. Actual: 웹 한정PASS·진단 원 요약FAIL/기각·수정 의견 분리. Result: BLOCKED(전체 AI 품질). PCAP: 기존 실제 보존 자료, 새 캡처0. Rule: 변경0. Incident: 위2사례. ATT&CK: 새 공식 매핑0. Git Commit: 아래 기존 HEAD.

### Issues

진단 원 요약 명료성 FAIL, 인증된 인간 분석가/전체 ACL·상시 모델·전체 Release는 BLOCKED다. 검토자는 Codex 위임 근거 대조이며 LOCAL_SELF_REPORTED이고 기존 원 사건 분석가 귀속을 바꾸지 않았다.

### Changes

변경 전 사본13개, 출력 계약·provider/orchestrator·case API·UI/검토 journal 보완. 기존 원문·실측 지식·승인 pin·VMware·IDS/SIEM·원장 변경0. raw AI 문장을 지우거나 교체해 성공으로 만들지 않았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD).

### Gate

구현·실제 생성/한국어/제한·웹 의미·로컬 검토 경로는 각각 기록된 한정 PASS. 진단 원 요약 FAIL. 전체 AI 기능/Release BLOCKED·정식 원장9/5 유지.

### Next Phase

진단 요약의 명확한 판정 귀속 보완과 검토 교훈의 플레이북 환류를 기존 코드에서 진행한다. 새 모델·검증 프레임워크·자동 조치로 범위를 넓히지 않는다.
