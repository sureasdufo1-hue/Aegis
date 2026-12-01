# EV-AI-004 — 한국어 AI 조사 브리핑·기각 검토·보고서 연결

## Phase Result

Phase: 선택 사건·관련 후보·검토 지식을 사용하는 한국어 조사 브리핑.
Status: PASS

Scope: 최종 v4 새 웹1건의 최소 근거·출처 정합성과 생성·인용 표시·검토/보고서 흐름만 PASS. 앞선3회 FAIL은 보존. 전체 AI/Release는 미인수. IMPLEMENTATION IN PROGRESS.

### Completed

새 웹 사건을 포함한 등록 사건 범위에 기존 공통 카드와 관련 사건·검토 지식을 연결했다. 한국어 관측 요약·관련 비교/증거 확인 질문·이유·근거·미확인을 역할별로 생성하고, 기존 journal 보호를 재사용한 채택/기각·사유·별도 수정 의견을 같은 사건 보고서에 표시한다. 실제 새 웹 사례의 v2 기각과 v4 채택/수정 흐름을 확인했다. 기존 판정·주체는 모델 입력과 분리하고 코드 기준으로 보존한다.

### Runtime Values

승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192 유지. 실제 수동 요청4회: v1 E1 누락·v2 과거 사실 전이·v3 잘못된 판정 귀속 FAIL을 보존하고 v4 HTTP200/done-stop/303토큰/native105.185초의 한정 PASS를 확인했다. 추가 다운로드/자동 retry/자동 조치0. VMware4VM/3zone·모니터 무L3와 모든 고정 IDS/SIEM 버전 유지. 앞선3개 소유 서버는 종료됐고 publication 시 최종 preview127.0.0.1:8876/PID35500·소유 모델 PID500의 CLI 수명은 실행 중이다. 최종 종료 PASS는 아니다.

### Tests

최종 engine/service/API3파일59PASS. 최초259PASS/2FAIL/1SKIP→보완88PASS/1SKIP, v2 영향42PASS, v3 최초41PASS/5FAIL→Unicode SID 경계 수정 후 engine24PASS는 별도 이력이며 중복 합산하지 않는다. 실제 native4회·v2 REJECT·v4 ACCEPT/사유/별도 수정 의견·동일 보고서·원 모델/원 사건/판정 보존을 확인했다. 형식 검사와 실제 의미 검토를 분리했고 v4 한 사례의 최소 근거 정합성만 인수했다.

### Evidence

[실행 기록](../../docs/04-deployment/AI_INVESTIGATION_BRIEFING_EXECUTION_2026-11-26.md), [계약](../../docs/ai/INVESTIGATION_BRIEFING_CONTRACT_2026-11-26.md), [최종 관측](selected-observations-02.json), [최종 원 초안·별도 검토](briefing-v4-and-review.json), [실제 채택 화면](briefing-accepted.png), [첫3회 실패 원문](failed-runs.json), [artifact manifest](artifact-manifest.json). 초기 selected-observations.json·briefing-and-review.json·briefing-rejected.png는 v2 이력이다. private 요청/decoded 응답·시작 full pins·실패/의미 검토·JUnit·소스 사본·검토 후 journal 사본을 연결한다. live 로그/journal은 해시 목록에 넣지 않는다.

Evidence ID: EV-AI-004. Requirement: 사용자 AI 조사 브리핑·기존 검토/보고서 연결·실측 기준. Design: 위 기능 계약과 승인 ADR-019. Implementation Phase: AI for Security 조사 작업대. Test: 영향 묶음·실제 모델4회·Chromium 기각/채택 검토·같은 보고서. Scenario: web-sql-20261126-01(HISTORICAL_MEASURED). Timestamp: 최종 selected-observations-02의 실제 UTC. Component: native Python/Ollama/FastAPI/vanilla UI. Expected: 선택 관측·관련 비교·참고 지식을 구분하고 기존 판정·모델 원문·검토 의견을 별도 보존. Actual: v4 최소 근거 정합성 및 채택/별도 수정 의견/보고서·원 사건 불변 확인. Result: PASS(이 한정 범위). PCAP: 기존 보존 실측만 사용/새 캡처0. Rule: 변경0. Incident: 위 사례. ATT&CK: 새 매핑0. Git Commit: 아래 기존 HEAD.

### Issues

형식·인용 ID의 존재는 문장이 실제로 뒷받침된다는 증거가 아니다. 최종 탐지 문구는 경보 라벨 한정으로 해석하며 실제 공격·SQL 실행으로 인수하지 않는다. 질문 사유의 구체성·무시간대 표현·모델 전반의 품질은 보완 대상이다. 검토자 표시는 Codex 위임의 LOCAL_SELF_REPORTED이며 인증된 사람의 승인이 아니다. v2 기각과 v4 채택 모두 원문을 수정하지 않고 의견을 따로 보존했다. 화면 요소 캡처의 맨 오른쪽 badge 일부는 경계에서 잘리지만 원 텍스트/보고서는 보존된다. 이전 AI FAIL·이번 첫3회 FAIL·전체 Release 미인수를 유지한다.

### Changes

브리핑 engine/service/API/화면·review-store의 명시적 등록 사건 scope와 별도 journal·보고서 연결. 기존 원문 저장·모델/지식 publication·VM/망/서비스·정식 gate 변경0.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경 보존.

### Gate

소프트웨어·v4 실제 한 사건의 최소 근거 정합성·생성/기각 및 채택 검토/보고서 PASS. 모델 전반 품질/전체 Release BLOCKED. 기존 정식 gate는 변경하지 않는다.

### Next Phase

검토된 질문을 조사 체크리스트와 기존 개선 후보에 연결한다. 판정은 코드/검토 기록에 유지하고 질문 사유의 구체성·시각 표시를 제품 관점에서 보완한다.
