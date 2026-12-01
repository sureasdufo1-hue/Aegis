# EV-AI-003 — 진단 요약의 탐지·분류·검토 주체 구분

## Phase Result

Phase: 진단 한 사례의 근거 문장 선택과 판정 귀속 정합화.
Status: PASS

Scope: source-selected 귀속 표현·실제 모델 출력/원 근거 일치·보존/표시. 자유 요약 정확도·전체 AI/Release 인수 아님.

### Completed

진단 입력에서 모호한 원 판정 사유를 제외하고 원문 SHA·BENIGN/분류FALSE_POSITIVE/FOLLOW_UP_CASE_REVIEW/analystnull로 분리했다. v6은 검토된 세 역할 문장1개를 native enum으로 선택하고 exact postcheck한다. UI/metadata에 자유 생성이 아닌 근거 선택으로 표시한다. 웹 입력은 그대로다.

### Runtime Values

승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192. 실제 진단3요청 중 v5 JSON FAIL·v5.1 언어/귀속 형식 FAIL을 보존하고, v6 HTTP200/done-stop/494토큰/provider191.495초의 한정 PASS를 확인했다. 추가 취득/자동 retry/fallback/조치0. 최종 소유 model PID12348 종료·11434 LISTEN0, 새 역사 초안 preview127.0.0.1:8871/PID1608이다.

### Tests

최종9파일191PASS. 초기162 및 보완 영향 검사/버전 기대값 실패·정정은 별도 이력이며 합산하지 않는다. source·모델 전체 SHA/서버 신원·원 근거 대조·actual API ACCEPT·journal 재조회·Chrome 표시를 확인했다. 원 model/case/analystnull 보존, 새 지식·규칙·조치0이다.

### Evidence

[실행 결과](../../docs/04-deployment/DIAGNOSTIC_AI_ATTRIBUTION_EXECUTION_2026-11-26.md), [계약](../../docs/ai/DIAGNOSTIC_SUMMARY_ATTRIBUTION_V5.md), [선택 관측](selected-observations.json), [artifact manifest](artifact-manifest.json), [실제 화면](diagnostic-source-selection.png). 3개 private 실행 폴더의 원 요청/응답·실패·full SHA·source snapshot/JUnit·불변 journal 사본을 연결한다.

Evidence ID: EV-AI-003. Requirement: 사용자 진단 요약 주체 정합화·재검증·이전 FAIL/고정 기준 유지, AGENTS §§9/16–20/25/28. Design: 승인 ADR-019 및 진단 전용 근거 선택 계약. Implementation Phase: 기존 AI 경로의 진단 귀속 표현. Test: 위 회귀·native/근거/API/journal/표시. Scenario: diagnostic-20261124(HISTORICAL_MEASURED). Timestamp: 선택 관측의 실제 UTC. Component: 기존 Ollama/native Python/FastAPI/vanilla UI. Expected: 유효한 Suricata 진단과 잘못된 Wazuh 정찰 분류를 구분하고 오탐 판단의 주체를 후속 사례 검토로 명시. Actual: 원 근거와 일치하는 source-selected3절. Result: PASS(위 한정 범위). PCAP: 기존 보존 실측, 새 캡처0. Rule: 변경0. Incident: 위 사례. ATT&CK: 새 매핑0. Git Commit: 아래 기존 HEAD.

### Issues

v4/v5/v5.1 FAIL은 원문 그대로다. 한 후보 선택을 모델 자유 생성·전체 AI 정확도 인수로 사용하지 않는다. 사람 분석가 신원·전체 ACL·상시 AI·전체 Release는 BLOCKED다.

### Changes

진단 전용 계약/orchestrator·관련 fixture·투명한 UI 표기를 보완했다. 기존 증거·지식·승인 pin·VMware·고정 버전·원장9/5는 유지했다. raw 출력을 사후 수리해 성공으로 만들지 않았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD).

### Gate

진단의 근거 선택·귀속 표현/보존만 PASS. 이전 FAIL·전체 AI/Release BLOCKED·정식 runtime9/5 유지.

### Next Phase

이 검토 교훈을 조사 플레이북 개선 후보로 연결한다. 자유 생성·새 모델·자동 조치를 임의 활성화하지 않는다.
