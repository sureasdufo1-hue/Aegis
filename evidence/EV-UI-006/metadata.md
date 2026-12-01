# EV-UI-006 — 보존 실측2사건의 근거 기반 인텔리전스 카드

## Phase Result

Phase: 보안 인텔리전스 전달 계획 묶음A.
Status: PASS

Scope: 소스/로컬 회귀·실제 보존 자료의 로컬 HTTP·독립 headless 화면 표시만.

### Completed

같은 사례 API·조사 화면·보고서에 관측 사실/가설/미확인/다음 조사/기존 판정/미적용 피드백을 연결했다. 모델 미실행·역사 사례 한정을 명시하고 원천 판정과 근거 ID를 보존했다. 다른 사례에는 카드 필드를 추가하지 않는다.

### Runtime Values

`web-sql-20261125`: 사실8항목, BENIGN, classification_verdict=null, 기존 분석가 기록 유지. `diagnostic-20261124`: 사실13항목, BENIGN 트래픽, FALSE_POSITIVE 분류, analyst=null 유지. 두 카드 모두 model_executed=false·feedback.applied=false. 기존4사례/선택 경보6건과14단계 조사는 유지한다.

### Tests

관련160개 로컬 회귀 PASS. 실제 HTTP6요청의 상태/캐시/사례·근거·Markdown 동일성과 두 실제 브라우저 카드를 확인했다. fixture는 합성 소프트웨어 시험이며 실제 탐지와 구분한다. 브라우저 오류는 favicon404 한 건이며 기능 JS 오류는 관측되지 않았다. 소유 preview 종료 후 실제 OS LISTEN 조회49606포트0건.

### Evidence

[실행 결과](../../docs/04-deployment/INTELLIGENCE_CARDS_EXECUTION_2026-11-26.md), [선택 관측](selected-observations.json), [manifest](artifact-manifest.json), [웹 PNG](web-intelligence.png)·[snapshot](web-intelligence.yml), [ICMP PNG](diagnostic-intelligence.png)·[snapshot](diagnostic-intelligence.yml). 실제 HTTP/JUnit와 변경 소스 snapshot은 manifest에 길이·SHA-256을 기록했다. manifest는 전체 runtime gate 인수가 아니다.

Evidence ID: EV-UI-006. Requirement: AGENTS.md §§9/16–19/23/27 및 실측 전용 관제 요구. Design: SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26 묶음A, ADR-013/015/016/017 유지. Implementation Phase: Core 조사 표시. Test: 관련 pytest9파일·실제 보존 입력 로컬 HTTP6요청·headless2카드. Scenario: 위2사건. Timestamp: HTTP2026-11-26T01:43:09.866214Z·브라우저01:46–01:47Z·원천 발생 시각은 별도 보존. Component: FastAPI·case resolver·Markdown·vanilla console. Expected: 사실과 제안을 나누고 근거/기존 판정·출처 보존. Actual: 위2사건의 같은 카드/보고서와 화면. Result: PASS(위 범위). PCAP: 기존 EV-PCAP-005와 진단 사례의 보존 hash. Rule: 보존 Suricata9010001r3/9000020r2, 운영 규칙 변경0. Incident: 위 case IDs. ATT&CK: 기존 원천 라벨만 보존, 새 공식 매핑 없음. Git Commit: 아래 SHA.

### Issues

실모델·현재 수집·운영 재배포·native Wazuh GUI·전체 원문 저장·전체 튜닝/E2E/Release는 BLOCKED다. 피드백 채택/기각 저장·규칙 적용을 구현했다고 주장하지 않는다.

### Changes

기존 Core 카드/API/보고서/화면과 관련 시험/문서만 변경. VMware·고정 버전·서비스·주소·원장 유지. 새 검증 runner·VM·모델·외부 TI·자동 차단 추가0.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD).

### Gate

Gate: 묶음A 로컬 소스·보존 실측 입력 표시 기능.
Result: PASS

정식 원장9개 최소 PASS/5개 BLOCKED·전체 Release BLOCKED 유지.

### Next Phase

기존 AI 경로의 분석 전용 입력·출력/지식·권한 경계를 보완하는 묶음B. 실제 모델 활성화는 별도 조건을 따른다.
