# 근거 기반 인텔리전스 카드 전달 결과

Date: 2026-11-26 KST. [전달 계획](SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26.md)의 묶음A를 구현했다. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: 기존 보존 실측 사건2건의 인텔리전스 카드·사례 API·보고서·조사 화면 연결.
Status: PASS

인수 범위는 소스/로컬 회귀와 실제 보존 자료를 읽은 로컬 HTTP·headless 화면이다. 신규 탐지·현재 수집·실모델·운영 재배포 인수가 아니다.

### Completed

- 기존 사례 resolver가 원천을 재검증한 뒤 `dashboard/case_intelligence.py`에서 사실·가설·미확인·다음 읽기 전용 조사·기존 검토 판정·미적용 피드백 제안을 만든다. 기존 근거 ID만 참조하며 두 사례 외에는 필드를 추가하지 않는다.
- `dashboard/app.py`의 기존 case/detail 및 incident report 경로에 같은 카드와 Markdown을 연결했다. 화면은 같은 필드를 textContent로 표시하고 범위·판정 일치·근거 참조·모델 미실행·제안 미적용을 확인한다.
- 누락된 분석가/판정 근거는 null로 보존하며 화면은 “기록 없음”, Markdown은 NOT VERIFIED로 표시한다. 기존14단계 조사와4사례/선택 경보6건은 유지한다. 이 수치를 현재 또는 전체 관측의 분모로 사용하지 않는다.

### Runtime Values

| 보존 사건 | 기존 트래픽 판정 | 기존 분류 판정 | 분석가 기록 | 관측 사실 항목 |
|---|---|---|---|---:|
| `web-sql-20261125` | BENIGN | null | Codex 증거 기반 분석 | 8 |
| `diagnostic-20261124` | BENIGN | FALSE_POSITIVE | null | 13 |

웹은 승인된 무해 표식 시험의 보존 판정이며 SQL 실행·침해 성공을 확인한 것이 아니다. EVE의66B ACK/payload0 첨부와 전체 HTTP 요청을 구분한다. 정상 ICMP 트래픽과 당시 Wazuh의 recon/T1046 분류 오류도 별도 판정으로 유지한다. 이 카드에서 현재 규칙·튜닝 개선 효과를 새로 인수하지 않는다.

두 카드의 scope는 `RETAINED_CASE_INTELLIGENCE_ONLY`, origin은 `HISTORICAL_MEASURED`, generator는 `REVIEWED_CASE_PROJECTION`, `model_executed=false`다. 피드백은 `PROPOSAL_ONLY`, `applied=false`이며 채택/기각의 영속 기록이나 사람이 승인한 결과가 아니다.

### Tests

관련 pytest9파일의 묶음160개가 통과했다(16.04초, 기존 Starlette/httpx deprecation 경고1개). 합성 fixture는 소프트웨어 검사에 한정한다. 새 backend/API/UI 관련 Ruff 및 JS 구문 검사는 통과했고 기존 app.py lint 진단을 전체 lint PASS로 바꾸지 않았다.

실제 보존 입력을 사용한 HTTP6요청에서200/no-store, 두 사건의 case/report intelligence·Markdown 동일성, 기존 근거 ID 결속과 타 사례 필드 미추가를 확인했다. 이어 별도 headless 브라우저에서 두 사건을 선택해 카드의 실제 표시와 snapshot/PNG를 확보했다. console 오류는 favicon404 한 건이며 기능 JS 오류는 관측되지 않았다.

초기 시험의 Markdown escaping·fixture UNRESOLVED 기대값 오류는 시험만 수정하고 이력을 보존했다. 브라우저의 중복 selector·인자 인용 오류도 표시 실패나 앱 결함의 증거로 사용하지 않았다. 수정 뒤 관련 경로만 확인했고 새 검증 실행기를 만들지 않았다.

### Evidence

[EV-UI-006](../../evidence/EV-UI-006/metadata.md), [선택 관측](../../evidence/EV-UI-006/selected-observations.json), [artifact manifest](../../evidence/EV-UI-006/artifact-manifest.json), [웹 화면](../../evidence/EV-UI-006/web-intelligence.png), [ICMP 화면](../../evidence/EV-UI-006/diagnostic-intelligence.png).

private 원문은 `runtime/intelligence-cards-2026-11-26/` 및 `runtime/console-case-intelligence-2026-11-26/`다. 관련 JUnit·실제 HTTP 응답·원본 사본·소스 snapshot을 연결하며 새 native IDS 증거로 재명명하지 않는다.

### Issues

실제 AI provider·모델 권위, native Wazuh GUI·전체 원문 저장/ADR018, 서비스 전환과 전체 SIEM/ANALYSIS/TUNE/E2E/Release는 BLOCKED다. 카드의 가설은 조사 제안이며 새 판정·공식 ATT&CK 매핑이 아니다.

### Changes

기존 앱의 카드 생성·API·보고서·화면과 관련 시험/문서만 변경했다. VMware·고정 버전·주소·서비스·방화벽·원장은 유지했다. 새 트래픽·SSH·모델·외부 TI·조치 호출0건이다. 소유한 headless 세션과 loopback 미리보기를 종료했고 실제 OS LISTEN 조회에서 해당49606포트0건을 확인했다.

### Git

Branch: main. 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경과 과거 증거를 보존했다.

### Gate

Gate: 묶음A 로컬 소스·보존 입력 표시 기능.
Result: PASS

정식 runtime 원장9개 최소 PASS/5개 BLOCKED와 전체 Release BLOCKED는 변경하지 않는다.

### Next Phase

묶음B는 기존 orchestrator의 분석 전용 경로에서 카드의 허용된 사실·참조만 입력으로 전달하고, 가짜 flow/포트/침해·고신뢰 기본값과 자동 조치 연결을 제거한다. 검토 지식의 출처·hash·접근/유효성 및 민감정보·비신뢰 지시 경계를 같은 경로에 보완한다. 묶음을 완성한 뒤 기존 관련 검사를 한 번 수행한다. 실제 모델 설치·pull·추론은 모델 권위 결정과 해당 선행 조건을 충족한 뒤에 진행한다.
