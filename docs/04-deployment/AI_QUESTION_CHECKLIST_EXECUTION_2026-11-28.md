# AI 조사 질문 체크리스트 실행 기록

Date: 2026-11-28 KST. [전달 계획](SECURITY_INTELLIGENCE_DELIVERY_PLAN_2026-11-26.md)의 검토한 질문→조사 업무 연결을 구현했다. [설계](../03-design/AI_QUESTION_CHECKLIST_2026-11-28.md)·[근거 INTEL013](../../evidence/EV-INTEL-013/metadata.md). 원문 저장 인수·Debian 현재 신원 재검색·신규 검증 실행기는 추가하지 않았다.

## Phase Result

Phase: 검토된 AI 질문→로컬 조사 체크리스트→업무 보고서

Status: **PASS — 아래 구현·한 사례의 로컬 흐름 범위만**

### Completed

- 보존 웹 사건 `web-sql-20261126-01`의 실제 native 브리핑과 최신 로컬 ACCEPT에 결속된 질문2건을 업무 상세에 연결했다. 명시적 조회만 수행하며 새 모델 생성은 없다.
- 미조사·조사 중·근거 기록·미확인, 분석가 답·질문별 기존 브리핑 근거 인용을 별도 저장한다. 기록자·사유·업무 개정·현재 basis를 요구한다.
- 기존 schema1 업무 행은 재작성하지 않고 선택 필드를 새 개정에만 저장한다. 일반 업무 수정 시 답을 유지하며 과거 답은 journal/history API에 남긴다. 보고서는 최신 답과 업무 개정 이력을 포함한다.
- 미검토/기각·원천/입력/검토 변경·종료 업무·오래된 revision/basis·다른 질문/근거 저장을 거부한다. 조회 실패 시 기존 답은 읽기 전용으로 보존한다.
- 질문 저장은 기존 미저장 업무 입력을 보존한다. 늦은 응답을 다른 업무/개정에 적용하거나 실패한 저장을 자동 재시도하지 않는다.

### Runtime Values

- 최종 앱: [조사 업무](http://127.0.0.1:8878/#work), numeric loopback, 소유 PID21608. 보존 source·기존 후보·원본 업무 journal을 사용하는 앱이며 현재 Wazuh 수집이나 상시 모델 readiness의 증거가 아니다.
- 원본 웹 업무: CLOSED / revision4, 기존 2업무·전체7개정 유지. 질문2건 조회 가능, 종료 상태의 질문 저장은 비활성이다. 자동 재개하지 않았다.
- 실제 UI 저장은 `runtime/ai-question-checklist-2026-11-28/verification-state/work.json`의 분리 사본에서만 수행했다. 명시적 재개 revision5→질문 기록 revision6, 질문 상태는 EVIDENCE_RECORDED/UNKNOWN이다.
- 답은 기능 확인용 로컬 메모다. HTTP 메서드/URI 차이·SQL 실행·서비스 침해를 새로 입증하지 않았고 미확인 사유를 유지했다. E1/R1/K1은 원 브리핑의 별칭이며 관련 사건/지식을 현재 사건의 새 실측으로 승격하지 않았다.
- VMware·승인 모델/고정 버전 변경0, 모델 호출0, VM 변경0, 조치/승인 요청/지식 승격0.

### Tests

- backend/store/native review boundary/HTTP write boundary: **143 passed / 1 skipped**. 제외 항목은 PASS에 포함하지 않는다.
- 질문 UI·기존 업무/후속 조사·개선 후보 UI: **58 passed**. 위 묶음과 합쳐 고유201개 통과이며 native 모델/네트워크 성능 검사가 아니다.
- JS syntax2개 통과. Ruff는 최초 기존 Callable import 방식1건을 보고했으며 import 위치만 수정한 최종 검사에서 통과했다. 최초 출력은 보존했다.
- 실제 in-app browser: 종료 상태의 질문 읽기 전용→분리 사본의 명시적 업무 재개→질문별 답/근거 저장→페이지 새로고침 후 같은 답→업무 부록 다운로드를 확인했다. 관측 viewport1191px, 문서 폭1176px이며 이 화면에서 가로 넘침은 없었다. 모바일 범위는 이번에 재측정하지 않았다.
- 다운로드22,253B와 같은 API 보고서 bytes가 일치했다. SHA256 `dee4811d24e8baf37a7ee4b97e61bb60f64933dfdabf1b0ae6f9b27386fc8a14`.
- 기존 사건/AI 보고서13,670B는 정확한 suffix로 보존됐다. SHA256 `b71f4aa26e47ac2c16790ec13bd07447ab298361b2beab5984f2324433a090e8`.

### Evidence

- [INTEL013 summary](../../evidence/EV-INTEL-013/summary.json)·[구현 파일 SHA](../../evidence/EV-INTEL-013/implementation-file-pins.json).
- private runtime: `runtime/ai-question-checklist-2026-11-28/`의 before/backups, backend-tests-01, ui-tests-01, lint-01/02, actual-flow-01, final-app-01, saved-work/report, downloaded-work-report, launcher receipts. raw 보고서·업무 사본은 공개 evidence에 복제하지 않았다.
- 원본 업무 journal·case/asset 검토 journal·봉인 후보·원 플레이북·모델 lock·정식 gate7개 파일의 전후 SHA 일치를 확인했다. 이전 FAIL 기록은 수정하지 않았다.

### Issues

- 독립 코드 리뷰에서 조회 불가 시 보존 답을 UI가 거부하는 계약 차이를 찾아 수정했고 해당 회귀를 포함했다.
- 재기동 attempt03은 앞선 소유 서버가 Ctrl-C 뒤 남아 있어 포트 바인딩에 실패했다. 해당 기록을 보존하고 receipt PID·명령·loopback listener를 확인해 소유한 두 서버만 종료한 뒤 attempt04를 실제 응답·화면으로 확인했다. 신규 버전/서버를 검색해 대체하지 않았다.
- source/review 재확인과 journal commit은 자원 간 단일 transaction이 아니다. 기록 당시의 exact binding을 보존하고 이후 GET/report에서 현재 연결을 다시 확인한다. 동시 변경을 원자적으로 막는다고 주장하지 않는다.
- 현재 명시적으로 지원하는 native 질문은 채택된 새 웹 사례다. 다른 사례/자산, 답의 의미적 정확성·새 실증, 인증된 사람의 승인, 새 모델 출력, 규칙 적용·튜닝 성공은 미인수다.

### Changes

`dashboard/investigation_checklist.py`, 기존 WorkStore/WorkConsole, BriefingImprovementService의 읽기 전용 질문 projection, app callback, 정확한 `/questions` POST 허용 경로, 기존 작업대 JS/CSS와 영향 tests. 새로운 데이터베이스·의존성·자동 조치 기능은 없다.

### Git

Branch: main

Commit: 이번 작업 commit 없음. 기존 대규모 작업 트리는 보존했다.

SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 로컬 AI 질문 체크리스트 구현/보존 한 사례 흐름

Result: PASS — 위 한정 범위

정식 원장은 변경하지 않았다. 역사 한정 PASS9 / BLOCKED5를 유지하며 SIEM·ANALYSIS·TUNE·E2E·PORTFOLIO 및 전체 Release는 미인수다. **IMPLEMENTATION IN PROGRESS**.

### Next Phase

체크리스트에서 실제 조사로 얻은 답·근거를 분석가가 검토한 뒤 기존 개선 후보/플레이북의 구체 변경으로 연결한다. 새로운 서버 처리 자료가 없으면 SQL 실행/침해는 미확인으로 유지한다. 원본 업무의 재개나 후보 적용은 이 구현 확인에 포함하지 않았다.
