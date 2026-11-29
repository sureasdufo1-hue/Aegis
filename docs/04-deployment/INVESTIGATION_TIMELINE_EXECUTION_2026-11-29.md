# 실제 관측 두 건의 비교·별도 분석가 결론 연결

2026-11-29 KST. [설계](../03-design/INVESTIGATION_TIMELINE_2026-11-29.md)의 구현과 [EV-INTEL-029](../../evidence/EV-INTEL-029/metadata.md)의 한정 확인이다. [표준 host 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)을 사용하며 새 DB·수집기·모델·VM/망·고정 버전 변경은 없다.

## 구현

기존 조사 업무에 선택적인 `investigation_timeline`을 추가했다. 현재 업무를 기준으로 다른 등록 업무0–8개를 명시적으로 골라 source/Manager/접수 시각, SID/rev·Agent·양단 IP/port와 출처를 비교한다. 같은 IP·가까운 시각만으로 같은 자산/공격을 자동 확정하지 않는다. 시각이 없으면 미제공으로 두며 원천 timestamp가 없는 observation의 Manager 시각을 발생 시각으로 표시하지 않는다.

`GET/POST /api/console/investigation-work/{work_id}/timeline`은 기존 loopback/동일 Origin·X-Aegis-Review·JSON 경계를 따른다. 선택 ID/revision·비교 메모·기록자/사유·별도 분석가 결론만 받는다. 기존 `_commit` 안에서 모든 선택 개정을 대조하며 HTTP의 source facts/hash·경로·모델·승인 주입을 거부한다. 기존 행에는 새 기본 필드를 넣지 않고 이전 개정·체크리스트·해시 체인을 보존한다.

분석가 의견은 TRUE_POSITIVE/FALSE_POSITIVE/BENIGN/UNRESOLVED 중 명시 선택과 근거 업무/사유를 요구하며 `LOCAL_SELF_REPORTED`다. 원천 판정·AI 초안·검토·질문·원 사건 verdict·조치 승인은 바꾸지 않는다. 보고서는 기존 같은 revision 본문 뒤에만 부록을 붙이고 타임라인이 없는 업무의 bytes는 유지한다. 현재 원천 연결이 없어도 보존 비교/의견을 읽을 수 있다. CLOSED·개정 충돌·늦은 응답은 기존 입력을 보존하고 자동 재제출하지 않는다.

## 실제 흐름과 수정

선행 [auth 운영 반영](AUTH_RULE_LIVE_RELOAD_EXECUTION_2026-11-29.md)의 실제9020001r3/9020010r3 관측을 기존 접수 경로로 두 업무에 등록했다. 새 화면에서 SSH 업무를 기준으로 HTTP 업무를 선택하고 승인 무해 시험 범위만 BENIGN이라는 별도 로컬 의견을 저장했다. 이는 실제 인증 실패·계정 안전·현재 자산 신원·침해의 결론이 아니다. 원 context는 NOT_VERIFIED/UNRESOLVED로 유지된다.

첫 UI 저장은403 `LEGACY_WRITE_ENDPOINT_DISABLED`로 거부됐다. 실제 journal에 쓰기0을 확인했고, 원인은 router 단독 시험이 전체 앱의 `SafeWriteBoundary` 누락을 포함하지 못한 것이다. 정확한 UUID/timeline POST만 등록하고 동일 middleware를 전용 API 회귀에도 포함했다. 다른 쓰기 경계를 넓히거나 API 직접 저장으로 UI를 우회하지 않았다. 명시적 click 위임을 추가했으며 임시 진단 로그는 제거했다.

표준 콘솔 전환에서는 최초 wrapper 종료 후에도 원 PID6868의 listener가 남아 새 bind가10048로 실패했다. 실제 기존 PID/명령/시작시각·listener를 확인해 자기 프로세스만 종료한 뒤 재기동했다. 다른 프로그램을 종료하거나 자동 포트 탐색/강제 대체를 하지 않았다. 후행 middleware 반영도 정확한 소유 PID9356만 전환했고 최종 관측은 loopback8878/PID4572다. 기본 모델은 NOT_REQUESTED/started=false이며 새 추론0이다.

## Phase Result

Phase: 등록 관측 비교·로컬 분석 의견의 표준 화면 전달  
Status: PASS — 이 실제2관측의 선택·단회 저장·새로고침·동일 다운로드와 영향 회귀만.

### Completed

타임라인·명시 선택·분석가 사유/근거·기존 개정/보고서 연결, 전체 앱 쓰기 경계 누락 및 시각 역할 오류 수정, source/권한/AI 경계 보존.

### Runtime Values

SSH anchor `cca10089-ae1e-4bf5-952e-7e2be0123455` rev2, HTTP selected `c984b89b-184b-4603-942c-02fe5b14586f` rev1. 기존19행 보존, 접수2행+비교1행으로22행/8업무다. 만료된 연결은 보존 비교로 표시한다. 현재 건강이나 승인 출처를 의미하지 않는다.

### Tests

최종 전용 store/API/UI/쓰기 경계91 passed/skip0·node syntax·ruff. 첫 묶음127 passed/1 failed/1 skipped, 수정 후42 passed·UI20 passed는 중복된 별도 실행으로 보존한다. 첫 failure는 저장 행과 API view 비교의 시험 오류였고 수정했다. 기존 symlink 시험1개는 Windows 임시 계정 권한 때문에 skip이며 성공으로 처리하지 않는다. 실제 CUA에서 선택→저장→새로고침→같은 로컬 의견→다운로드를 확인했다.

### Evidence

EV-INTEL-029. 보고서12407B/SHA a218dbafd19f4ec904ed43244c344af9306abcbdaa2956b4d44d58097fed111e가 실제 브라우저 파일과 같다. 변경하지 않은 HTTP 보고서도 같으며 두 원 context 전체/기존19개 행과 권위 필드가 같다. Private 실제 영수증·원장 사본·이전 실패/거부 기록을 보존했다.

### Issues

자동 상관·현재 자산 신원/영향·타임라인을 읽은 새 AI·인증된 분석가/운영 승인·튜닝 효과·전체 E2E/Release는 미인수다. 기존 FAIL을 덮어쓰지 않았으며 같은 시나리오에서 얻은 성공을 전체 품질로 확대하지 않는다.

### Changes

기존 WorkStore/API/정적 UI·정확한 쓰기 경로·새 순수 projection·관련 시험/설계 문서. 새 모델 요청·원천 승인·운영 조치·지식 승격0. 원복은 compatible reader를 유지한 채 기능을 해제하거나 변경 전 사본을 별도 경로로 읽으며 새 journal을 구 parser에 연결/덮어쓰기하지 않는다.

### Git

Branch: main. 선행 auth 증거619f02c. 구현 발행 commit은 실제 Git 이력 참조. Push 없음.

### Gate

Gate: 정식14개. Result: 기존10 PASS/4 BLOCKED, SHA a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7 유지.

### Next Phase

선택 관측을 기존 자산 영향 근거 대조·검토 지식의 재사용으로 연결한다. 이후 새 AI 입력에 명시적으로 반영할 때만 새 입력/생성/검토를 진행한다. 원문 저장 인수·새 검증 framework를 선행하지 않는다.
