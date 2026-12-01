# 해당 웹 요청의 보존 서버·DB 로그 후속 조사

Date: 2026-11-28 KST. 요청 `2026-11-26T10:53:43.472603Z`와 실행별 표식을 기준으로 기존 수집 자료를 검색하고 [체크리스트](AI_QUESTION_CHECKLIST_EXECUTION_2026-11-28.md)·[새 플레이북 보충](../../playbooks/supplements/03_web_server_db_followup_2026-11-28.md)에 반영했다. [EV-INTEL-015](../../evidence/EV-INTEL-015/metadata.md). 이전 [EV-INTEL-014](../../evidence/EV-INTEL-014/metadata.md)와 원 문서는 그대로다.

## Phase Result

Phase: 보존 서버·DB 로그 검색→근거 범위 검토→미확인 후속 개정

Status: **PASS — 선언한 검색·관측 범위 기록과 실제 제품 반영만**

SQL 실행·서비스 침해 판정: **NOT VERIFIED / 체크리스트 UNKNOWN**

### Completed

- 원 요청 시각·실행별 표식과 연결될 수 있는 14개 보존 작업 폴더의 2,070개 파일 목록 및 지정 형식의 실제 내용을 검색했다. 힌트22개 파일을 읽어 문서 사본·Gateway/networkd·collector source·Snort corpus/검증 기록 등으로 분류했다. 요청에 결속된 Victim HTTP access·DB 실행 감사로그는 이 범위에서 찾지 못했다.
- 별도 서비스 구성 조사에서 3개 폴더·텍스트114개를 검색했다. 해당 요청에 연결되는 access/error/DB 감사자료나 웹 서비스 로그 보존 설정을 찾지 못했다. 범위가 중첩하므로 2,070과114를 합산하지 않았다. 파일 수는 로그 건수가 아니다.
- 자료 내부 시각을 UTC로 정규화했다. 11월24일16:48:35Z의 unit/http.server/CGI 비활성·PID947·start_ticks/argv SHA와20:49:26Z의 문서 루트/index metadata를 확인했다. 요청 직전11월26일10:52:50Z/10:53:30Z의 python3 PID947/80 리스너도 확인했다.
- 과거 PID/정적 모듈과 요청 시점의 boot·start_ticks·argv 연속성을 구분했다. 해당 요청 실행·SQL 결과·침해의 근거로 승격하지 않았다. 원 응답 HTTP200·관측 body0B의 해석도 유지한다.
- 원본 업무 revision7→8에 후속 답을 저장했다. 기존 전체10행을 보존하고1행만 추가했으며 WAITING/UNKNOWN을 유지했다. HTTP 비교 답과 Debian 업무는 유지했다.
- 새 `EV-INTEL-015` manifest·새 보충문서/고정 다운로드 route로 현재 검토 주석을 전환했다. 원 EV014·이전 보충문서/다운로드 route·원 후보/플레이북·native AI와 원 판정은 보존했다. 후보는 CURRENT·PROPOSAL_ONLY/applied=false다.

### Runtime Values

- 요청: `web-sql-20261126-01`, Sensor record4/응답 record6, UTC10:53:43.472603Z/10:53:43.474112Z. 새 관측 시각으로 덮어쓰지 않았다.
- 새 작업 개정: 웹 업무 `cf22b265-d06c-4a0c-b1e1-6308073f2005` revision8/WAITING. SQL 실행·침해는 UNKNOWN이다.
- `vmrun list`의 실제 관측은 실행 중 VM0개였다. VM 기동·디스크 mount·게스트 SSH·신규 트래픽·모델 호출0. VM 디스크 내부/별도 보관소 로그는 미조회이며 로그 부재를 확정하지 않는다.
- 최종 [원본 업무 앱](http://127.0.0.1:8878/#work)은 소유 PID16340, numeric loopback, 등록된 보존 source와 원본 업무 journal을 사용한다. 현재 수집·상시 모델 상태의 증거는 아니다.
- 승인 VMware·모델/고정 버전 유지. 규칙 변경·조치·지식 승격0이다.

### Tests

- 구현 묶음 후 영향 검사97 passed, 최종 Ruff와 JS syntax 통과. 이는 로컬 소프트웨어 경계/회귀이며 로그가 발견됐다는 증거가 아니다.
- 실제 browser/API에서 revision8 답과 UNKNOWN→원 사건의 EV015 보충 주석→새 보충문서 다운로드·업무 보고서 다운로드를 확인했다. viewport1280px/문서1265px, 이번 모바일 재측정0.
- 업무 보고서29,366B와 실제 다운로드가 일치했다. SHA256 `71b2522488f7ed6b1f17c83485a31a1c947d11c7d56970dbec27f3770f2fe5b7`.
- 새 보충문서6,276B와 다운로드가 일치했다. SHA256 `c6933ca662ade89fbbcab319c50686e7f072c6e96fd9e5956602059a7638e72f`.
- 원 사건·AI·후보 보고서13,670B는 새18,302B 보고서의 정확한 prefix이며 native ai_briefing/intelligence는 동일하다. 업무 보고서는 새 사건 보고서를 정확한 suffix로 포함한다. EV014 부록을 포함한 옛17,404B 전체를 새 보고서의 prefix라고 주장하지 않는다. 그 보고서/부록은 이전 증거에 보존한다.
- 원본 업무10행·Debian 이력·모델 lock·정식 gate·검토 journal·원 후보/플레이북·원 EV014/보충문서의12개 보호 파일 전후 SHA 일치를 확인했다. 원천6파일의 SHA도 대조했다.

### Evidence

- [검색·과거 관측 metadata](../../evidence/EV-INTEL-015/server-db-observations.json)·[검토 manifest](../../evidence/EV-INTEL-015/reviewed-answers.json)·[결과](../../evidence/EV-INTEL-015/summary.json).
- Private `runtime/server-db-followup-2026-11-28/`: before/backups, preserved-log-search-01, search-hints-classification-01, retained-service-search, VM 조회 기록, 최초 답쓰기 거부와 수정 요청, 실제 업무 개정·발행 API, impact-tests-01/lint-01, launcher receipt, 다운로드/actual-flow-01.
- 공개 관측은 원 readiness의 `observations.victim.web`를 직접 읽었다. 보조 검색 요약의 해당 필드 null을 서비스 미존재로 해석하지 않았다. 원천 내부 시각을 파일명 날짜로 바꾸지 않았다.

### Issues

- 첫 답쓰기 본문의 절대 Linux 경로가 기존 텍스트 보호 정책에 걸려422로 거부됐다. 개정 생성0·revision7 유지였음을 확인했다. 정책을 완화하지 않고 답에는 ‘문서 루트’로 범위를 설명했으며 실제 경로/원천 metadata는 별도 검토 자료에 두었다. 수정 후 revision8 저장을 확인하고 최초 거부 기록도 보존했다. 자동 재시도는 없다.
- 검색은 선언된 폴더/형식 범위다. 정지 VM 디스크 내부, 다른 보관소, 압축/회전/바이너리·원격 로그의 존재·내용을 판단하지 않는다. 이번 ‘발견 못함’은 비침해·안전·DB 부재 판정이 아니다.
- source_artifacts는 검토 시점의 고정 참조다. 표시 adapter는 매 API 요청마다 원 서버 수집 자료·PCAP을 재검증하는 실행기가 아니다. 현재 native/work/candidate 결속과 고정 manifest/문서만 확인한다.
- 검토는 사용자 위임 Codex의 LOCAL_SELF_REPORTED 기록이다. 기존 AI ACCEPT·인증된 사람 승인·조치 승인·원 후보 적용과 구분한다. 원천/검토 대조와 journal commit의 단일 transaction은 보장하지 않는다.

### Changes

동일 note/checklist 스키마를 유지하고 현재 manifest/evidence/보충문서 ID와 고정 route만 새 버전으로 전환했다. 과거 버전과 기본 플레이북 매핑은 유지한다. UI 구조·새 저장소·새 수집/검증 도구는 추가하지 않았다.

### Git

Branch: main

Commit: 이번 commit 없음. 기존 작업 트리 보존.

SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 선언 범위의 보존 로그 조사·UNKNOWN 기록·화면/보고서 반영

Result: PASS — 위 한정 범위. SQL 실행·침해는 NOT VERIFIED다.

정식 원장 역사 한정 PASS9/BLOCKED5·이전 FAIL을 유지한다. 전체 SIEM·ANALYSIS·TUNE·E2E·PORTFOLIO/Release는 미인수다. **IMPLEMENTATION IN PROGRESS**.

### Next Phase

별도 보관본이나 VM 내부의 해당 역사 로그를 확보할 경우 수집 신원·시간대·SHA·보존 범위를 먼저 확인하고 같은 표식/요청 ID와 서버→DB→영향 근거를 각각 연결한다. 자료가 확보되기 전에는 같은 검색을 반복하거나 SQL 실행·침해를 추정하지 않고 UNKNOWN을 유지한다.
