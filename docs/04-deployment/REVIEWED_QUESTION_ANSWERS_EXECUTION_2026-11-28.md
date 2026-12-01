# 실제 근거로 조사 질문 확인·플레이북 연결

Date: 2026-11-28 KST. 사용자 요청에 따라 [체크리스트](AI_QUESTION_CHECKLIST_EXECUTION_2026-11-28.md)의 질문2건을 실제 보존 PCAP·EVE에서 조사했다. [관측 근거](../../evidence/EV-INTEL-014/packet-observations.json)·[검토 manifest](../../evidence/EV-INTEL-014/reviewed-answers.json)·[플레이북 보충](../../playbooks/supplements/03_web_reviewed_questions_2026-11-28.md)을 연결했다. 신규 원문 저장 인수·모델 호출·VM 변경을 추가하지 않았다.

## Phase Result

Phase: 보존 조사 질문의 실제 근거 대조→검토 답→기존 개선 후보·플레이북 보충

Status: **PASS — 실제 두 흐름의 HTTP 비교·미확인 기록·로컬 제품 연결 범위만**

### Completed

- 기존 `PcapCarverEngine._read_records`로 Sensor/Victim PCAP4개와 선택 EVE2개를 읽고 SHA·record·실제 요청/응답 bytes를 대조했다. 원본 복사·수정·새 트래픽·재생0이다.
- 질문1: 두 요청은 모두 HEAD·`/index.html`·`q=union+select`·HTTP/1.1이다. 실행별 lab 값과 시각만 다르다. 각 Sensor 요청 record4와 Victim 요청 record3의 payload158B가 일치한다. EVE 첨부는 기존 Sensor record8/선택 record7의 ACK·payload0B다.
- 질문2: 두 Sensor 응답 record6의 HTTP/1.0 200 OK·헤더185B·관측 본문0B를 확인했다. Content-Length27과 관측 body0B를 구분했다. 서버/DB 감사로그·질의 결과·호스트 변경 근거가 검토 자료에 없어 SQL 실행·서비스 침해는 **UNKNOWN / 미확인**이다.
- 원본 웹 업무를 사용자 지시 범위에서 명시적으로 재개하고 실제 검토 답을 기록했다. 기존 7개 전체 행을 그대로 보존하고 새3행만 추가했다. 웹 업무 revision4 CLOSED→5 IN_PROGRESS→6 검토 답→7 WAITING이다. Debian 업무는 revision3 그대로다.
- 원 플레이북·후보를 덮어쓰지 않고 별도 보충문서를 고정 다운로드 route에 등록했다. 기존 후보 응답의 최상위 `reviewed_answer_notes`와 사건/업무 보고서에 별도 부록으로 연결했다. canonical intelligence card·native AI 초안/검토·모델 입력은 바꾸지 않았다.
- 고정 manifest SHA·현재 native 질문/검토·기존 CURRENT 후보·정확한 업무 답/개정 이력·보충문서 SHA가 일치할 때만 보충 주석을 표시한다. 불일치하면 주석만 숨기며 원 사건/후보는 유지한다. 새 저장소·채택 엔진·raw PCAP 다운로드는 없다.

### Runtime Values

- [최종 앱](http://127.0.0.1:8878/#work): numeric loopback, 소유 PID15264. 원본 업무 journal·등록된 보존 사례를 사용한다. 현재 수집이나 모델 상시 readiness로 해석하지 않는다.
- 실제 원본 웹 업무 ID `cf22b265-d06c-4a0c-b1e1-6308073f2005`, 현재 WAITING/revision7. 검토 답 개정은6이며 업무 개정 SHA와 답의 정확한 내용은 manifest에 보존했다.
- 기존 후보 `98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd`는 CURRENT·PROPOSAL_ONLY/applied=false, 후보 수1개를 유지한다.
- 검토 주체는 사용자 위임 Codex의 LOCAL_SELF_REPORTED다. 기존 AI ACCEPT와 별개이며 인증된 사람 승인·침해 판정·운영 조치 권한이 아니다.
- VMware·Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·고정 IDS/SIEM 버전 유지. 모델 호출·VM/규칙 변경·조치·지식 승격0이다.

### Tests

- 구현 묶음 영향 검사 최초154 passed/1 failed. 미등록 쓰기를 기존 보호 경계가403으로 거부하는데 오래된 시험이404를 기대한 불일치였다. 보호 경계는 유지하고 시험을403/정확한 거부 사유로 수정했다. 같은 묶음155 passed를 확인했다.
- 실제 앱의 첫 주석 게시가 차단됐다. 새 adapter와 합성 fixture가 원 후보 스키마에 없는 `approval_requests` 필드를 잘못 요구했다. 원 후보·원 스키마를 변경하지 않고 adapter/fixture를 실제 계약에 맞췄다. 해당 영향39개 재검사 통과와 실제 게시를 확인했다. 39는 위155의 일부로 중복 합산하지 않는다. 최초 startup FAIL과 디버그 출력은 보존했다.
- JS syntax·최종 Ruff 통과. 최초 import 순서2건 출력은 보존했다.
- 실제 in-app browser: 원본 업무 revision7의 두 답/상태→원 사건 조사→기존 후보의 검토 답 패널→보충 플레이북 다운로드를 확인했다. 관측 viewport1280px / 문서1265px. 모바일·다른 사례 전반의 검증은 이번 범위 밖이다.
- 업무 보고서27,381B와 브라우저 다운로드 bytes가 일치했다. SHA256 `e8eae7a0bc1394ac1942c0a4ec4620800af9afff3aa221aa9814039032f019a8`.
- 보충문서4,991B의 다운로드와 고정 source가 일치했다. SHA256 `880890ef19e7b8700280fa7423d478b3ebb7c69d41bbc326acd096a06c59c059`.
- 기존13,670B 사건/AI/후보 보고서는 새17,404B 보고서의 정확한 prefix다. 기존 intelligence·ai_briefing은 동일하다. 업무 보고서는 새 사건 보고서를 정확한 suffix로 포함한다.

### Evidence

- [EV-INTEL-014](../../evidence/EV-INTEL-014/metadata.md)·[관측 metadata](../../evidence/EV-INTEL-014/packet-observations.json)·[검토 답](../../evidence/EV-INTEL-014/reviewed-answers.json).
- Private: `runtime/reviewed-question-answers-2026-11-28/`의 복구 사본·before, packet-question-observations-01, actual-answers-request, work-before/reopened/reviewed-answers/waiting, impact-tests-01/02, note-tests-03, lint-01/02/03, binding-debug-01, launcher receipts, published case/work/report, 실제 다운로드와 actual-flow-02. 전체 URI/헤더·업무 journal은 private에만 보존했다.
- 원 PCAP/EVE6개를 재해시했고 원본은 유지했다. 모델 lock·정식 gate·기존 검토 journal2개·원 후보·원 플레이북6개 보호 파일은 전후 SHA가 같다. 이전 FAIL 기록은 수정하지 않았다.

### Issues

- 실제 SQL 실행·서비스 침해는 미확인이다. 자료에 포함되지 않은 역사 서버/DB 로그가 없다는 사실을 전체 시스템에 로그가 없다는 주장으로 넓히지 않는다. 현재 조회가 과거 동작을 대체하지 않는다.
- source_artifacts의 path/SHA는 검토 시점에 고정된 자료 참조다. 표시 adapter는 매 API 요청마다 원 PCAP/관측 자료를 다시 읽어 전체 무결성을 검증하지 않는다. 현재 native/work/candidate binding과 고정 manifest/보충문서 대조 범위만 수행한다.
- 원천/검토 확인과 업무 저장은 자원 간 단일 transaction이 아니다. 답을 쓴 당시의 결속과 이후 재조회 확인 범위를 보존한다.
- 보충 절차 작성은 원 후보 전체 채택·규칙 운영 적용·튜닝 성공이 아니다. 원본 플레이북 SHA와 CASE_PLAYBOOKS는 그대로다.

### Changes

`dashboard/reviewed_question_answers.py`, 고정 보충문서 route1개, app의 별도 display/report overlay, 기존 후보 UI와 영향 tests. 원 WorkStore/checklist 스키마는 변경하지 않았다. 실제 업무3개정은 기존 endpoint로 저장했다.

### Git

Branch: main

Commit: 이번 commit 없음. 기존 대규모 작업 트리 보존.

SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 보존 두 사례 질문 조사/검토 답·제품 연결

Result: PASS — 위 한정 범위. SQL 실행·침해의 PASS가 아니다.

정식 원장 역사 한정 PASS9/BLOCKED5와 이전 FAIL을 유지했다. 전체 SIEM·ANALYSIS·TUNE·E2E·PORTFOLIO/Release는 미인수다. **IMPLEMENTATION IN PROGRESS**.

### Next Phase

해당 역사 요청과 연결된 서버/DB 감사자료가 확보될 경우에만 SQL 실행·영향 답을 후속 개정으로 검토한다. 없으면 UNKNOWN을 유지한다. 보충 절차를 다른 승인 웹 사례에 적용할 때도 실제 method/URI·ACK/응답·서버 근거를 별도로 대조하며 탐지 정확도나 악성 판정을 전이하지 않는다.
