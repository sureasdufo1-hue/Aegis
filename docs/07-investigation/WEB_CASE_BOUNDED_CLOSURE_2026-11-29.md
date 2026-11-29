# 웹 표식 사건 — 확인 범위의 조사 종결

2026-11-29 KST. Case `web-sql-20261126-01`, Work `cf22b265-d06c-4a0c-b1e1-6308073f2005`.

기존 [요청 비교·검토 답](../04-deployment/REVIEWED_QUESTION_ANSWERS_EXECUTION_2026-11-28.md), [Snort·Manager 대조](WEB_CURRENT_CASE_COMPARISON_2026-11-26.md), [EV-INTEL-015](../../evidence/EV-INTEL-015/metadata.md)의 보존 서버/DB 조사 결과를 이용해 로컬 분석가 결론과 종료 요약을 실제 조사 화면에 기록했다. 새 로그 검색·모델 요청·트래픽·규칙 변경은 없다.

## 결론의 대상과 한계

| 판단 대상 | 보존 결론 | 근거와 남은 한계 |
|---|---|---|
| 승인된 Lab HEAD 표식 활동 | 원 판정 **BENIGN** 유지 | 동일 TCP 흐름의 HTTP 요청·Suricata ACK 첨부와 Snort 탐지는 구분한다. 탐지된 표식이 실제 SQL 실행이나 침해를 뜻하지 않는다. |
| 두 보존 요청의 메서드·URI 비교 | **EVIDENCE_RECORDED** 유지 | HEAD·경로·q 조건은 같고 실행별 표식·관측 시각이 다르다는 기존 답을 보존한다. |
| 해당 요청의 실제 SQL 실행·서비스 침해 | 질문 **UNKNOWN**, 별도 분석가 의견 **UNRESOLVED** | 해당 요청에 결속된 실행 감사로그를 확보하지 못했다. HTTP200·직전 리스너·과거 정적 서버 구성·로그 미발견으로 실행 또는 부재를 확정하지 않는다. |
| 자산 중요도·노출 | **UNKNOWN** 유지 | 사설 주소·과거 서비스 구성을 현재 업무 맥락으로 추정하지 않는다. |
| 플레이북 후보·AI 검토·운영 승인 | 기존 기록 유지 | 후보는 미적용이다. 이번 의견은 LOCAL_SELF_REPORTED이며 인증된 사람의 승인·새 AI 채택·조치 권한이 아니다. |

[업무 계약](../03-design/INVESTIGATION_WORKFLOW_2026-11-27.md)은 남은 한계를 밝힌 범위 종료를 허용한다. 따라서 이 업무를 CLOSED로 기록하되 SQL/침해 미확인을 해결된 것으로 바꾸지 않았다. 해당 요청의 새 서버/DB 감사로그 또는 반대 근거를 확보하면 사유와 함께 명시적으로 재개한다. 이 종결은 전체 ANALYSIS/E2E·Release 인수의 분모를 줄이는 결정이 아니다.

## 실제 저장과 보고서

표준 콘솔 `http://127.0.0.1:8878/#work`의 기존 화면에서 두 번만 저장했다. revision8 WAITING → revision9 별도 UNRESOLVED 의견 → revision10 CLOSED다. 추가 비교 업무는0개이고 근거 업무는 현재 업무1개다. 원 맥락 SHA `30998637bc8d4fa80bee781bc5c585a717b2b4c26b740db1986915f9fa6e1171`와 체크리스트 전체는 동일하다.

실제 저장 시각은 각각 `2026-11-29T06:08:22.477721Z`, `06:08:51.742711Z`다. 사건 발생 시각 `2026-11-26T10:53:43.474708Z`를 종료 시각으로 바꾸지 않았다. journal은22행에서24행이 됐고 기존22개 행의 개별 bytes가 동일하다. 다른 보호 파일10개도 동일하다.

브라우저 다운로드와 API의 업무 보고서 **34,681B**가 정확히 일치한다. SHA256은 `d7fe221a562e4ae23c0ed3d0cc9c992feec860d321e94594b8ca18b33ae68e2b`다. 보고서에는 원 조사/AI 보고서, 기존 두 답, 종료 이력과 별도 UNRESOLVED 의견을 함께 포함한다. 원 보고서 SHA `6c70cb3939cacf1e02cebe4c650771a915ee3da7e720c9db962215d3ac56acf5`와 실제 원 보고서 bytes는 이전과 같다. 전체 업무 보고서가 종료 전과 같다는 뜻은 아니다.

## 화면 오류와 한정 수정

종료 후 체크리스트가 형식 오류를 표시했다. 실제 HTTP200 응답과 저장된 답은 정상이었다. 원인은 서버가 반환하는 사건 전용 `basis_scope`를 UI 검사에서 허용하지 않은 것이며 CLOSED 자체가 원인은 아니었다. [TRB-021](../09-troubleshooting/TRB-021-CASE-QUESTION-SCOPE-TAG.md)에 재현·원인·복구 사본을 기록했다.

사건 업무에 정확한 기존 표식만 허용했다. 출처·근거·권한 검사는 유지한다. 재조회한 실제 화면에서 두 기존 답과 EVIDENCE_RECORDED/UNKNOWN 선택이 표시됐고, 종료 안내·답변 필드의 유효 disabled 상태·질문 저장 버튼 비활성을 확인했다. 재개·추가 저장은 하지 않았다. 정적 JS만 반영했으며 소유 콘솔 PID21228·같은 설정·모델 off를 유지하고 서비스 재시작은 하지 않았다.

## Phase Result

Phase: 기존 웹 사건의 근거 검토 → 별도 분석 의견 → 범위 종료 → 보고서.
Status: **PASS — 이 업무의 실제 저장·보고서·읽기 전용 재열람 범위만.**

### Completed

기존 근거와 미확인 답을 보존한 결론·종료 기록을 남겼다. 사건 표식 거절 오류를 수정했다. 새 기능·검증 framework·모델 반복 호출은 추가하지 않았다.

### Runtime Values

업무 revision10/CLOSED, 원 활동 BENIGN, SQL/침해 UNRESOLVED, 질문 EVIDENCE_RECORDED/UNKNOWN, source HISTORICAL_MEASURED. 작성자는 사용자 위임 Codex의 LOCAL_SELF_REPORTED다.

### Tests

질문 UI29 passed/3.48초, 관측 경로 영향20 passed/0.32초와 JS 문법 검사를 통과했다. 첫26 passed/3 failed는 새 음성 fixture의 metadata 결손이었으며 원 결과를 보존했다. 실제 UI의 두 저장·새로고침·답 읽기와 보고서 다운로드를 별도로 확인했다. 최초 private 보고서 검사는 Markdown 이스케이프를 원문 문자열로 기대해 실패했으며 byte/hash 대조는 유지하고 메모의 표시 문자 비교만 바로잡았다.

### Evidence

[EV-ANALYSIS-006](../../evidence/EV-ANALYSIS-006/metadata.md)의 선택 결과·해시와 private 사전 사본·실제 API·다운로드·XML/log. 원 PCAP·EVE·과거 FAIL은 변경하지 않았다.

### Issues

SQL 실행·서비스 침해는 미확인이다. 미조회 디스크/회전·별도 보관 로그의 부재를 단정하지 않는다. 전체 AI 품질/15초·공식4개 잔여 gate도 이번 종결로 해소하지 않는다.

### Changes

기존 journal에 명시 기록2개 추가, JS 사건 범위 표식 검사와 관련 시험·문서만 수정했다. VMware·모델/고정 버전·원 판정·AI 검토·운영 조치·지식 등록 변경0.

### Git

Branch: main. Commit: 이 문서를 포함한 실제 전달 commit. SHA: Git 이력 참조. Push 없음.

### Gate

공식 **10 PASS / 4 BLOCKED 유지**. 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7` 불변. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

### Next Phase

이미 종결한 이 조사의 로그 검색·모델 재호출은 반복하지 않는다. 다음 Core 작업은 무해한 C2 문자열 지표의 실제 세션 방향·정상/표식 대조를 먼저 확인하고, 확인된 결함이 있으면 해당 조건만 수정하는 것이다. 기존15분 수신 상관과 조사 접수의 연결도 미완료 범위로 남는다.
