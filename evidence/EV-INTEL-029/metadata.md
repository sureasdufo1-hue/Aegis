# EV-INTEL-029 — 실제 두 관측의 조사 타임라인·로컬 결론

Evidence ID: EV-INTEL-029  
Requirement: 등록 관측 비교→별도 분석가 결론→기존 업무/보고서 연결  
Design: INVESTIGATION_TIMELINE_2026-11-29; ADR-013/016/017/019 기준 유지  
Implementation Phase: 기존 조사·보안 인텔리전스 기능의 표준8878 연결  
Test: 좁은 synthetic store/API/JS 회귀·전체 앱 쓰기 경계·실제 브라우저 저장/새로고침/다운로드  
Scenario: EV-SURI-017의 승인 무해한 실제 SYN/POST 관측2건  
Timestamp: 2026-11-29T01:13:10Z 접수·01:31–01:33Z 후행 화면/파일 확인; 각 원천 시각은 별도 보존  
Component: WorkStore, WorkConsole, SafeWriteBoundary, 표준 host 콘솔  
Expected: 최대8개 등록 업무 명시 선택·시각/출처 보존·원 판정/AI/조치 승인 불변  
Actual: SSH anchor rev2·HTTP selected rev1 비교1개, 별도 LOCAL_SELF_REPORTED/BENIGN 의견, 새로고침 후 보존·12,407B 동일 보고서  
Result: PASS — 이 명시 비교/로컬 결론·보존/보고서 범위만  
PCAP / Rule: 선행 EV-SURI-017; 이 단계 새 트래픽/PCAP/규칙 변경0  
Incident: cca10089-ae1e-4bf5-952e-7e2be0123455 / c984b89b-184b-4603-942c-02fe5b14586f  
ATT&CK: 신규 매핑 없음  
Git Commit: 선행619f02c; 구현 발행 commit은 Git 이력 참조

사용자는 기존 업무를 열고 다른 등록 업무를 선택한다. 서버는 클라이언트 facts를 받지 않고 기존 journal의 정확한 Work/revision/entry SHA에서만 안전한 metadata를 투영한다. 별도 분석가 결론은 해당 비교의 로컬 의견이며 원천 NOT_VERIFIED·침해 UNRESOLVED·승인 경보 수·기존 AI 입력/채택·조치 승인·지식 등록은 그대로다. SYN/POST라는 서로 다른 관측을 실제 인증 실패나 단일 악성 공격으로 합치지 않았다.

실제 화면에서 두 관측을 비교해 저장했고 새로고침 후 같은 의견을 읽었다. 원천 조회 유효기간이 지난 뒤에는 `RETAINED_WITH_CHANGES`/현재 원천 미확인을 유지하면서 저장된 비교를 읽었다. 현재 업무와 선택 업무의 원 context 전체가 접수 때와 같고, 기존19개 journal 행/entry SHA가 그대로다. 기존21행에 비교 개정1행만 더해22행/8업무이며 source/권위 필드는 변하지 않았다.

다운로드한12407B 보고서는 API의 UTF8 bytes/SHA `a218dbafd19f4ec904ed43244c344af9306abcbdaa2956b4d44d58097fed111e`와 정확히 같다. 변경하지 않은 HTTP 업무의 보고서도 전 사본과 같다. Anchor의 새 revision은 변경 이력을 추가하므로 이전 revision 보고서 전체와 같다고 주장하지 않는다. 같은 revision의 기존 본문 뒤에만 타임라인 부록을 붙이는 조건은 전용 회귀로 확인했다.

첫 실제 UI 저장은 전체 앱의 쓰기 허용 목록에 `/timeline`이 빠져403으로 거부됐다. 저장 행0을 확인한 뒤 정확한 UUID/timeline POST만 추가했으며 `/timeline/extra`·PUT·잘못된 출처·추가 facts·stale/closed 쓰기는 허용하지 않았다. 처음의 거부와 함수만 호출하던 시험의 범위 부족을 보존한다. 명시적 click 위임을 추가하고 전체 앱과 같은 SafeWriteBoundary를 API 회귀에 포함했다. 원천 timestamp가 없는 관측의 Manager 시각을 발생 시각으로 올리던 오류도 수정했다.

최종 영향 회귀91 passed/skip0, node syntax 및 ruff를 확인했다. 이전129회차의127 passed/1 failed/1 skipped와 수정 후42 passed·click 회귀20 passed는 겹치는 실행이며 합산하지 않는다. 첫 failure는 raw 저장 행과 API projection의 비교 오류였고, 기존 skip은 Windows 임시 계정의 symlink 생성 불가다. 이 한정 결과로 전체 성능·자동 상관·Security for AI·AI 새 생성·인증된 사람 승인·운영 조치·TUNE/E2E/Release를 인수하지 않는다.

[summary.json](summary.json)은 실제 결과·scope·시험별 SHA·private 원 영수증/다운로드 SHA를 담는다. 원문/업무/검토 이력은 private 경로에 보존하며 공개 summary로 복제하지 않는다. 정식 원장은10 PASS/4 BLOCKED 그대로다.
