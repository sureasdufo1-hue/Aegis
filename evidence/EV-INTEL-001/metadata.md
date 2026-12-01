# EV-INTEL-001 — 검토된 실측 사건의 개선 후보·보고서 연결

Evidence ID: EV-INTEL-001. Date: 2026-11-26 KST.
Requirement: 관측→조사→검토→개선 후보→보고서의 근거 재사용, 실측/합성 분리, 미검증 PASS 금지.
Design: 승인 ADR013/015/016/017/019와 기존 분석 전용 경계. Implementation Phase: Core 기반 보안 인텔리전스 환류.
Test: 영향 소프트웨어 검사, 보존 실제2사례의 로컬 application API·별도 Chrome, 새 프로세스 재열람.
Scenario: `web-sql-20261125`, `diagnostic-20261124`. Timestamp: 원 사건 시각은 변경하지 않고 이 문서는 재열람 관측일만 기록한다.
Component: 기존 dashboard API/UI·불변 local 후보 저장·두 기존 playbook·같은 case report.
Expected: 최신 검토 ACCEPT에만 명시적 제안 생성, 원 사건/모델/검토 보존, 중복 불가, 근거 변경 시 읽기 전용, 배포/지식 승격/조치0.
Actual: 보존 실제2사례에서 후보 각1건, 반복 요청 동일ID, SHA playbook 다운로드, 동일 case/report Markdown, 새 프로세스 CURRENT 재열람, Chrome의 명시 보존과 보고서 ID 갱신을 확인했다.
Result: **PASS — 해당 두 보존 사례의 로컬 검토·후보·보고서 기능만**.
PCAP / Rule / Incident: 원 [웹 ANALYSIS005](../EV-ANALYSIS-005/metadata.md)·[진단 ANALYSIS003](../EV-ANALYSIS-003/metadata.md)의 선택 원문/PCAP/규칙/판정을 그대로 재사용한다. 새 PCAP·탐지·재튜닝 결과 없음.
ATT&CK: 새 공식 행위 mapping 없음. metadata를 실제 행위 판정으로 승격하지 않음.
Git Commit: main / 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이번 stage/commit/push 없음.

## 결과와 한계

[선택 관측](selected-observations.json)·[artifact manifest](artifact-manifest.json)·[실행 기록](../../docs/04-deployment/INTELLIGENCE_FEEDBACK_EXECUTION_2026-11-26.md)에서 정확한 기록을 연결한다. [웹 화면](web-improvement.png)과 [진단 화면](diagnostic-improvement.png)은 실제 보존 자료의 별도 Chrome 관측이다.

- 웹 후보는 PLAYBOOK_UPDATE, 진단 후보는 DETECTION_TUNING의 **제안 전용**이다. 이미 실측된 [TUNE002](../EV-TUNE-002/metadata.md)를 다시 튜닝하거나 새 결과로 주장하지 않는다.
- 이전 [AI002](../EV-AI-002/metadata.md)의 웹v4와 [AI003](../EV-AI-003/metadata.md)의 진단v6 원 요청/응답을 명시 SHA로 읽었다. 현재 모델 실행은0이며 진단 자유 요약 정확도는 여전히 BLOCKED다.
- 검토자는 LOCAL_SELF_REPORTED다. 사용자 위임 Codex의 기존 로컬 기록을 인증된 사람의 승인으로 표시하지 않는다.
- 최신 초안이 달라지거나 생성 중이면 이전 ACCEPT로 후보를 만들지 않는다. 최신 검토의 REJECT·source/playbook 불일치는 STALE/읽기 전용으로 남긴다. 이 경계의 부정 검사는 합성 fixture이고 모델·탐지 실증이 아니다.
- 최초 pytest371PASS/4FAIL/1SKIP의 실패4건은 오래된 합성 입력 계약을 수정한 후 영향48검사 PASS로 해소했다. 첫 실패 출력·JUnit은 보존했다. 검사 횟수를 중복 합산하지 않는다. SKIP은 Windows symlink 권한 제약이다.
- 최초 수집 뒤 추가된 최신 초안·생성 중의 이전 ACCEPT 재사용 금지2개는 별도2PASS이며 최초 묶음에 포함됐다고 주장하지 않는다.
- 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 9 최소 PASS/5 BLOCKED를 유지한다. native Wazuh GUI·전체 저장·SIEM/ANALYSIS/TUNE/E2E/AI/Release를 승격하지 않는다.
- raw private 출력·live journal·후보 파일·source snapshot·JUnit은 ignored runtime에 보존한다. manifest의 exact bytes/SHA는 해당 관측을 결속하며 현재 운영 readiness나 서명이 아니다.

## 다음 Core 작업

native Wazuh의 기존 정확한 index/document ID/SID 화면 대조를 별도 마무리한다. 인증·브라우저 제어 반환이 필요하며 suricatasc 서비스 전환을 공통 선행조건으로 삼지 않는다. 현재 reader의 유효기간 재검토와 ADR018의 저장 선택은 각각 해당 작업에만 적용한다.
