# EV-INTEL-007 — 새 웹 사건의 검토된 개선 후보

Evidence ID: EV-INTEL-007  
Requirement: 다음 단계의 같은 사건 검토 기반 후보 등록·기존 업무/보고서 연결  
Design: [새 웹 후보 계약](../../docs/03-design/REVIEWED_WEB_CANDIDATE_2026-11-27.md)  
Implementation Phase: native 브리핑 어댑터·명시 허용 범위·기존 후보 UI/API  
Test: [최신159검사](implementation-checks.json), [브라우저](browser-audit.json), [실제 후보/보존](actual-candidate-preservation.json)  
Scenario: 보존 실측 웹1사건·기존 native 초안/ACCEPT·명시적 PLAYBOOK_UPDATE 등록1회  
Timestamp: 2026-11-27 KST; 관측 JSON의 UTC 참조  
Component: 기존 브리핑/검토·CaseFeedbackStore schema1·사건/업무 보고서  
Expected: 같은 사건의 최신 근거만 결속하고 제안/실제 적용·재시험 결과 구분  
Actual: 후보98cc0221…cc8bd 1건/CURRENT/PROPOSAL_ONLY/applied=false, 원 AI/판정·12,003B 원 보고서 prefix·두 journal 보존  
Result: PASS — 해당 등록/재조회/보고서 범위, 탐지 튜닝 성공이 아님  
PCAP: 변경 없음  
Rule: 변경/배포 없음  
Incident: web-sql-20261126-01 BENIGN/분류null 보존  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[실행 기록](../../docs/04-deployment/REVIEWED_WEB_CANDIDATE_EXECUTION_2026-11-27.md)에 Phase Result·원복·제한을 남긴다. 기존 두 사건의 기본 archive/review/후보 범위를 유지하고 명시 구성한 새 웹 경로만 확장했다. 새 모델/검토·룰/조치·지식 등록·업무 상태 변경은 없다.

[실제 후보 화면](01-reviewed-candidate-desktop.png)·[업무 후속 연결](02-work-candidate-handoff.png)을 보존한다. 브라우저 GET24/POST1과 별도 최종 GET4건을 구분하며, 원 보고서 prefix를 보존한13,670B 전체 보고서가 화면·다운로드·API에서 일치했다. 앱은 유지하고 브라우저는 종료했다.

159개는 합성 fixture의 최신 서로 다른 구현 검사다. 최초2개 하네스 대기 FAIL과 수정 후10PASS를 함께 보존한다. 기존 app lint23건·과거 FAIL/봉인 증거·정식 gate는 그대로다. 원 API/보고서·후보·journal 사본·JUnit은 private runtime에 두고 제한된 메타데이터와 화면만 공개한다. [구현 pin](implementation-file-pins.json)·[artifact manifest](artifact-manifest.json).
