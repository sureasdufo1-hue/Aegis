# EV-INTEL-035 — 현재 reader의 900초 상관 후보

Evidence ID: EV-INTEL-035  
Requirement: 원천 시각·출처별 상관과 근거 있는 조사 연결, 미검토/판정/승인 분리  
Design: [현재 상관 계약](../../docs/03-design/CURRENT_CORRELATION_2026-11-29.md), 기존 observation 접수·승인 VMware/고정 버전  
Implementation Phase: 기존 reader →900초 엔진 →선택 구성원 →기존 명시 조사 접수 UI  
Test: 최종134 PASS·Ruff4Python/JS 구문검사; 이전121 PASS/11 FAIL 및 shell22 PASS 별도 보존, 합산하지 않음  
Scenario: 합성 source/window/출처/목적/기한/UI/보존 영향 검사와 실제 reader 빈 조회·브라우저·만료/새로고침  
Timestamp: 2026-11-29 KST; 전후 API 관측07:12:45.635822Z/07:14:28.720124Z  
Component: CorrelationEngine metadata 경로·current_correlation·기존 reader/API·대시보드  
Expected: 같은 reader의 원관측에 결속한 미검토 후보, 만료 시 제거·기존 집계/업무/AI 보존  
Actual: 합성 영향134 PASS; 실제 CONNECTED·수신0/후보0/제외0·model/action0, 빈 조회/경계/만료/새로고침 화면 확인, 보호11파일·기존 업무/AI API bytes 동일  
Result: **PASS — 소프트웨어 영향 범위와 실제 빈 조회/UI·보존만**  
PCAP / Rule: 새 PCAP·트래픽·규칙 배포 없음. 원천 SID/서명은 관측 분류이며 실행·침해의 증거가 아님  
Incident / ATT&CK: source_review NOT_VERIFIED / accepted=false / UNRESOLVED, 새 사건 판정·공식 기법·조치 승인 없음  
Git Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조

[실행 기록](../../docs/04-deployment/CURRENT_CORRELATION_EXECUTION_2026-11-29.md)·[선택 요약](summary.json)·[artifact manifest](artifact-manifest.json)·[실제 화면](screenshot.jpg)을 연결한다. private 원문/credential/명령 전문을 공개하지 않는다. 실제 두 단계 양성 후보·새 관측 접수는 미실행이므로 이 결과로 통과 처리하지 않는다.

초기11 FAIL은 빈 승인창 fixture의 승인1건 가정 오류였다. 기존 admission 정책 기준 집계·ID의 전후 불변과 독립 승인1건 양성 대조로 수정했다. 제품 승인 경계를 낮추거나 실패 기록을 제거하지 않았다. metadata LOW/INFO 승격·조회 중 기한 만료 결함의 수정/회귀도 최종 묶음에 포함한다.

표준 콘솔 전환 중 잔존 child 때문에 발생한 bind10048 FAIL을 보존했다. 소유 process 확인·종료 후 같은 설정의 PID19708/loopback8878·model NOT_REQUESTED·11434 listener0을 확인했다. 기존 웹 업무48216B/인증 AI10766B와 보호11파일은 불변이며, 실제 모델/조치/새 조사 접수0이다. 공식 원장10 PASS/4 BLOCKED·이전 FAIL을 유지하고 전체 구현은 진행 중이다.

## Phase Result

Phase: 현재 수신 상관 후보의 읽기 전용 UI 연결. Status: PASS —위 한정 범위.  
Completed: 같은 reader/900초/출처·목적 분리/구성원 metadata/기존 명시 접수 경로.  
Runtime Values: 실제 CONNECTED·rows0/candidates0,8878/PID19708/model미요청.  
Tests:134 PASS,22 shell PASS 별도·최초11 FAIL 보존, Ruff/JS 한정 통과.  
Evidence: 위 선택 요약·화면·manifest와 private 전후 조회/보호/UI 텍스트.  
Issues: 실제 양성 후보·새 접수·전체 gate/Release 미인수, 실제 원복 미실행.  
Changes: metadata 상관/reader/UI/시험/문서; source/context·이력·모델/망 기준 유지.  
Git: main·전달 commit/Git 이력, 문서 작성 중 stage0.  
Gate: 한정 PASS, 공식10 PASS/4 BLOCKED 유지. Next Phase: 최소 실제 양성 관측의 근거/구성원/조사를 기존 흐름에서 마감.
