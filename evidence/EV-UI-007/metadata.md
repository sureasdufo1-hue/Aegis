# EV-UI-007 — 나의 작업대·통합 자산 조사 UI

Evidence ID: EV-UI-007  
Requirement: 남색 프레임·밝은 조사면·코발트 토큰과 작업대/자산 조사, 출처·AI 검토/조치 승인 구분  
Design: [사용자 승인 화면 설계](../../docs/03-design/INVESTIGATION_WORKSPACE_UI_2026-11-27.md)  
Implementation Phase: 작업 중심 관제 UI 1차  
Test: [묶음 뒤 영향 검사](implementation-checks.json), [실제 브라우저](browser-audit.json)  
Scenario: 등록3자산의 보존 실측/미확인 자료·실제 과거 AI 채택 기록  
Timestamp: 2026-11-27 KST; 개별 관측 JSON의 UTC와 manifest 참조  
Component: 기존 FastAPI console, 순수 workspace DOM, 자산/근거 inspector  
Expected: 출처와 상태를 유지한 작업 시작→자산→실제 인용 근거→기존 보고서, 모델/운영 조치 없음  
Actual: 1440px·390px 흐름과 원 보고서 일치, GET만 관측  
Result: PASS — 이 UI/보존 자료 흐름에 한정  
PCAP: 이번 생성/수정 없음; PCAP 인수 아님  
Rule: 변경 없음  
Incident: 별도 SOC Victim·Debian 점검·Docker demo-web 등록 자산, 자동 병합 없음  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d 유지

## 확인한 범위

[실행 기록](../../docs/04-deployment/WORKSPACE_UI_EXECUTION_2026-11-27.md)에 Phase Result·실측값·시험·문제·변경·Git·gate·후속 범위를 기록한다. 로컬 시험은 최신 testcase별 **158 PASS/0 FAIL/0 SKIP**이며 합성 fixture 범위다. 최초155 PASS/1 FAIL과 뒤의 해당1개 PASS, 작업대18개/전송5개 재확인을 중복 합산하지 않는다. [JS 구문](syntax-checks.json)과 관련 시험 린트는 통과했다. [정적 공개 경계 diff](static-boundary-diff.txt)는 workspace.js 한 파일만 추가하며 기존 CSP·시연 자료 차단을 유지한다.

실제 작업대는 등록3자산·보존 실측 출처2·미확인 출처1·합성 출처0을 구분한다. Debian의332개 미확인 결과는 기본 실측 집계/AI에서 제외하고, unverified 선택에서 처음12개와 전체 수를 표시했다. [Debian 관측](02-debian-observation.json).

SOC 자산 AI의 HTTP200/status unavailable/draft null은 미확인으로 남긴다. 최종 화면의 AI 확인 범위는1/2자산이며, patch의 보존 채택 기록이 확인됐다고 해서 전체 검토 대기0이나 현재 안전으로 확정하지 않는다. [최종 작업대 관측](01b-workbench-final-observation.json) · [화면](01b-personal-workbench-final.png).

원천 선택과 인용 열기는 전체 data/context·AI 입력/원문·기존 검토/승인·보고서를 바꾸지 않는다. 선택 asset의 실제 binding만 연결로 표시하고 A1/A2는 실제 source reference를 연다. [자산 조사 화면](03c-patch-desktop-scroll-top.png) · [AI 관측](04-ai-observation.json).

화면/API/다운로드 보고서는4,158 UTF8 bytes·SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`로 같으며, [이전 실제 보고서](../EV-INTEL-004/v9-reviewed-report.md)의 원 native/로컬 검토를 그대로 보존했다. [원 응답 대조 receipt](current-source-report-receipts.json). 이는 새 모델 추론/새 품질 PASS가 아니다.

390×844에서 넘침 없이 inspector가 쌓이고 메뉴/Escape·Tab/Enter 초점 이동, 모션 감소의0s 전환을 확인했다. [작은 화면](05-mobile-evidence-inspector.png) · [관측](05-mobile-observation.json). 전체 WCAG나 일반 사용성 연구의 인수로 확대하지 않는다.

전용 세션에서 관측한 브라우저 요청23개는 모두 GET200, 별도 원 bytes GET4개이며 모델/검토 POST0·최종 콘솔 오류/경고0이다. 전용 브라우저는 닫고 소유한 loopback 미리보기만 유지한다. 로컬 검토 양식은 계속 사용 가능하므로 모든 쓰기가 비활성인 것은 아니다.

## 보존한 초기 문제

[초기 관측](01-workbench-observation.json)·[초기 화면](01-personal-workbench-desktop.png)의 짙은 패널 글자 대비와 첫 행동 접근성을 보정했다. 초기 SOC unavailable을 NO_DRAFT로 취급한 해석은 FAIL로 보존하며 최종1/2/확인 불가 표시로 바로잡았다. 최초 단일 JS assertion 실패와 린트 import 정렬2건도 로컬 원 출력/XML에 보존했다. 초기 결과를 소급 PASS로 바꾸지 않는다.

## 무결성과 제한

[독립 보존 대조](independent-preservation-observation.json)는 승인 모델 lock/지식/gate, producer pin, 원 판정/phase/과거 승인, 실제 역사 AI draft/input/native/review/report와 EV-INTEL-004의108개 artifact가 같음을 확인한다. 기존 FAIL은 유지한다. [모델 없는 preview 등록](preview-registration.json)·[원 초안 복원](retained-asset-history.json).

실제 원 API bytes·journal·변경 전 사본은 보호된 로컬 runtime에 보존하고 raw producer DB/state·credential·대용량 원문은 공개하지 않는다. [최종 구현 파일 pin](implementation-file-pins.json)·[공개 artifact manifest](artifact-manifest.json)를 제공한다. 모델·VMware·고정 버전·정식 gate9 PASS/5 BLOCKED는 유지하며 전체 프로젝트는 IMPLEMENTATION IN PROGRESS다.
