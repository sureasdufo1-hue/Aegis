# EV-UI-008 — 조사 보드 재설계

Evidence ID: EV-UI-008  
Requirement: 새롭고 재미있으며 대담한 디자인 구현, 실제 자료/판정/승인 경계 유지  
Design: [Fieldboard 설계](../../docs/03-design/EVIDENCE_FIELDBOARD_2026-11-27.md)  
Implementation Phase: 기존 관제 UI의 표현·탐색 재설계  
Test: [영향117개 최신 결과](implementation-checks.json), [브라우저 관측](browser-audit.json)  
Scenario: 실제 등록3자산·보존 AI/보고서, 미확인 SOC AI 상태  
Timestamp: 2026-11-27 KST; 개별 JSON과 manifest의 UTC 참조  
Component: 기존 console HTML/CSS/JavaScript·순수 workspace 렌더러  
Expected: 폴더 보드와 자료/근거 탐색, 정확한 출처와 권한 경계  
Actual: 1440/390px 화면 흐름·원 보고서 해시 동일, 모델/검토 POST/조치 없음  
Result: PASS — 한정 UI 기능/보존 자료 흐름이며 사용자 디자인 만족·모델/Release 인수 아님  
PCAP: 생성/변경 없음; PCAP 인수 아님  
Rule: 변경 없음  
Incident: 별도 soc-victim·Debian 점검·demo-web 자산; 자동 병합 없음  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[실행 기록](../../docs/04-deployment/FIELDBOARD_UI_EXECUTION_2026-11-27.md)의 Phase Result에 변경·관측값·초기 문제·검사·Git·한계를 기록한다. [최종 보드](01d-fieldboard-final-desktop.png), [자산 조사](02b-asset-dossier-desktop.png), [작은 화면 메뉴](04-mobile-folder-navigation.png)·[닫힌 메뉴](05-mobile-navigation-closed.png)를 제공한다. 초기 화면은 별도로 보존하고 보정 결과와 혼동하지 않는다. 주관측 최종 콘솔0과 초기/추가 context의 기존 favicon404 리소스 오류도 구분한다.

[독립 대조](independent-preservation-observation.json)는 task/정규화 prefix 동일성과 보호 pin5개, UI007의27개/INTEL004의108개 artifact를 확인했다. 그 뒤 추가한 가로 목록의 미확인 표시와 CSS 압축은 [최종 파일 관측](final-source-observation.json)에 구분했다. 원문·생산자 DB/state·자격 증명은 공개하지 않는다. [manifest](artifact-manifest.json)는 자기 자신을 제외한 공개 파일의 SHA-256이다.
