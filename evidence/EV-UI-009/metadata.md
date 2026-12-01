# EV-UI-009 — 엔터프라이즈 실제 콘솔 적용

Evidence ID: EV-UI-009  
Requirement: 채택 시안의 실제 적용·기존 사건/자산/AI 조사 연결·자료/권한 구분  
Design: [엔터프라이즈 관제 설계](../../docs/03-design/ENTERPRISE_SOC_CONSOLE_2026-11-27.md)  
Implementation Phase: 실제 프론트엔드 적용  
Test: [영향170개](implementation-checks.json), [실제 브라우저](browser-audit.json)  
Scenario: 보존4사건·6선택경보·별도3자산·기존 AI/검토/보고서·현재 미확인  
Timestamp: 2026-11-27 KST; 개별 관측과 manifest UTC 참조  
Component: 기존 프로젝트 console HTML/CSS/JS/workspace와 검증된 API  
Expected: 실제 API 기반3차트와 기존 조사 흐름, 미확인/0·원 판정/AI 검토/운영 승인 구분  
Actual: 집계5/1·3/2/1·출처2/1, 같은 사건/자산/근거/원 AI 보고서, 현재 미확인 시 과거 대체 없음  
Result: PASS — UI/보존 자료 경로 한정; 현재 관제·모델 품질·전체 Release 인수 아님  
PCAP: 새 생성/변경 없음  
Rule: 변경 없음  
Incident: 실제 canonical 사건/자산을 유지, 생산자 간 자동 병합 없음  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[실행 기록](../../docs/04-deployment/ENTERPRISE_CONSOLE_EXECUTION_2026-11-27.md)에 Phase Result와 정확한 제한을 남긴다. [실제 대시보드](01-enterprise-console-home.png)·[기존 AI와 근거](03-asset-ai-evidence-desktop.png)·[현재 미확인](05-current-unknown-desktop.png)·[모바일](06-enterprise-console-mobile.png)을 연결한다.

[원 보고서 대조](report-source-receipt.json)는4,158 bytes·SHA652739ce…c073 및 기존 source/draft 동일성을 확인했다. 새 모델 생성·검토 제출·조치는 없다. [독립 보존 관측](independent-preservation-observation.json)은 보호 pin7개와 기존155 artifact를 확인했다. 이전 FAIL은 덮어쓰지 않았다.

브라우저 GET21건과 별도GET2건은 범위를 구분한다. 기존 favicon404리소스 오류1건과 앱JS/CSP 오류0을 혼동하지 않는다. 현재 조회는 미확인이며0이나 관제 정상으로 확정하지 않는다. 등록 자산 출처 차트는 현재 조회와 별도인 등록부다. AI 확인1/2와 로컬 채택은 전체 검토 대기0·운영 승인·패치 배포 완료를 뜻하지 않는다.

원 API bytes와 변경 전 사본/JUnit은 보호된 runtime에 남기고 raw producer DB/state·비밀·대용량 원문은 공개하지 않는다. [최종 구현 파일](implementation-file-pins.json)과 [공개 파일 manifest](artifact-manifest.json)를 제공한다.
