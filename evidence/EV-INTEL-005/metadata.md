# EV-INTEL-005 — 조사 업무·근거 기반 우선순위

Evidence ID: EV-INTEL-005  
Requirement: 사용자 승인1–2단계, 실제 등록 대상의 조사 상태·담당·다음 작업·우선순위와 기존 조사 흐름 연결  
Design: [업무 계약](../../docs/03-design/INVESTIGATION_WORKFLOW_2026-11-27.md)  
Implementation Phase: 별도 로컬 업무 store/API/UI·업무 보고서  
Test: [최신 영향 결과](implementation-checks.json), [실제 브라우저](browser-audit.json), [재시작 보존](persistence-after-restart-02.json)  
Scenario: 보존 실측 웹 사건1·출처 미확인 Debian 자산1, 명시적 업무 쓰기6회  
Timestamp: 2026-11-27 KST; 개별 UTC는 관측 JSON 참조  
Component: 기존 관제 콘솔·등록 사건/자산 resolver·별도 private 업무 journal  
Expected: 근거/문맥 미확인을 보존하고 상태/우선순위·원 판정·AI 검토·운영 승인을 구분  
Actual: 2업무/6개정·웹CLOSED/미확인자산WAITING·UNKNOWN문맥·재시작 후 동일 journal·기존 보고서 SHA 보존  
Result: PASS — 해당 구현과 보존 자료의 로컬 업무 경로 한정  
PCAP: 새 생성/변경 없음  
Rule: 변경 없음  
Incident: web-sql-20261126-01 원 BENIGN/분류null 유지; 업무 종료는 새 위험 해소 판정이 아님  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[실행 기록](../../docs/04-deployment/INVESTIGATION_WORKFLOW_EXECUTION_2026-11-27.md)에 전체 Phase Result와 제한을 남긴다. [실제 업무 큐](05-persisted-workqueue-desktop.png)·[모바일](06-workqueue-mobile.png)은 실제 등록 자료 화면이다. 최초 비어 있는 화면도 보존한다.

[재시작 후 직접 진입](cold-readonly-receipt.json)은 #work→선택 업무→해당 미확인 자산 이동의 GET10/POST0과 [원 자산 화면](03-cold-debian-source-detail.png)을 별도로 기록한다.

최신 서로 다른 testcase는264PASS/0FAIL/1SKIP이며 합성 fixture의 구현 검사다. Windows symlink 권한 SKIP과 추가 판정 검사 중2FAIL/수정 후27PASS를 보존했다. 실제 자료 인수와 섞지 않는다. 이전 FAIL·정식 gate·모델 lock/catalog·기존 sealed evidence는 변경하지 않았다.

원천 raw/API bodies·업무 journal·ACL 상세·사본/JUnit은 private runtime에 둔다. 공개 [최종 구현 pin](implementation-file-pins.json)과 [artifact manifest](artifact-manifest.json)는 제한된 증거의 SHA/bytes를 제공한다. 현재 관제·새 공격/탐지·실제 모델 재추론·전체 Release 인수를 뜻하지 않는다.
