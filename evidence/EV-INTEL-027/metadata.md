# EV-INTEL-027 — 미확인 자산 영향 gap의 기존 조사 연결

Evidence ID: EV-INTEL-027  
Requirement: 자산별 영향 근거/미확인을 기존 조사·보고서로 연결  
Design: ASSET_IMPACT_WORK_GUIDE_2026-11-29  
Implementation Phase: 선택 gap→동일 자산 업무 입력→명시 저장/보고서  
Test:69 local UI regressions·JS 구문, 실제 CUA/API/journal/report/pin 대조  
Scenario: 미확인 Debian의 CVE-2014-0160 현재 실행 버전 연결 근거 부족  
Timestamp: 업무 저장2026-11-28T23:39:50.474158Z, 후행23:40:58Z  
Component: 표준127.0.0.1:8878, 기존 asset impact/WorkStore  
Expected: 같은 자산/출처/context/impact/gap, 원 입력 보존, 자동 POST/영향 승격 없음  
Actual: 기존 업무개정3→4/WAITING, 원17records prefix/18번째 기록·77981B 동일 다운로드  
Result: PASS — UI/수동 저장/보고서·보존 및69개 영향 검사만  
PCAP: 신규 없음  
Rule: 변경 없음  
Incident: origin unverified/SOURCE_REVIEW·영향NOT_VERIFIED·조치/승인0  
ATT&CK: 새 매핑 없음  
Git Commit: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, 새 commit 없음

[실행 기록](../../docs/04-deployment/ASSET_IMPACT_WORK_GUIDE_EXECUTION_2026-11-29.md)·[실제 흐름](asset-work-flow-summary.json)을 따른다. [조사 메모](manual-work-note.json)는 자체 기재 업무이며 새 원천 증거·영향 평가·모델 결과가 아니다. 원 next_action은 정확한 prefix이고 원 자산 보고서의 base SHA도 같다. 업무 이력 헤더가 달라져 이전 전체 업무 보고서 prefix를 주장하지 않는다.

현재 실행 버전·수집 경로/신원이 미확인이므로 보존 생산자 판정을 현재 영향/침해로 확대하지 않았다. 다른 Victim H1을 Debian에 전이하지 않았다. 등록 source binding CURRENT는 사본 결속이며 현재 자산 실증이 아니다. 중요도/노출·SOURCE_REVIEW 제한을 유지한다.

[69개 검사](software-checks.json)는 합성이며 실제 UI 흐름과 구분한다. 미저장 입력 보호가 작동했고 이미 저장한 인증 질문의 로컬 작성자/사유를 직접 비운 뒤 기존 자산 업무로 전환했다. 원천/버전/권한을 완화하지 않았다. 모델/수집/서비스·새 업무/후보/승인/조치는0이다. 기존 auth19590B/B-C17504B/웹8105B와 보호12파일, 원 FAIL·정식10 PASS/4 BLOCKED를 유지한다. IMPLEMENTATION IN PROGRESS.
