# 미확인 자산 영향 항목의 실제 조사 연결

2026-11-29 KST. [설계](../03-design/ASSET_IMPACT_WORK_GUIDE_2026-11-29.md)의 UI 연결을 기존 표준8878에서 확인했다. [EV-INTEL-027](../../evidence/EV-INTEL-027/metadata.md)은 안내 선택→기존 업무 입력/저장→보고서 범위다. CVE 영향·패치·현재 자산 신원의 인수가 아니다.

## 구현과 실제 사용

미확인 Debian 자산 `assessment-debian-1ec96d5f`의 CVE-2014-0160 영향 패널에서 **보존 관측 이후 현재 실행 라이브러리/제품 버전의 연결 근거 미제공** 항목을 골랐다. 같은 자산·unverified·source/impact SHA·정확한 gap에 결속한 임시 안내이며 자동 POST/새 업무 생성은 없다.

기존 미저장 입력 보호가 작동했다. 이미 인증 질문 저장에 사용한 작성자/사유가 로컬 폼에 남아 처음 자산 전환을 차단했다. 해당 기록이 실제 저장됐음을 확인한 뒤 이 로컬 입력만 직접 비우고, 같은 자산의 등록 context GET→기존 업무 열기로 진행했다. 기록·질문을 버리거나 업무를 재저장해 우회하지 않았다.

기존 업무 `988d42ce-a706-40ab-b80e-2d1f1d9d9105` 개정3에서 **선택 항목을 다음 조사 입력에 추가**를 명시 실행했다. 원 next_action이 정확한 prefix로 유지되고 CVE/gap/source/impact 주석 SHA만 뒤에 붙었다. impact SHA는 `b68f134145262fdba164ac8c4d72a3e8cd2dbb055db85bdb7855e71f3910c50e`다. 원천/영향 판정·데이터/AI 입력 hash는 바꾸지 않았다.

실제 UI에서 Codex 로컬 자기기재 사유와 기존 업무 저장을 사용해 WAITING 개정3→4를 기록했다. 원17records가 정확한 prefix인18번째 journal 기록이다. SOURCE_REVIEW·원 context `a016c714757b1a3b6791954aab5460d805a8150f7debdd11ad2cf48afcfdefb8`와 중요도/노출 미확인·조치/승인0은 그대로다. 원 생산자의 보존 수정 기준 충족을 현재 영향으로 확대하지 않았으며 별도 Victim H1을 이 자산에 전이하지 않았다.

실제77981B/SHA `a7b281ba3622a98ae38afa5fd9e1ce22e0dc5aa2e0ecf4dfe32e3d4b8fc49bd3` 다운로드가 API UTF-8와 같다. 원76216B 업무 보고서는 private에 보존했고 내부 원 자산 보고서 base SHA는 같다. 업무 개정 헤더가 바뀌므로 이전 전체 보고서 prefix를 주장하지 않는다.

auth19590B·B/C17504B·웹8105B 보고서와 journal을 제외한 보호12파일은 같은 bytes/SHA다. 원 candidate·AI cache·model lock·표준 private 구성·정식 원장을 바꾸지 않았다. 이번 묶음의 모델·새 수집·VM/서비스 변경·새 업무·후보·승인·조치는0이다.

영향69개·JS 구문 검사가 통과했다. 합성 fixture의 출처/context/impact/gap·개정/종료·중복/길이·미저장 입력/질문·기존/신규 업무 분리와 실제 UI 흐름을 구분한다. checkbox/필터의 이름 기반 도구 선택 실패는 새 AX 상태/관측된 ID로 해결했으며 제품 데이터나 보안 조건을 완화하지 않았다.

사본·원/새 보고서·journal·pin은 접근 제한된 `runtime/asset-impact-work-guide-2026-11-29/`에 있다. 원복은 UI 소스 사본을 검토·복원하고 저장한 업무·실패·원 자료를 보존한다. 실제 원복은 실행하지 않았다. 현재 Debian 신원/수집 경로/실행 버전·영향/침해는 계속 미확인이다.

## Phase Result

Phase: 기존 미확인 영향 항목→동일 자산의 수동 조사→보고서  
Status: PASS — 위 UI/저장/보존·69개 영향 검사만.

Completed: 같은 자산 gap 선택·원 입력 보존/명시 추가·기존 업무 개정4·77981B 동일 다운로드.  
Runtime Values: 표준127.0.0.1:8878 PID20424, unverified/SOURCE_REVIEW 유지, 새 모델/수집/서비스/승인/조치0.  
Tests:69 passed, JS 구문, 실제 UI/API/download·원17records/12파일·다른 보고서 보존.  
Evidence: EV-INTEL-027과 위 private 사본/영수증.  
Issues: 현재 자산 신원·CVE 영향·침해·운영 적용·Release 미인수.  
Changes: console.js·좁은 UI 회귀·설계/실행 기록. backend/API/저장 필드·VMware/버전 변경0.  
Git: main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate: 정식10 PASS/4 BLOCKED 유지. IMPLEMENTATION IN PROGRESS.  
Next Phase: 목적별 소스/공개 pin 자료의 byte 보존·필수 의존성을 정리해 재현 가능한 전달을 준비한다.
