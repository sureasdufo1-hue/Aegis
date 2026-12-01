# 검토 기록 → 개선 후보 → 플레이북·보고서 연결

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**. Evidence: EV-INTEL-001.

## 범위와 구현

웹·진단의 승인된 보존 실측 사건과 기존 검토 기록을 연결한다. VMware 4VM/3zone·패시브 센서와 고정 IDS/SIEM/model/runtime를 유지한다. 새 추론·규칙 배포·조치·지식 등록·원 사건 판정 변경은 수행하지 않는다.

- `dashboard/reviewed_ai_archive.py`: 신뢰된 로컬 실행기가 명시한 과거 출력·native 요청/응답·receipt의 정확한 크기/SHA를 읽는다. 현재 source로 다시 준비한 입력 hash·원 출력·고정 identity·최신 live journal 결정을 대조한다. 원 실행의 기록이며 현재 모델 readiness가 아니다. 과거 ACCEPT 이후 REJECT를 숨기지 않는다.
- `dashboard/case_feedback.py`: 명시된 private 폴더에 review/source/draft/input/proof/playbook hash를 결속한 불변 후보를 보존한다. 같은 입력 재요청은 같은 ID다. record 상태는 `PROPOSAL_ONLY`, `applied=false`, actions0, knowledge promotion false, verdict change false다.
- `dashboard/case_improvements.py`와 기존 API·화면: 후보 생성은 최신 검토 ACCEPT에만 허용한다. GET은 자동 생성을 하지 않는다. 원천·검토·playbook 변경 시 이전 후보는 STALE로 보존하고 읽기 전용으로 표시한다. POST는 numeric-loopback/same-origin/명시 header·JSON을 요구한다. 로컬 자기 신고 검토자를 인증된 사람으로 표현하지 않는다.
- 두 기존 플레이북: 실제 SID/rev·ACK/HTTP·유효 진단/분류 오탐/판정 주체를 구분한다. 상태 코드나 ATT&CK metadata만으로 침해를 단정하지 않는다. SHA를 지정한 고정 경로로 다운로드하고 bytes가 바뀌면 409로 중단한다.
- 기존 사건 보고서: 같은 후보 ID/근거·최신 결속 여부·playbook hash·향후 수용 기준을 연결한다. 전체 이력은 API에 보존하고 Markdown에는 최근 최대16건을 표시한다. POST 성공 응답의 최신 보고서를 화면·다운로드에 반영한다.

웹은 PLAYBOOK_UPDATE만 허용한다. 진단의 DETECTION_TUNING 후보는 Wazuh 분류 경계를 검토하는 제안이며 이미 적용된 분리를 중복 배포하지 않는다. [TUNE002](../../evidence/EV-TUNE-002/metadata.md)의 3→0/info3→3/SYN1→1은 기존 관측이다. 향후 수용 기준을 새 검증 결과로 표시하지 않는다.

## 복구·원 자료

합성 fixture 수정 전 추가1개 사본과 SHA는 `preimage-supplement-01.private.json`에 별도 보존했다. 원11개 manifest는 수정하지 않았다.

변경 전 11개 파일의 사본과 SHA를 `runtime/intelligence-feedback-2026-11-26/preimages-manifest.json`에 보존했다. private 폴더·후보 폴더는 SYSTEM/Administrators/현재 사용자 FullControl의3 ACE 범위다. 롤백은 소유한 loopback preview를 종료하고 신규 설정을 해제한 뒤 변경 파일만 사본으로 돌린다. 기존 dirty 변경·sealed 증거·live 검토 journal·모델 cache·이전 FAIL을 삭제하지 않는다. 후보는 적용 기능이 없으며 복구를 위해 삭제할 필요가 없다.

[AI002](../../evidence/EV-AI-002/metadata.md)의 웹 v4와 [AI003](../../evidence/EV-AI-003/metadata.md)의 진단 v6 원 요청/응답을 재사용한다. 진단 v6는 검토 문장 선택의 한정 인수이며 자유 요약 능력 증명이 아니다. API/화면 검사에 새 native 모델 호출이 필요하지 않다.

## Phase Result

Phase: 보존 실측 검토의 개선 후보·보고서 연결. Status: **PASS — 해당 두 보존 사례의 로컬 기능 범위만**.

### Completed

기존 플레이북 정합화, 명시적 과거 출력 읽기, 최신 검토/후보의 불변 저장·조회, 동일 보고서·화면 연결을 구현했다. 웹 PLAYBOOK_UPDATE1건과 진단 DETECTION_TUNING1건을 실제 기존 원 자료에 연결했다. 같은 요청은 같은 후보로 보존되며 원 사건·모델 출력·live 검토 journal은 그대로다.

### Runtime Values

새 모델 실행·추론·다운로드·VM/NIC/서비스 변경0. 별도 loopback preview `127.0.0.1:8872`의 lifespan은 off이고 현재 수집 설정은 없다. 소유 launcher PID34320→server PID29920을 관측했다. 11434 listener는 없었다. Chrome은 해당 별도 세션만 사용 후 닫았다.

### Tests

구현 묶음 뒤 최초 영향 pytest는 **371PASS/4FAIL/1SKIP**이다. 실패4건은 오래된 합성 fixture의 UNRESOLVED가 현재 source-review 계약의 BENIGN/진단 분류 FALSE_POSITIVE와 충돌한 것이었다. 정책을 완화하지 않고 합성 fixture와 진단 입력의 판정 주체 assertion을 갱신했다. 해당 파일·시각 파싱 보완 store 재검사 **48PASS**이며 최초 실패 출력도 보존했다. SKIP1은 Windows의 symlink 생성 권한 부재다. 최초 묶음과 후속 검사를 중복 합산하지 않는다.

신규7파일 Ruff 검사 통과. 기존 source-preparation fixture를 제외한 최초 영향 검사들은 통과했다. 보존 실제2사례의 로컬 API는 원 요청/응답/input·최신 ACCEPT 대조, create/repeat, SHA playbook 다운로드, case/report 동일 Markdown, 원본 불변을 확인했다. 별도 새 프로세스에서도 두 후보를 CURRENT로 재열람했다. 실제 Chrome에서 두 사례 각각 유형 선택→명시 보존→같은 후보1건→보고서의 후보 ID 반영을 확인하고 화면을 남겼다. 앱 JS 오류는 없었고 favicon404만 기록됐다. 합성 검사와 보존 자료 재열람은 새 모델·트래픽·탐지 인수와 구분한다.

최초 수집 뒤 추가된 최신 초안/생성 중의 이전 ACCEPT 재사용 금지2개 검사는 별도 **2PASS**로 확인했다. 최초 묶음에 포함된 것으로 합산하지 않으며 해당 JUnit도 보존했다.

### Evidence

[EV-INTEL-001](../../evidence/EV-INTEL-001/metadata.md)의 선택 관측·화면·artifact manifest와 private receipt/JUnit·출력·source snapshot을 연결했다. 기존 AI002/AI003·TUNE002는 각각 기록된 범위만 유효하다.

### Issues

원장9 최소 PASS/5 BLOCKED·전체 SIEM/ANALYSIS/TUNE/E2E/Release 상태를 유지한다. native Wazuh GUI의 인증/제어 반환·현재 reader 재검토·ADR018 저장 활성화는 별도 의존 작업이다. suricatasc 차단은 해당 서비스 전환에 한정한다.

### Changes

원본 사건·보존 모델 출력·기존 FAIL·원장·승인 모델/runtime·VMware 구조·고정 버전 변경 없음.

### Git

Branch: main. Commit/SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이번 stage/commit/push 없음.

### Gate

개선 후보·보고서 기능: PASS — 두 보존 사례 로컬 기능만. 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 9 최소 PASS/5 BLOCKED 그대로다. 정식 gate 승격 없음. IMPLEMENTATION IN PROGRESS.

### Next Phase

묶음 확인 후 별도 Core 작업은 native Wazuh의 정확한 기존 문서 ID 화면 대조부터 진행한다. 진단 튜닝을 반복하거나 신규 검증 도구를 공통 선행조건으로 확장하지 않는다.
