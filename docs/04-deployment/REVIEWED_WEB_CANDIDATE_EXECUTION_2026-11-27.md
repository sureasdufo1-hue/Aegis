# 새 웹 사건의 검토된 브리핑 → 개선 후보

2026-11-27 KST. 사용자 다음 작업에 따라 [설계](../03-design/REVIEWED_WEB_CANDIDATE_2026-11-27.md)의 같은 사건 검토 기반 후보 등록을 구현했다. 원문 저장 인수·새 모델 실행·룰 적용을 추가하지 않았다.

## Phase Result

Phase: 새 웹 native 브리핑/검토·플레이북 후보·사건/업무 보고서 연결.
Status: PASS — 이 구현과 아래 보존 실측 사건의 실제 후보 등록 범위.

### Completed

BriefingImprovementService는 현재 등록된 CaseBriefingService에서 같은 사건의 native 초안·현재 입력·최신 검토를 읽는다. canonical draft/input/proof·승인된 모델 신원·검토 entry digest·원 인텔리전스 카드·플레이북 SHA를 결속한다. 생성/검토와 같은 서비스 잠금 안에서 등록하고 보고서도 같은 잠금에서 AI/후보 상태를 구성한다. 브리핑 서비스가 바뀌면 기존 후보 서비스 연결을 해제한다.

CaseFeedbackStore의 schema1/불변 파일 포맷·동일 입력의 동일 ID는 유지하고 trusted allowed_case_ids만 선택적으로 받는다. 기본 범위와 ReviewedAIArchive/CaseAIReviewStore는 이전 두 사건 그대로다. 새 웹 사건은 전용 PLAYBOOK_UPDATE/웹 플레이북/새 웹 템플릿을 사용하며 진단 템플릿으로 빠지지 않는다. 입력/초안/검토/실행 근거 불일치는 등록을 막고 원천/플레이북 변경 시 이전 후보는 STALE이다. 새 POST는 그 시점의 서버 근거로 평가한다.

기존 후보 영역·API와 업무 후속 패널을 연결했다. legacy AI 분석 허용 목록은 넓히지 않았고 새 브리핑의 읽기/생성/검토 중 후보 근거를 무효화한다. 화면의 실제 초안/ACCEPT ID가 서버 basis와 맞아야 후보를 보존할 수 있다. 실패한 쓰기를 자동 재제출하지 않는다.

### Runtime Values

실제 콘솔: http://127.0.0.1:8878/#work. 소유 앱을 확인 후 교체했고 PID17468/loopback8878에서 시작 시 실제 native basis AVAILABLE·writable=true·후보0건을 확인했다. 기존 등록 자료 실행기와 원 업무 journal을 재사용하고 새 private 후보 폴더를 기존 클래스에 명시했다. 폴더 허용 ACL은 SYSTEM/Administrators/현재 사용자3개다.

| 항목 | 실제 결속 값 |
|---|---|
| 사건 | web-sql-20261126-01 · 보존 실측 |
| 후보 | 98cc02215eaeaaf774d0ea4bbac52319ffae3057a01250796d0ba96fc74cc8bd |
| 종류/상태 | PLAYBOOK_UPDATE · PROPOSAL_ONLY · applied=false |
| 초안 | 310dd046cfde906555b045b9ee551bb78c72b25ebd7ce0aa398603f1636198b5 |
| 검토 | 99574e6a-38f8-4aed-ab97-08bd803db883 · ACCEPT · LOCAL_SELF_REPORTED |
| 플레이북 | playbooks/03_web_attack_investigation.md, SHA3ac2fadcaefec2a3e61223eaa97eb11bc7d356b0a6ec589749c81acb58d078e1 |

미확인 자산은 이 등록 경로에 포함하지 않는다. 업무는 기존2건/7개정 그대로이며 웹4/CLOSED와 Debian3/WAITING, 중요도/노출 UNKNOWN을 유지했다. 후보는 향후 조사 절차의 제안이고 실제 룰 변경·재시험·운영 승인·지식 승격이 아니다.

VMware4VM/3zone/무L3 패시브 Sensor, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K를 유지했다. VM·네트워크·IDS/SIEM·모델 서비스 변경/재시작·새 추론은 없다.

### Tests

구현 묶음 후10개 시험 파일의 첫 관측은157PASS/2FAIL이었다. 두 신규 UI 시험이 이미 요청한 두 번째 GET의 비동기 완료 전에 결과를 읽는 하네스 문제를 확인했다. 대기를 실제 Node 이벤트 루프1회로 고쳤고 제품 코드는 바꾸지 않았다. 후속 신규10개는 모두 PASS이며 testcase별 최신 합계는 **159PASS/0FAIL/0SKIP**다. XML01/02를 모두 보존하고 반복 실행 수를 더하지 않는다.

합성 fixture로 native 최신 검토/초안/input/proof·source/playbook drift·허용 범위·등록 종류·GET 무변경·legacy 호환·보고서 prefix·동시 쓰기/화면 갱신을 검사했다. 이는 실제 모델 품질·탐지 성공의 인수 수가 아니다. 구문 검사와 대상8개 Python 파일 Ruff는 통과했다. import 정렬2건을 수정했고 app.py의 기존 Ruff23건은 같은 진단 집합으로 유지했다. 기존 Starlette/httpx 경고 때문에 패키지를 바꾸지 않았다.

### Evidence

[EV-INTEL-007](../../evidence/EV-INTEL-007/metadata.md)에 실제 후보 등록·재조회·보고서/업무 연결·영향 검사·보존 관측을 연결한다. 실제 브라우저에서는 새 웹 후보 POST1회만 수행했고 AI 검토·모델 생성·업무 수정·조치 쓰기는 없다.

전용 브라우저의 보존 원장은 GET24/POST1이며200응답22건·304응답3건이다. 재접속 후 같은 후보1건/CURRENT를 읽었고 화면·다운로드·API의 전체 보고서13,670B/SHA가 같았다. 업무 후속 패널은 후보0→1과 같은 향후 기준을 표시했다. 확인 브라우저는 종료하고 앱은 유지했다. 별도 최종 GET4건은 이 브라우저 원장과 구분한다.

별도 최종 GET4건과 private 후보 파일을 대조해 같은 candidate/source/draft/input/proof/review/playbook을 확인했다. 사건·선택 경보·근거·인텔리전스·AI 브리핑 객체는 변경 전과 같다. 기존 AI 포함 보고서12,003B/SHA `be6458e94dffffb94ba2b75f3abee9ca72855f14d06851e5f41581d9261eabf0`는 정확한 prefix이고 새 후보 부록을 붙인 보고서 SHA는 `b71f4aa26e47ac2c16790ec13bd07447ab298361b2beab5984f2324433a090e8`다.

업무 보고서 SHA `43c66190fcf708f1cc75d34db7fe7d70246d910144a76b6a8be9af7a566c1aea`는 위 전체 사건 보고서를 정확한 suffix로 포함한다. 업무 후속 패널은 후보1건과 그 향후 기준을 읽으며 results_available=false다. 기존 자산 AI 보고서4,158B/SHA652739ce…c073와 원 업무/검토 journal2개의 SHA도 그대로다. 이전 FAIL/보존 출력은 덮어쓰지 않았다.

### Issues

현재 Wazuh 수집은 NOT VERIFIED다. 이번 한정 PASS는 현재 관제 연결·실제 플레이북 수정/룰 적용·탐지 튜닝·정상/양성 재시험·모델 전반의 품질·전체 Release로 확대하지 않는다. 기록자의 LOCAL_SELF_REPORTED 표시를 인증된 신원이나 조치 승인으로 해석하지 않는다.

### Changes

기존 후보 포맷의 선택적 범위·새 native 어댑터·명시 구성/라우팅·보고서 suffix·프론트/후속 패널을 수정했다. 변경 전9사본·보호 pin9개와 기존 INTEL006의12개 artifact가 같음을 독립 관측했다. 원 app 정의147개는 같고 예상4개 변경/3개 추가만 확인했다. 원복은 선택 코드와 소유 앱의 후보 설정을 검토해 되돌리며 새 후보·원 journal·이전 증거를 삭제하지 않는다.

### Git

Branch: main. Commit: 신규 없음. SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 dirty 작업 보존, stage/commit/push 없음.

### Gate

Gate: 같은 사건의 검토된 플레이북 제안 등록·재조회·업무/보고서 연결. Result: PASS. 이전 FAIL·정식 gate9PASS/5BLOCKED 유지. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

보존한 후보의 제안과 근거를 사용해 플레이북 변경 내용을 구체화한다. 실제 적용 후 확인은 정상/승인 양성의 조건과 기대값을 먼저 명시하고 별도 변경/재시험 단위로 수행한다.
