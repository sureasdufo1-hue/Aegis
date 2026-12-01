# 조사 업무와 근거 기반 우선순위 실행

Date: 2026-11-27 KST. 사용자 승인1–2단계의 [설계](../03-design/INVESTIGATION_WORKFLOW_2026-11-27.md)를 기존 관제 콘솔에 구현했다. 원문 저장/재조회 인수로 돌아가지 않고 묶음 완성 후 영향 경로를 확인했다.

## Phase Result

Phase: 조사 업무 큐·근거별 우선순위·기존 사건/자산/AI/보고서 연결.
Status: PASS — 이 로컬 기능과 아래 보존 자료의 실제 화면/저장 경로에 한정.

### Completed

‘조사 업무’ 메뉴와 대시보드의 실제 업무 요약을 추가했다. 선택한 등록 사건 또는 단일 출처의 자산에서 업무를 명시적으로 만들고 미착수→조사 중→추가 확인→조사 종료를 기록할 수 있다. 담당 표시·다음 작업·사유·종료 요약·개정 이력을 보존한다. 다른 보존 사건은 자동 등록하지 않는다.

WORK_PRIORITY_V1은 생산자별 판정·근거 참조·분석가 제공 중요도/노출에서 권고 사유와 누락 기준을 계산한다. AI 점수나 악성 확률은 생성하지 않는다. 미확인 자료는 원천 재확인, 미확인 중요도/노출은 조사 맥락 확인으로 표시한다. 자동 취약점 판정에 반대하는 수동 판정은 확정 신호로 올리지 않고, 후보 이미지 VEX도 현재 배포/침해로 해석하지 않는다. 활성 업무를 우선 표시하며 종료 업무를 뒤에 둔다.

기존 사건/자산/보존 AI로 돌아가는 링크와 별도 업무 보고서를 연결했다. 처음부터 #work로 들어온 경우에도 선택한 업무와 정확히 일치하는 자산/출처만 기존 자산 로더에 전달한다. 원천 해시가 바뀌거나 조회되지 않으면 화면 권고는 원천 재확인이며 이전 권고는 이력에 남는다. CURRENT는 보존 원천과의 해시 일치이고 현재 수집을 뜻하지 않는다.

### Runtime Values

실제 화면: http://127.0.0.1:8878/#work. 기존 등록 자료 실행기를 재사용하고 소유한 loopback 앱만 재시작했다. 최종 실행은 run02/PID30084이며 업무2건을 읽어 시작했다. VM·네트워크·IDS/SIEM·모델 서비스는 변경/재시작하지 않았다.

| 실제 등록 대상 | 자료 범위 | 최종 업무 | 개정/이력 | 권고 |
|---|---|---|---|---|
| web-sql-20261126-01 | 보존 실측 사건 | CLOSED | 4/4 | CONTEXT_REVIEW |
| assessment-debian-1ec96d5f | 출처 미확인 자산 | WAITING | 2/2 | SOURCE_REVIEW |

두 작업 모두 중요도/노출은 UNKNOWN이고 기록자는 ‘Codex 위임 조사 기록’/LOCAL_SELF_REPORTED다. 웹 업무 종료는 사용자가 지시한 화면/업무 흐름 확인의 종료이며 새 공격 분석·위험 해소 판정이 아니다. 원 사건 BENIGN/분류null은 그대로다. Debian의 원천 실측성이나 실제 취약점 여부를 새로 확정하지 않았다.

전용 private JSON journal은 현재 사용자·SYSTEM·Administrators만 허용하는 ACL 폴더에 두었다. 업무256개/개정512개/2MiB 한도, 배타 잠금·원자적 교체·해시 체인·expected_revision을 사용한다. 작성자/담당은 자기 신고 표시이며 인증된 신원이나 역할 권한이 아니다. 쓰기 경합/불확실한 응답 뒤 자동 재제출하지 않는다.

VMware4VM/3zone/무L3 패시브 Sensor, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K를 유지한다. 승인 lock/catalog·workspace.js·정식 gate·이전 증거는 보존했다.

### Tests

최신 관측을 testcase identity별로 합치면 **264 PASS/0 FAIL/1 SKIP**다. 합성 fixture로 store/API/UI/영향 경로를 검사한 값이며 실제 공격/모델/전체 E2E 성공 수가 아니다. 반복 실행을 추가 검사 수로 합산하지 않았다.

처음 store/API/UI는70PASS/1SKIP, 기존 영향은186PASS였다. 추가 수동 판정/정렬 검사에서2FAIL을 관측했다. 수동 판정 값 ‘NOT VERIFIED’를 JSON key로 투영해 안전 필드 계약이 거부한 원인을 값/건수 배열로 수정했고 후속27PASS를 확인했다. 마지막 직접 업무→자산 이동은 신규4개와 기존11개로15PASS였다. 이전2FAIL XML은 보존한다.

SKIP1은 Windows 시험 계정의 symlink 생성 권한 부족이다. 이를 PASS로 세지 않는다. 실제 private ACL은 별도로 확인했다. Python/Node 구문과 대상 Ruff는 통과했으며 기존 Starlette/httpx deprecation 경고 때문에 패키지를 바꾸지 않았다.

### Evidence

[EV-INTEL-005](../../evidence/EV-INTEL-005/metadata.md)에 실제 desktop/mobile·브라우저 요청·재시작 보존·원 보고서 대조·독립 코드/보존 관측을 연결한다. 최초 journal0건에서 명시적 POST6건으로2업무/6개정을 만들었고 workflow 이외의 원 판정·AI 검토·모델·조치 POST는0이다. 이는 Lab 탐지 경보6건을 새로 만들었다는 뜻이 아니다.

브라우저 재접속과 소유 앱 재시작 뒤 개정/이력4/4·2/2가 같았다. 재시작 전후 journal SHA는 `b2fd157a2dfb8f9c582090d4661eff3722c7adf61b86e5208d8225b8023ffbb4`로 같고 최종 확인 GET6건은 journal을 바꾸지 않았다.

원 사건 객체/AI/보고서는 유지됐고 사건 원 보고서 SHA는 `be6458e94dffffb94ba2b75f3abee9ca72855f14d06851e5f41581d9261eabf0`다. 종료 개정4 업무 보고서 SHA는 `d8a4cd97f76c755c34df8d6f87b92e5352ee9a90e77742a5ffc87376aa899d4f`이며 동일 원 보고서 bytes를 포함한다. 자산의 기존 AI 보고서도4,158B/SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`와 같다. 새 모델 생성·AI 검토 제출·운영 승인·지식 승격은 없다.

업무 화면은 별도 로컬 범위로 표시하고 불필요한 현재/보존 필터를 숨긴다. 현재 조회 미확인에서는 기존 경보/사건은 --, 과거 막대/사례로 대체하지 않으며 업무 요약2건은 별도로 남긴다. 모바일390px에서 업무 표는 내부 가로 스크롤을 사용하고 메뉴 Escape/초점 복귀·모션 감소를 확인했다.

재시작 후 별도의 차가운 #work 진입에서 미리 자산을 열지 않고 Debian 업무→원 자산을 한 번 확인했다. canonical ID와 unverified 출처를 유지하고332건 중 처음12건·AI 생성 제어0을 표시했다. 이 별도 관측은 GET10/POST0이며 앞선6회 쓰기를 반복하지 않았다. 확인 브라우저는 종료하고 앱은 유지했다.

### Issues

현재 Wazuh reader는 NOT VERIFIED이며 현재 관제 연결이나 경보0건을 주장하지 않는다. 이 기능의 한정 PASS로 기존 정식 gate나 전체 Release를 변경하지 않는다. 실제 신규 공격·실제 중요도/외부 노출 입력·인증된 다중 사용자 협업·모델 재추론은 이번 인수 범위가 아니다.

초기 업무 화면이 보존 자료 안내를 상속한 문제를 로컬 업무 안내로 수정했고 초기 화면도 남겼다. 기존 favicon404와 앱 JS/CSP 오류를 구분한다. 브라우저 마지막 재접속에서는 앱 오류/경고0이었다.

### Changes

새 store/API/독립 renderer와 관련 시험을 추가하고 app router·정적 allowlist·console/template/CSS를 연결했다. 기존 사건/자산 resolver·원 보고서·AI 생성/검토·조치 경로·이벤트 계약은 유지한다. HTTP는 원천 facts·원천 hash·journal path·모델 설정·판정/승인을 받지 않는다. 동일 origin/숫자 loopback과 명시적 로컬 검토 header·JSON 계약을 적용했다.

변경 전10파일과 보호 pin8개를 보존했다. 독립 관측에서10사본/8pin과 기존 sealed artifact177개를 대조했고 후기 코드 변경은 별도 addendum으로 남겼다. 원복은 해당 사본과 diff를 검토해 코드/앱 설정을 되돌리는 방식이며 업무 journal을 지우지 않는다. 보호된 runtime에는 원 JUnit·원 API bytes·사본을 두고 공개 증거에는 제한된 메타데이터만 복사한다.

### Git

Branch: main. Commit: 신규 없음. SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 dirty 작업을 유지했고 stage/commit/push하지 않았다.

### Gate

Gate: 조사 업무/설명 가능한 우선순위의 한정 구현·실제 보존 자료 UI·재시작 보존. Result: PASS. 이전 FAIL·정식 gate9 PASS/5 BLOCKED 유지. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

분석가가 실제 중요도/노출 근거와 다음 조사 작업을 기록하며 사건·자산·AI 조사 흐름에서 업무 큐를 사용한다. 후속 구현은 이 업무 문맥과 기존 관련 사건을 활용한 조사 진행/개선 환류에 집중한다. 근거 없는 위험도나 자동 조치·무관한 인프라를 추가하지 않는다.
