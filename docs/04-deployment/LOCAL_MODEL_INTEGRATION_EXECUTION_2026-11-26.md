# 실제 로컬 모델 연동·출력 검토 결과

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**. 모델 신원·생성 경로는 확인했으나 두 초안의 의미 적합성은 FAIL이다. 전체 AI 기능·Release는 BLOCKED다.

## Phase Result

Phase: 승인 ADR-019 C안 적용, 보존 실측2사례의 실제 모델 생성·의미 검토.
Status: **BLOCKED**

### Completed

- 사용자 C안에 따라 상위 Ollama0.5.x와 하위0.33.3의 권위를 [ADR-019](../02-architecture/ADR-019-MODEL-RUNTIME-ACTIVATION.md)로 정리했다. Qwen2.5 7B-Instruct Q4_K_M/context8,192는 유지했다. 기존 설치본0.33.3을 사용했으며 runtime 재설치·다른 모델 채택은 하지 않았다.
- [승인 lock](../ai/approved-model-runtime-lock.json)에 실행 파일·manifest·config·4개 layer의 길이/전체 SHA를 고정했다. 모델 weight4,683,073,952B도 실제 전체 읽기로 확인했다. 소유 Popen 서버의 loopback·PID/시작·실행 파일·명시 cache·server version/tag/digest를 연결하고 생성 전후 신원을 재확인했다. 다른 서버를 채택하지 않았다.
- 기존 FastAPI에 사건별 `POST/GET /api/console/cases/{case_id}/ai-analysis`를 연결했다. 입력 SHA·사건별 지식·provider 신원에 결속된 별도 `DRAFT_NOT_REVIEWED`만 반환하며 기존 BENIGN/분류 오탐·14단계 조사를 덮어쓰지 않는다. 실제 호출은 격리된 TestClient 앱 과정과 native loopback Ollama 사이에서 수행했다. 상시 dashboard 재배포나 브라우저 인수는 아니다.
- 실제 출력에서 발견된 근거 없는 T1190/T1046을 두 보존 사례의 새 응답·기존 캐시 조회에서 거절하도록 수정했다. 모델 문장이나 매핑을 삭제·보정해 성공으로 만들지 않는다. 최종 수정은 로컬 회귀로만 확인했고 추가 모델 호출은 하지 않았다.

### Runtime Values

| 항목 | 실제 값 / 범위 |
|---|---|
| Runtime | Ollama Windows native0.33.3; 실제 `/api/version` 일치 |
| Model | `qwen2.5:7b-instruct-q4_K_M`; context8,192; `think=false`; 출력 최대1,024토큰 |
| Manifest SHA256 | `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e` |
| Weight SHA256 | `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730` |
| 실행 파일 SHA256 | `e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5`; Authenticode Valid/Ollama Inc. |
| 승인 lock SHA256 | `bebc54253818cb7116d48d5206113138b5973f7e7cf9d91c7c6fed3ea5d18ba8` |
| 승인 ADR SHA256 | `0ad2e729053def5589dbb6bd740debd898123e32a1a25566f2710eb45f754882` |
| 실제 cache | `C:\Users\user\.ollama\models`; 관측 경로·비 reparse 확인, 소유 child의 `OLLAMA_MODELS`에 명시 |
| 최종 native03 서버 | PID13208, 시작 `2026-11-26T04:50:17.6329130Z`, `127.0.0.1:11434` |
| 자원 표본 | `04:50:40.793560Z` 가용 RAM12,110,565,376B, C: 여유47,568,666,624B; 지속 성능·용량 인수 아님 |

API 신원 proof는 같은 신뢰된 Python 실행과 소유 서버/cache의 결속이다. 관리자 변조 방지 sandbox나 개인키 서명을 의미하지 않는다. HTTP 응답 보존물은 decoded JSON 재직렬화이며 원 HTTP wire byte 사본으로 주장하지 않는다. `input_sha256`은 canonical provider 입력 인자 JSON의 SHA이며 provider가 덧붙인 schema/guide까지 포함한 HTTP payload SHA와 구분한다.

### Tests

**이전 실패와 최종 성공의 범위를 분리한다.**

| 실행 | 실측 결과 | 판정 |
|---|---|---|
| native01 | 실행 파일 named/FD의 Windows mode·ctime 표현 차이로 서버 기동 전에 중단. model 요청0 | BLOCKED |
| native02 웹 첫 요청 | 모델 취득 exit0/전체 SHA·신원 확인 후180초에 완성 JSON 미수신·API503. 진행 로그의585부분 토큰은 완성 출력이 아님. 진단 미호출 | FAIL — 완성 응답 |
| native03 웹 추가1회 | 사용자 추가 승인 후 동일 cache 재사용, HTTP200·`done=true`/`done_reason=stop`, 입력1,933/출력508토큰, provider 관측171.043초 | PASS — 신원·생성·분리된 초안 전달만 |
| native03 진단 최초1회 | HTTP200·`done=true`/`done_reason=stop`, 입력1,973/출력459토큰, provider 관측174.463초 | PASS — 같은 한정 범위 |
| native03 두 초안 의미 대조 | 아래 의미 오류를 원 사례 facts·지식·검토 기록과 대조 | FAIL |
| 사후 ATT&CK 거절 수정 | 두 사례 미승인 매핑 거절·캐시 미반환의 로컬 회귀; 실제 모델 재호출0 | PASS — 소프트웨어 범위만 |

native01의 named/FD 비교는 Windows에서 file type을 비교하고 각 API의 전후 full mode/ctime을 각각 유지하도록 수정했다. 길이·실제 전체 SHA·파일 identity 조건을 완화하지 않았다. native02의 dispatch 뒤 실패는 `model_executed=null/execution_outcome=UNKNOWN`으로 보존했다. 실행0으로 바꾸거나 자동 Mock/재시도를 하지 않았다.

native03은 사용자가 별도로 선택한 **웹 추가1회·진단1회, 각 최대300초, 추가 pull0**이다. 전체 생성 요청은 웹2·진단1이다. `analysis-only-v3-compact`로 분량을 줄였고 모델·runtime·고정 SHA는 동일하다. native03 receipt의 PASS는 명시된 `LOCKED_NATIVE_GENERATION_AND_SEPARATE_API_DRAFT_ONLY_NOT_SEMANTIC_REVIEW_OR_RELEASE` 범위다.

**실제 출력 의미 검토**

| 사례 | 실패한 주장 / 근거와의 차이 |
|---|---|
| 웹 | 모델이 승인된 의도적 HEAD 표식 탐지를 오탐으로 서술했다. 원 BENIGN/분류null 및 등록 지식의 “의도한 표식 탐지를 FALSE_POSITIVE로 부르지 않는다”와 충돌한다. 공식 행위 매핑 미확인이라고 쓰면서 T1190도 부여했다. |
| 진단 | 분석가의 분류 FALSE_POSITIVE를 Wazuh 자체 판정으로 잘못 귀속했다. 모델에 PCAP 본문을 주지 않았는데 파일 크기에서 “이상 없음”을 주장했다. 정상 ICMP에는 매핑하지 않는다는 지식과 달리 T1046/Port Scan/LOW를 부여했다. |

Codex 근거 검토 결과 두 초안은 **채택하지 않는다**. 원본 응답은 private 보존하며 사람의 검토 승인·판정 변경·지식 승격으로 기록하지 않는다. 중국어 출력과 `summary=null`도 관제 사용성의 보완점이다. 한국어 요구는 당시 prompt에 없었고 null 요약은 허용 schema이므로 이 두 항목 자체를 계약 위반으로 꾸미지 않는다. 의미 FAIL은 위 실측 근거와 충돌하는 주장에 근거한다. 참조 ID가 실제로 존재하는 검사만으로 의미적 지지를 보장하지 못한 것이 확인됐다.

구현 묶음의23파일/452회귀 후, 실제 발견 결함에 영향받은28·1·29·85·41·20검사를 각각 수행했다. **중복 집합이므로 합산하지 않는다.** 마지막41은 orchestrator/새 매핑 경계/사례 API, 마지막20은 GET 캐시 보완을 포함한다. JUnit과 실행 시점 소스를 보존한다. 모의 입력 검사는 실제 모델 품질 인수로 승격하지 않는다. 기존 Starlette/httpx deprecation 경고1개가 있다. 최종 핵심3파일 Ruff와 관련6테스트 Ruff는 통과했고 app.py의 기존11개 code/message는 동일하다. 전체 lint PASS는 아니다. 초기 lint는 venv의 Ruff 미설치·잘못된 테스트 경로로 실패했고, 설치된 global Ruff와 실제 경로로 정정한 결과를 별도 보존했다.

### Evidence

[EV-AI-001](../../evidence/EV-AI-001/metadata.md)의 선택 관측·artifact manifest에 전체 SHA와 경로를 연결한다. private 원본은 `runtime/model-integration-2026-11-26/`에 있다. 핵심은 `native-session-receipt-01/02/03.private.json`, 실제2응답/사례 JSON, `native-file-pin-results-03.private.json`, 소유 서버 로그·종료 관측, JUnit이다. `native-run02-source/`·`native-run03-source/`와 `final-source/`를 구분하며 사후 guard가 native03에 적용돼 있었다고 주장하지 않는다.

### Issues

두 모델 초안의 분석 품질은 FAIL, 최종 거절 수정 뒤 실제 생성·한국어 조사 요약·분석가 채택/기각의 운영 흐름은 BLOCKED다. 상시 앱/GUI·전체 ACL·AI 보안 보장·튜닝/E2E/Release는 인수하지 않는다. 기존 native Wazuh GUI·원문 저장·서비스 전환 의존성을 이 모델 실험으로 해소하지 않았다.

### Changes

변경 전 사본은 private `preimages/`와 manifest에 보존했다. 기존 provider·orchestrator·사례 API를 보완하고 승인 ADR/lock·한정 activation 모듈을 추가했다. 기존 모델/설치본을 삭제하지 않았다. `OLLAMA_NOPRUNE=1`로 시작 정리 경로를 막았지만 모든 cache 쓰기 금지를 주장하지 않는다. 기존 Qwen3.5 4b/9b manifest byte는 실행 전후 SHA가 같고 이전 weight 전체는 재검사하지 않았다.

소유 서버 PID13208은 retained handle로 종료(exit code1)했다. `2026-11-26T04:57:18.7190521Z` OS 관측에서 해당 PID/11434 LISTEN은0이었다. 사전부터 있던 PID22500은 별개로 보존했다. 테스트 과정의 provider/cache/session 환경은 복귀했고 새 모델 cache는 유지했다. 방화벽·VM·NIC·IDS/SIEM 서비스 변경, 자동 도구·승인·조치·규칙 적용은0이다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경 보존. raw 모델/응답·runtime 로그·credentials는 Git에 추가하지 않았다.

### Gate

Gate: 실제 모델 연동 전체 인수. Result: **BLOCKED**. 하위 신원·생성/전달·소프트웨어 거절 범위는 PASS, 두 native 출력 의미 품질은 FAIL이다. 정식 원장9개 최소 PASS/5개 BLOCKED·SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`는 유지한다. VMware·Suricata8.0.6·Snort3.12.2.0·DAQ3.0.27·Wazuh4.14.7·ATT&CK19.2도 유지한다.

### Next Phase

새 모델/검증 도구를 늘리지 않고 기존 두 사례의 초안을 근거별 관측·미확인·다음 조사로 더 좁힌다. 한국어·상위 분류와 분석가 판정의 귀속·본문 미수신 시 내용 판단 금지·미검증 ATT&CK 공백을 명시하고 검토/기각 UI를 연결한다. 이후 승인된 범위의 해당 사례만 다시 확인한다. 현재 승인된 생성 횟수는 모두 사용했으며 추가 모델 호출은 하지 않았다. 모델 품질 개선은 기존 Core 작업을 막는 공통 선행조건으로 확대하지 않는다.
