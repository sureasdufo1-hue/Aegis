# 실측 기반 지식2문서 등록·실모델 연결 준비 결과

Date: 2026-11-26 KST. 사용자 요청의 지식 검토·등록과 실제 모델 연동 **준비** 범위다. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: 제한된 보존 지식2문서의 검토·등록·사건 입력 준비.
Status: PASS

PASS는 아래 문서/코드·로컬 시험·실제 보존 자료의 입력 준비만 뜻한다. 실제 모델 활성화·추론·상시 앱 재배포·전체 E2E는 BLOCKED/NOT VERIFIED다.

### Completed

- [웹 표식 패킷 문맥](../06-detection/knowledge/WEB_MARKER_PACKET_CONTEXT_V1.md)과 [정상 ICMP 분류 경계](../06-detection/knowledge/DIAGNOSTIC_CLASSIFICATION_BOUNDARY_V1.md)를 기존 실측·명시적 판정과 대조했다. 웹은66B ACK/payload0과 전체 요청, 승인 시험의 BENIGN과 실제 침해를 구분한다. 진단은 BENIGN 트래픽과 당시 Wazuh 분류 FALSE_POSITIVE를 분리한다.
- [KR-20261126-01](../ai/KNOWLEDGE_REVIEW_REGISTER_2026-11-26.md)·[catalog](../ai/reviewed-knowledge-2026-11-26.json)에 실제 검토자 Codex, 사용자 위임/30일 선택, bytes/SHA/revision·원천6파일 pin을 기록했다. 사람의 추가 승인·관리자 개인키 서명·전체 tenant ACL를 받았다고 표시하지 않는다.
- 등록 효력은 `2026-11-26T02:46:44.140473Z`부터 `2026-12-26T02:46:44.140473Z`까지다(각 KST11:46:44). 자동 연장하지 않는다. 기본 store는0문서를 유지하고 앱이 이 두 문서 catalog를 명시적으로 선택한다. 사건별 준비는 정확한 case ID로 문서1건만 읽고 전역/다른 사건 scope는 거부한다.
- catalog의 publication hash·정확한2문서 집합을 코드에 결속했다. 조회마다 기존 store의 만료·범위·문서 bytes 검사를 유지하고, 변조/만료된 내용을 캐시에서 다시 사용하지 않는다. 세 등록 파일의 Git text 변환을 껐다.
- 기존 orchestrator의 준비와 실행을 분리했다. `prepare_reviewed_case()`는 provider를 선택·조회·호출하지 않고 같은 허용 facts·미확인·기존 검토와 제한된 지식 인용을 JSON으로 만든다. 실행 단계는 기존 ID/hash/version/path·초안/조치0 경계를 유지한다.
- [모델 연결 준비](LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md)·[비실행 명세](../ai/local-model-connection.preparation.json)와 `.env.example`의 비활성 설정을 준비했다. 모델·정확한 runtime·weight digest를 임의 선택하지 않았다. 기존 Windows native host 경로와 Docker container의 loopback 차이도 명시했다.

### Runtime Values

현재 코드의 독립 로컬 실행에서 등록 문서2개/청크8개를 읽었다. 기존 resolver로 보존 자료를 재검증한 뒤 다음 입력을 만들었다. 상시 서비스 재시작·현재 경보 수집이나 새 탐지 결과가 아니다.

| 보존 사건 | 원래 판정 | 분류 판정 | facts | 같은 문서의 지식 인용 | 준비 파일 |
|---|---|---|---:|---:|---:|
| web-sql-20261125 | BENIGN | null | 8 | 2청크 | 7,060B |
| diagnostic-20261124 | BENIGN | FALSE_POSITIVE | 13 | 1청크 | 6,141B |

둘 다 `model_executed=false`, `runtime_gate_verified=false`, `model_execution_status=NOT VERIFIED`다. 미확인 원사건 분석가나 새 침해/튜닝 결과를 만들지 않았다. 실제 원천 PCAP/EVE의 검토된 결속은 재사용했으며 새 native 탐지로 재명명하지 않는다.

새 읽기 전용 관측 `2026-11-26T02:54:07Z`: native `ollama --version` exit0에 client0.33.3과 실행 instance 연결 불가 경고가 있었다. CIM에는 `ollama.exe`1개가 보였고 정확한11434 LISTEN 조회는0개였다. 프로세스 역할·서버/weight 신원은 NOT VERIFIED다. 이 값을 프로세스 부재·제품 미설치나 서버 정상으로 해석하지 않았다. RAM/저장소는 단일 시점 metadata이며 모델 적합성/성능 PASS가 아니다.

### Tests

구현 묶음 완성 뒤 관련21파일/402개 회귀가 한 번에 PASS(6.39초)였다. 기존 Starlette/httpx deprecation 경고1개 때문에 패키지를 변경하지 않았다. 새 registry/orchestrator/시험의 Ruff PASS, app.py 기존11개 진단은 preimage와 동일하며 전체 lint PASS를 주장하지 않는다. Compose config exit0, 해당3파일의 Git `text: unset`을 확인했다.

그 뒤 실제 보존 자료와 등록 문서를 읽은 위2사건 입력·현재 코드 health의2문서/8청크를 확인했다. fixture 회귀와 실제 보존 자료 실행은 구분한다. 모델 추론·설치/pull·서버 기동·자동 조치·guest 변경·운영 승인 쓰기는0이다. native version 명령의 로컬 instance 확인 시도를 전체 네트워크0으로 표현하지 않는다.

### Evidence

[EV-REPO-030](../../evidence/EV-REPO-030/metadata.md), [선택 관측](../../evidence/EV-REPO-030/selected-observations.json), [artifact manifest](../../evidence/EV-REPO-030/artifact-manifest.json). private 원문/JUnit·등록 source snapshot·두 입력 JSON·현재 native metadata는 `runtime/knowledge-registration-2026-11-26/`에 보존한다.

### Issues

상위 구현계획의 Qwen2.5 7B Q4_K_M/Ollama0.5.x와 하위 Qwen3.5/client0.33.3 선언 사이 적용 권위는 [VERSION-DRIFT-005](../09-troubleshooting/VERSION-DRIFT-005-OLLAMA-CLIENT-MODEL-AUTHORITY.md)를 따른다. 정확한 runtime patch/tag/manifest·blob digest·서버 신원·실제 추론은 미확정이다. native Wazuh GUI·전체 원문 저장/ADR018·서비스 전환·전체 SIEM/TUNE/E2E/Release도 이번 PASS로 승격하지 않는다.

### Changes

문서2건·고정 등록 catalog/loader·기존 앱 연결·모델 미호출 준비 경로·비실행 명세와 관련 시험/문서를 변경했다. 새 VM·CIDR·서버·DB·모델·검증 runner는 추가하지 않았다. VMware 4VM/3zone·패시브 Sensor·고정 버전·기존 runtime 원장을 유지한다. 실제 `.env`나 운영 자격증명은 변경하지 않았다.

### Git

Branch: main. 이번 stage/commit/push 없음. 기존 SHA `3db8b8af434e824f664f72f4a31957a8afa9f00d`, dirty 변경과 과거 증거를 보존한다.

### Gate

Gate: 지식 등록·모델 미호출 입력 준비·로컬 소프트웨어/구성.
Result: PASS

실모델 활성화 및 전체 Release: BLOCKED. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

적용할 모델/runtime 권위와 정확한 버전·digest를 결정한 뒤 기존 provider의 실제 연결을 진행한다. 첫 실모델 출력은 위 두 보존 사건만 생성해 분석가가 의미적 근거를 대조하고 채택/기각 이유를 기록한다. 이번 입력 준비를 실제 추론이나 사람의 승인으로 간주하지 않는다.
