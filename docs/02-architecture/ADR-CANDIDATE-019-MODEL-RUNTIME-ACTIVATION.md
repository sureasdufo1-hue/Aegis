# ADR-CANDIDATE-019 — 로컬 모델·런타임 기준과 제한 활성화 선택

Date: 2026-11-26, Asia/Seoul  
Status: **HISTORICAL PROPOSAL — 승인 ADR-019로 결정됨**  
Decision authority: 사용자가 **“C안 승인: 런타임만 0.33.3 (권고)”**를 명시적으로 선택했다. 현재 적용 권위는 [승인 ADR-019](ADR-019-MODEL-RUNTIME-ACTIVATION.md)이며 이 후보 문서가 아니다.  
Related issue: [DESIGN-ISSUE-010](DESIGN-ISSUE-010-MODEL-RUNTIME-AUTHORITY.md).

> 아래 본문은 승인 전의 비교·실행 제안을 역사로 보존한다. 본문의 “미결정/사용자 선택 대기/실행0”은 당시 상태다. C안의 정확한 승인 범위는 승인 ADR-019와 고정 lock을 따른다. 기준 결정의 승인은 서버·모델·실제 추론·품질 또는 전체 gate의 PASS가 아니며 실제 결과는 별도 실행 기록으로 인수한다.

## Context / 적용 권위

[AGENTS §2](../../AGENTS.md#2-source-of-truth) L55–79에 따라 [공식 구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) §12 L199–200·§65 L878–881·`IMP-CHANGE-001` L2323의 **Ollama0.5.x + Qwen2.5 7B-Instruct Q4_K_M**을 유지한다. [LLD](../03-design/08_LOW_LEVEL_DESIGN.md) L778의 Ollama0.1.x는 PROPOSED다.

[하위 선정서](../ai/01-model-runtime-selection.md) L7–10의 승인 선언·“최신0.33.x+”, [model-lock](../ai/model-lock.json) L7–22의 Ollama0.33.3/Qwen3.5 9B는 상위 기준을 명시적으로 대체하는 새 승인 ADR로 간주하지 않는다. 설치·manifest·코드·단위 시험·“진행”만으로 선택 승인을 추정하지 않는다. 실제 client 관측과 미검증 server/model 경계는 [연결 준비 §1](../04-deployment/LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md#1-적용-권위와-관측을-분리한다)에 있다.

## 선택안과 정확히 결정할 값

| 항목 | A — 상위 기준 유지·구체화 | B — 관측 계열을 새 기준으로 채택 |
|---|---|---|
| Runtime | Ollama **0.5.13 후보**. 실제 portable artifact 확보·pin은 미완료 | Ollama **0.33.3 후보**. 현재 관측은 client이며 server identity는 미검증 |
| Model | 공식 exact tag `qwen2.5:7b-instruct-q4_K_M` / 7B-Instruct Q4_K_M | `qwen3.5:9b` / Q4_K_M 후보 |
| Model manifest digest | 아래 Qwen2.5 공식 게시값. 로컬 weight 미확보 | 하위 lock/cache 선언 `6488c96fa5faab64bb65cbd30d4289e20e6130ef535a93ef9a49f42eda893ea7`; 현재 공식9b manifest와 차이가 있어 어느 원본을 채택할지 추가 확정 필요 |
| Runtime binary/release pin | 공식0.5.13 release와 artifact를 exact pin해야 함 | 아래0.33.3 공식 release·현재 client 읽기 관측. server pin은 별도 |
| 실제 모델 bytes | manifest 및 모든 필요한 layer의 digest/길이 검증 필요 | 같은 조건. 이름·64자 문자열·manifest 파일만으로 weight 전체를 검증했다고 하지 않음 |
| 기준 영향 | Qwen2.5 계열 유지. patch/digest와 하위 문서 정합 기록 | 상위 구현계획 §12/65·IMP-CHANGE-001 및 해당 LLD 모델/runtime 부분을 명시적으로 대체하는 승인 필요 |
| 실행 영향 | 현재 설치와 다를 수 있어 설치/교체·저장소/메모리·복귀 계획을 먼저 확정 | 기존 설치/모델을 재사용할 가능성이 있으나 실제 identity·호환성·안전성·자원은 아직 미인수 |

어느 안도 `latest`, `0.5.x` 같은 범위 pin 또는 원격 태그의 자동 갱신으로 실행하지 않는다. B는 비교4B·다른 양자화·다른 모델의 자동 선택을 포함하지 않는다. A도 상위 모델 계열이라는 이유로 특정 patch의 호환성·안전성을 추정하지 않는다.

## C — 승인 모델 유지·runtime만 변경(권고)

**Qwen2.5 7B-Instruct Q4_K_M/context8,192를 유지하고 Ollama runtime만0.33.3으로 명시적으로 대체**한다. 이는 아직 제안이며, 사용자 승인 전 상위 `v0.5.x` 기준을 변경하지 않는다.

| C에서 고정할 항목 | 근거 / 미완료 경계 |
|---|---|
| Runtime 후보 | 공식 Ollama0.33.3 release, commit `b79067b`. 현재 Windows client는0.33.3으로 관측됐으며 실행 파일을 덮어쓰지 않음 |
| 현재 client 읽기 관측 | 36,912,520B / SHA `e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5`, Authenticode Valid / Ollama Inc. Root가 읽기 전용으로 확보한 파일 관측이며 server 가동·모델 로딩 증명이 아님 |
| Model exact tag | `qwen2.5:7b-instruct-q4_K_M` |
| 공식 manifest | 858B / SHA `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`. 공식 게시 metadata이며 로컬 weight 검증 아님 |
| 게시 model bytes/digest | 4,683,073,952B / `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730`. manifest SHA와 구분하고 실제 취득한 model/config/layer를 각 기대 길이·digest로 확인해야 함 |
| 추가 취득 | 승인 후 위 exact 모델1개. 주 model4,683,073,952B(약4.683GB, 십진 단위)와 아래 고정 config/보조 layer만 local cache에 취득. 현재 취득0·weight 검증0 |
| 실행 범위 후보 | 필요한 경우에만 본 작업이 소유하는 exact-loopback serve 수명, 기존 분석 전용 provider, 두 보존 사건 각1회. 기존 daemon·VM·IDS/SIEM 제어는 포함하지 않음 |
| 복귀 | 기존 Ollama 설치/runtime과 Qwen3.5/다른 cached 모델은 그대로 보존. 작업 session/env/provider를 원래 값으로 복귀하고, 본 작업이 시작한 서버만 exact PID/시작 신원에 결속된 절차로 종료. 새 모델 cache도 보존하며 prune/삭제·기존 프로세스 강제 종료 없음 |

C는 A처럼 이전 portable runtime을 새로 가져오거나 현재 runtime을 교체하지 않는다. B처럼 모델 계열을 Qwen3.5 9B로 바꾸지도 않는다. 따라서 **승인 모델을 유지하면서 실제 설치 변경을 줄이는 C를 권고**한다. 이는 추론 품질·처리 성능·수용 자원·보안 PASS를 뜻하지 않는다.

공식9b manifest의 현재 게시값이 cached `6488…`와 다르다는 관측은 B의 정체성을 다시 확정해야 할 이유다. 원격 태그와 과거 cache의 차이만으로 변조·손상이나 어느 쪽의 승인 여부를 판정하지 않는다. B를 선택하면 old cache/새 게시값 중 exact 목표와 layer를 별도로 결정해야 한다.

## 공식 근거와 실행 전 남은 확인

Root가 확보한 [공식0.33.3 release](https://github.com/ollama/ollama/releases/tag/v0.33.3)·[공식0.5.13 release](https://github.com/ollama/ollama/releases/tag/v0.5.13)·[공식 Qwen2.5 tag](https://ollama.com/library/qwen2.5:7b-instruct-q4_K_M)의 metadata를 비교안에 사용한다. [exact 공식 registry manifest](https://registry.ollama.ai/v2/library/qwen2.5/manifests/7b-instruct-q4_K_M)는2026-11-26T04:12:18.262507Z에 HTTP200으로 수집됐다. Content-Length858은 있었고 Docker-Content-Digest/ETag header는 없었다. 본문의 SHA를 독립 descriptor로 보존했다.

공식858B manifest의 고정 내용은 다음과 같다. 아래는 **취득할 원본의 기대값**이며 모델 blob 취득·검증 결과가 아니다.

| 원본 종류 | bytes | SHA-256 |
|---|---:|---|
| config | 487 | `2f15b3218f0552c60647ce60ada83632d2c09755b16259b13e3e4458e9ae419d` |
| model layer | 4,683,073,952 | `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730` |
| system layer | 68 | `66b9ea09bd5b7099cbb4fc820f31b575c0366fa439b08245566692c6784e281e` |
| template layer | 1,482 | `eb4402837c7829a690fa845de4d7f3fd842c2adee476d5341da8a46ea9255175` |
| license layer | 11,343 | `832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e` |

config/layer 합계는4,683,087,332B이고 manifest858B를 더한 게시 payload 합계는4,683,088,190B다. 기존 cache 공유·HTTP/TLS overhead·임시 작업 공간이 있어 이 합계를 실제 전송량이나 필요한 디스크 여유로 주장하지 않는다. 다운로드 전에 별도의 실제 작업 여유를 확인한다.

Root의 보호된 수집 원문은 아래 정확한 파일로 구분한다. 이는 ignored/private 검토 입력이며 공개 모델 데이터나 새 실행 증거가 아니다.

| 보존 파일 (`runtime/model-integration-2026-11-26/`) | bytes / SHA-256 |
|---|---|
| `official-metadata-research-01.private.json` | 3,885 / `23a6ec04c1b884a66b2baeedeefe81404650d9bf4e2f85b5f3e49bc83c9e7356` |
| `qwen2.5-7b-instruct-q4_K_M.manifest-01.private.json` | 858 / `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e` |
| `client-package-review-01.private.json` | 668 / `eb8cf8e4b8945d9edd4ce9320194782d9dc23f7a06bb4b1132f94fb5286481e9` |

client package 검토의 관측 시각은2026-11-26T04:11:15.0863878Z다. Authenticode Valid는 위 파일의 서명 관측이며, 공식 release archive와 설치 파일 member 전체를 비교했다는 뜻이 아니다. 공식 [0.33.3 API types](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/api/types.go)·[generate handler](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/server/routes.go)는 옵션/JSON 처리 검토의 근거이며 실제 provider/model 호환 시험과 구분한다.

적용 전 exact runtime/model의 JSON schema·context8,192·num_predict1024·temperature0.1·think=false 지원/차이, manifest 전체 layer/config 목록·라이선스, 실제 listener/server 버전과 자원을 확인한다. 차이를 발견하면 자동 옵션 변경이나 runtime 업그레이드를 하지 않고 명시한다. 현재 모델 취득·서버 기동·추론은0이며 C도 사용자 ADR 승인 전 실행하지 않는다.

## C 승인에 포함할 정확한 한 차수

이 항목은 사용자에게 적용 전에 보여줄 실행 범위이며 아직 실행 승인이 아니다. [AGENTS §25](../../AGENTS.md#25-change-management)의 기준 변경 절차와 사용자의 “변경이 필요하면 근거·권고를 적용 전에 제시” 지시 때문에 C의 runtime 기준 변경을 먼저 명시적으로 선택해야 한다.

1. 승인 후 고정 manifest와5개 config/layer 원본에 해당하는 **Qwen2.5 모델1개만** local cache로 취득한다. 기존 설치 runtime의 교체·재설치·업그레이드·다운그레이드나 Qwen3.5 갱신/삭제는0이다.
2. 각 취득 파일의 전체 길이·SHA와 기존 client 파일 신원·버전을 확인하고 현재 listener/process를 읽는다. 파일 불일치·외부 listener·foreign server 충돌이면 중단하고 추론하지 않는다.
3. 서버가 필요한 경우 본 작업에서 시작한 exact-loopback 소유 serve만 한시적으로 사용한다. 추론 전에 native server의 PID/시작 신원·server version0.33.3 및 exact tag/manifest digest를 확인하며 `/api/tags` 이름 일치만으로 대체하지 않는다. 기존 서버/프로세스를 강제 종료·교체하거나 외부 바인딩을 열지 않는다. 승인 이전에는 서버 시작 요청0이다.
4. 구현 묶음과 위 신원/원본 결속이 완료된 후 두 보존 사건에 **각1회, 총2회** bounded 분석 호출을 진행한다. 자동 fallback·다른 모델·재제출·원문/자격증명 전송·도구/승인/조치는0이다. 읽기 전용 metadata 확인은 추론 호출로 세지 않는다.
5. 성공·실패 원문과 미검토 초안을 보존한 뒤 session/env/provider를 시작 전 상태로 복귀한다. 작업이 시작한 서버가 있으면 같은 소유 PID/시작 신원에 결속된 종료 절차를 수행하고, 본 작업이 시작하지 않은 서버는 중지하지 않는다. 모델 cache와 현재 Qwen3.5/runtime은 보존한다. 불확실한 종료/복귀를 성공으로 표시하거나 반복 제어하지 않는다.

## 세 안에 공통인 적용 범위

- 기존 Windows native dashboard/backend→exact `http://127.0.0.1:11434`의 로컬 분석 경로만 사용한다. VMware·4VM/3zone·IP·passive sensor 및 고정 IDS/SIEM/ATT&CK 버전을 바꾸지 않는다.
- 새 LLM framework·VM·vector DB·cloud provider·외부 endpoint·공개 바인딩·Docker-to-host 우회는 추가하지 않는다. 승인된 두 문서의30일/case 범위·hash·지식 검토와 원 사건 판정을 유지한다.
- 기본 provider disabled·명시 모델 선택·Mock 자동 fallback 금지·도구/승인/방화벽 조치0·미검토 초안 표시를 유지한다. 선택안 승인을 임의 설치·다운로드·기동·다른 모델 활성화의 포괄 승인으로 확대하지 않는다.
- 변경이 필요한 exact 대상·사본·자원·복귀·첫 두 사건의 실행 명세를 적용 전에 구체화한다. 사용자가 승인한 안과 명시 실행 범위 안에서만 진행하며, 새로운 범위가 생기면 적용 전 그 차이를 제시한다.

## 구현 묶음 뒤의 한정 인수

기존 [연결 준비 §2–4](../04-deployment/LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md#2-재사용할-연결-경로)의 bounded provider를 재사용한다. 구현·설정/신원 결속을 마친 후 한 차수로 다음을 확인한다.

1. 선택된 exact runtime/client/server 및 모델 manifest/layer identity, 로컬 listener·자원과 승인 실행 범위를 먼저 확인한다. 불일치면 추론하지 않는다.
2. 기존 resolver가 재검증한 `web-sql-20261125`, `diagnostic-20261124`를 각각 사례 전용 지식으로 준비하고 모델에는 허용된 facts·근거 ID·unknown·기존 review만 전달한다.
3. 두 실제 추론의 요청/응답·모델/프롬프트/지식 identity를 보존한다. 기존 사건 판정을 덮어쓰지 않고 인용의 존재와 의미적 지지를 구분해 실제 검토자가 검토한다. 사람 검토를 가정하지 않는다.
4. 웹 BENIGN과 SQL 성공 미확인·ACK≠요청 전체, 진단 BENIGN과 분류 FALSE_POSITIVE가 유지돼야 한다. 자동 승인/실행·지식 승격·외부 전송은0이다. timeout/invalid JSON/불일치는 중단하고 다른 모델로 자동 재시도하지 않는다.

이번 선택·한정 모델 시험은 native Wazuh GUI·전체 원문 저장/ADR018·서비스 auth 배포·전체 catalogue/AI 성능·SIEM/TUNE/E2E/Release의 미완료를 대신하지 않는다. `suricatasc` 서비스 경로의 차단을 독립 사건 카드·보고서·지식 준비의 전역 정지 조건으로 만들지 않는다.

## Decision / 실행 상태

선택: **미결정**. 승인자·승인 시각·선택 안·exact 기대값·근거 참조는 사용자 결정과 실제 근거 후 기록한다. 본 초안 작성의 설정 변경·설치·pull·서버 기동·모델 추론·시험 실행은0이다. 기존 상위 기준과 역사 lock·관측·실패 기록을 보존한다.
