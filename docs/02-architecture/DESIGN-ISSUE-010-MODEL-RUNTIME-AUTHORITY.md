# DESIGN-ISSUE-010 — 모델·런타임 적용 권위와 실제 연결

Date: 2026-11-26, Asia/Seoul  
Status: **RESOLVED — 모델·런타임 적용 권위 결정에 한정**  
Decision: 사용자가 **“C안 승인: 런타임만 0.33.3 (권고)”**를 선택했고 [승인 ADR-019](ADR-019-MODEL-RUNTIME-ACTIVATION.md)가 상위 runtime 선택을 정확한 범위에서 대체한다. Qwen2.5 7B-Instruct Q4_K_M/context8,192와 고정 VMware·IDS/SIEM 기준은 유지한다.

> 아래 본문은 해결 전 권위 감사와 제안의 역사다. 현재 결정은 승인 ADR-019를 따른다. 이 issue의 해결은 모델 취득·실제 서버/추론·성능 또는 전체 AI/E2E/Release의 PASS가 아니며 실행 실패와 후속 결과는 별도로 보존·판정한다. 승인 ADR와 고정 lock은 이 머리말 갱신에서 수정하지 않는다.

## Original Design

[AGENTS §2](../../AGENTS.md#2-source-of-truth) L55–68은 최신 승인 구현계획을 LLD·runtime·시험·일반 문서보다 우선하며, 기존 결정을 명시적으로 대체하는 새 승인 ADR만 예외로 둔다. L72–79는 미해결 충돌을 임의로 선택하지 못하게 한다.

| 출처와 정확한 위치 | 기록 | 적용 권위 |
|---|---|---|
| [공식 구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) L18–20, §12 L195–200 | OFFICIAL BASELINE; Ollama `v0.5.x`, Qwen2.5 `7B-Instruct (Q4_K_M)`, context8,192 | 현재 유지할 상위 기준. 정확한 runtime patch·모델 digest는 여기서 확정되지 않음 |
| 같은 계획 §65 L878–881, 변경 원장 L2323 | `qwen2.5:7b-instruct-q4_k_m`, temperature0.1; `IMP-CHANGE-001` Qwen2.5 7B `APPROVED` | 모델 계열·양자화의 승인 근거 |
| [LLD §35](../03-design/08_LOW_LEVEL_DESIGN.md#35-llm-runtime-상세설계) L776–780 | Ollama `0.1.x` **PROPOSED**, Qwen2.5-7B-Instruct-Q4_K_M.gguf, loopback11434 | `0.1.x` 제안을 상위 `0.5.x` 대신 적용하지 않음 |
| [하위 모델 선정서](../ai/01-model-runtime-selection.md) L6–10 | 2026-09-08, “사용자 승인 완료”, Qwen3.5 9B, “최신 안정0.33.x+” | 이 문구만으로 상위 기준 대체를 승인하지 않음. 상위 구현계획의 기준일은2026-09-29 |
| [하위 model-lock](../ai/model-lock.json) L4–22 | Ollama0.33.3, qwen3.5:9b, digest 및 approved_role 선언 | 비교할 선언값. 설치/서버/weight 무결성이나 변경 승인 증명이 아님 |

기존 [AI ADR-002](../ai/01-architecture-decision.md#adr-002-llm-provider-strategy--model-tiering) L16–24의 provider 추상화·사용자 지정 모델 지원도 상위 모델 선택을 Qwen3.5로 대체하는 명시적 결정은 아니다. [ADR-013](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 VMware 선택은 모델 변경을 포함하지 않는다.

## Observed Problem

현재 선언들은 `0.1.x / 0.5.x / 0.33.3`과 `Qwen2.5 7B / Qwen3.5 9B`로 다르다. 일반 “진행/실제 연결” 지시, provider 선택 가능 여부, 하위 문서의 APPROVED 문자열로 어느 쪽이 새 기준이라고 추정할 수 없다.

[VERSION-DRIFT-005](../09-troubleshooting/VERSION-DRIFT-005-OLLAMA-CLIENT-MODEL-AUTHORITY.md)는 client0.33.3과 Qwen3.5 manifest metadata 관측을 기록한다. [최신 연결 준비 §1](../04-deployment/LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md#1-적용-권위와-관측을-분리한다)은2026-11-26T02:54:07.0807046Z에 client0.33.3·ollama.exe1개·11434 LISTEN0개를 보존했다. 프로세스 역할·서버 버전·실제 로딩 모델·weight blob 무결성·추론은 **NOT VERIFIED**다. 옛 조회를 현재 상태로 승계하지 않는다.

## Root Cause

provider 구현, 하위 모델 선정/lock 선언, 실제 client 설치와 상위 승인 기준을 하나의 승인·가동 상태로 취급한 권위 혼선이다. `v0.5.x`도 실행 가능한 정확한 patch pin은 아니다. manifest digest 일치는 manifest 파일의 결속이며 모델 layer 전체의 읽기 검증을 대신하지 않는다.

## Proposed Change

- **A — 상위 기준 유지:** Ollama0.5.x 중 정확한 patch와 Qwen2.5 7B-Instruct Q4_K_M의 정확한 manifest/layer digest를 공식 근거·현재 adapter 호환성으로 구체화한다. 미정 값을 임의로 채우지 않는다.
- **B — 명시적 기준 대체:** 기존 client 관측 계열인 Ollama0.33.3과 qwen3.5:9b Q4_K_M을 새 승인 ADR로 채택하는 안을 검토한다. 하위 lock만으로 채택하지 않고 공식 지원·라이선스·전체 identity·자원을 확인한다.
- **C — runtime만 명시적 대체(권고):** 승인된 Qwen2.5 7B-Instruct Q4_K_M/context8,192는 유지하고 Ollama만0.33.3으로 변경하는 ADR을 선택한다. 현재 설치 binary를 덮어쓰지 않고 공식 exact 모델1개를 새로 확보하는 안이다. 공식 릴리스·manifest 근거와 A/B 비교는 ADR 후보019에 기록한다. 아직 사용자 선택 전이며 적용하지 않았다.
- 정확한 후보 근거와 권고를 사용자에게 제시한 후 선택을 기록한다. 결정 전 `KEEP_BASELINE`·provider disabled를 유지하며 install/pull/start/inference나 `latest` 선택을 하지 않는다.

Root의 후속 공식 근거에 따라 A의 runtime 비교 후보는 정확한0.5.13이며 C는0.33.3이다. C는 모델 계열까지 바꾸는 B보다 변경 범위가 작고, 이전 portable runtime을 따로 확보해야 하는 A보다 현재 설치를 덜 변경한다. 이 비교는 배포의 단순성에 대한 권고이며 성능·보안·메모리 PASS가 아니다. 실제 모델 weight는 아직 취득·검증하지 않았다.

공식 exact manifest는2026-11-26T04:12:18.262507Z에858B/SHA `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`로 수집됐다. 주 model layer의 게시값은4,683,073,952B/SHA `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730`다. Root의 `official-metadata-research-01.private.json`, exact manifest 원문, `client-package-review-01.private.json`의 실제 파일 이름·길이·해시와 전체 layer 목록은 [ADR 후보019의 근거](ADR-CANDIDATE-019-MODEL-RUNTIME-ACTIVATION.md#공식-근거와-실행-전-남은-확인)에 연결했다. metadata 취득과 로컬 weight 검증은 별개다.

C를 승인받은 뒤에만 모델1개를 취득하고 full blob SHA/native PID·server version/exact model tag·digest를 확인한 후 두 사건에 각1회 호출한다. 필요 시 본 작업이 시작한 서버만 종료하고 session/env/provider를 원복한다. 현재 설치 runtime은 교체하지 않으며 Qwen3.5와 모든 model cache를 보존한다. 사용자 결정 전에는 이 한정 범위도 실행하지 않는다.

## Requirement / Security Impact

VMware4역할/3zone·passive/no-L3 sensor·Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2는 어느 안에서도 유지한다. 모델 선택은 raw source/시각/공통 이벤트 계약·분석가 판정·지식 승인·자동 조치 권한을 변경하지 않는다.

현재 Windows native backend의 exact `127.0.0.1:11434` 연결 범위만 검토한다. Docker loopback을 Windows host loopback으로 해석하거나 외부 바인딩·host.docker.internal·새 sidecar로 우회하지 않는다. AI 장애는 기존 사건 조회·카드·보고서의 전역 중단 조건이 아니다.

## Test / Migration Impact

[연결 준비 §2–4](../04-deployment/LOCAL_MODEL_CONNECTION_PREPARATION_2026-11-26.md#2-재사용할-연결-경로)의 기존 provider·분석 전용 orchestrator·호출/입출력 한도를 재사용한다. 승인된 exact runtime/model에서 현재 JSON schema·context8,192·think=false 등 옵션의 호환성은 별도 확인한다. 호환되지 않으면 옵션을 몰래 바꾸거나 다른 모델/Mock으로 대체하지 않는다.

구현·연결 묶음 완성 후 실제 identity→bounded 두 보존 사건 추론→출처/인용/미확인·조치0 대조를 한 차수로 검증한다. 시작 전 실제 자원과 대상 신원을 확인하며, 실패 시 원문을 보존하고 자동 재제출하지 않는다. 설치/버전 교체가 필요한 안은 정확한 대상·사본·복귀 경계를 적용 전에 제시한다. 현재 client·기존 모델·역사 자료를 삭제하거나 하위 문서를 승인 이력처럼 소급 수정하지 않는다.

작성 결과는 권위 검토와 결정안뿐이다. 이 문서 작성으로 설정·패키지·VM·서비스·모델을 변경하거나 시험·추론을 실행하지 않았다. 실제 모델 연동·전체 AI/E2E/Release는 **BLOCKED**이며 독립 가능한 Core 작업은 계속한다.
