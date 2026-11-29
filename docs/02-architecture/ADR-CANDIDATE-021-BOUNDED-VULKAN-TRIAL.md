# ADR-CANDIDATE-021 — 고정 모델의 단회 P750 Vulkan 시험

Date: 2026-11-29 KST. Status: **DRAFT / NOT APPROVED**. Decision authority: 사용자 선택 대기.

## Context

[문제015](DESIGN-ISSUE-015-FIXED-MODEL-GPU-LATENCY.md)의 CPU 관측은 출력200토큰 생성만30.730388초이며15초 FAIL이다. [ADR-019](ADR-019-MODEL-RUNTIME-ACTIVATION.md)의 모델/runtime pin은 유지한다. [LLD §35](../03-design/08_LOW_LEVEL_DESIGN.md)의 CUDA/CPU·최대6GB에 아래 예외를 제안하며 [구현계획 §65](../04-deployment/10_IMPLEMENTATION_PLAN.md)의 GPU8GB 권장 자체를 승인으로 사용하지 않는다.

## Option A — Recommended, One Owned Trial

기존 Intel(R) UHD Graphics P750 Vulkan backend로 임시 owned 서버1개·고정 사례1건·최대 generate1회를 허용한다. 일반 운영의 GPU 채택은 이 결정 범위 밖이다.

| 고정 조건 | 제안 범위 |
|---|---|
| 모델/runtime | `qwen2.5:7b-instruct-q4_K_M` / Ollama0.33.3, 승인 lock의 전체 SHA·길이 동일 |
| 선택 사례 | 기존 미검토 SSH SYN 빈도 업무 `cca10089-ae1e-4bf5-952e-7e2be0123455` 개정2, 원천 맥락 SHA `23577468a54a8845353e5f82dea3b9afac918cabf1144585496ad58b4d5b6644` |
| 입력/출력 | 문맥8192, 시험 직전에 동결한 현재 품질 후보의 동일 prompt·직렬화 본문·input SHA, `num_predict=640` |
| 자식 환경 | 기존 환경을 상속한 격리 Python 자식에서만 `OLLAMA_IGPU_ENABLE=1` 추가 |
| 실행 예산 | 최대1회, 요청 최대300초, 추가 추론·자동 재시도·CPU fallback 추론0 |
| 시작 자원 | 가용 RAM·디스크 각각8GiB 이상 및 기존 owned runtime 자원 검사 |
| 관측 중단 | `size_vram` 8GiB 이상·자원 압박·대상 선택/소유권 불확실성 시 소유 서버 중단 |

8GiB는 **관측 중단 기준**이며 OS 강제 한도가 아니다. 관측 사이 peak를 보장하지 못하고 공유 메모리를 전용 VRAM으로 보지 않는다.

## Launch / Pre-dispatch / Cleanup

승인 후 별도 CLI 자식 Python 안에서 환경 한 개를 설정한 다음 기존 `make_provider_session(..., max_generate_requests=1)`에 진입한다. [현재 activation](../../analyzer/ai/providers/activation.py)의 `start_locked_server`가 이 자식 환경을 Popen에 상속한다. 새로운 상시 서비스·HTTP 시작 factory·기본 model-config 변경은 없다.

기존 private 위치·검증 cache·전체 pin·loopback127.0.0.1:11434·Popen PID/시작 신원을 확인한다. 다른 서버를 채택·종료하지 않는다. 설치·pull·다운로드·드라이버·부모/전역 환경·VM/네트워크 변경0이다. P750 Vulkan 선택이 전송 전에 확인되지 않으면 generate0으로 중단한다. 후행 runner/offload가 CPU fallback이면 소유 서버를 중단하고 실제 dispatch를 남기며 재요청하지 않는다.

모든 종료 경로에서 이번 factory의 Popen handle만 정리하고 자식 환경을 끝낸다. 이름으로 프로세스를 종료하지 않는다. owner/listener 정리를 확인하고 불확실성은 그대로 보고한다. cache·설치·소스·초안·검토·모든 실패 기록은 보존한다.

## Evidence / Independent Decisions

- 동결 입력의 SHA와 실제 encoder 본문 동일성, runtime/model/cache pin, 시작/종료 owner를 기록한다. GPU 외 prompt/schema/options를 바꿔 얻은 수치를 같은 조건 비교로 사용하지 않는다.
- 실제 backend/장치·offload와 `size_vram`·시스템 자원 표본, load/prompt/eval/native/client 시간을 기록한다. device 발견·flag 설정만으로 가속 PASS를 선언하지 않는다.
- 기존 입력 보호와 출력 구조/근거 검증을 유지한다. 원천/Agent/src/dst/시각 역할·두 질문·근거 인용 품질은 속도와 별도 검토한다. 빠른 부정확 출력은 채택하지 않는다.
- 300초는 안전한 대기 종료 한계이며15초 SLA가 아니다. 단1회 결과는 반복 SLA·전체 GPU 안정성·정식 gate PASS의 근거가 아니다. 지연 악화와 품질 FAIL도 그대로 보존한다.

## Adoption Boundary / Option B / Current State

B안은 CPU와15초 FAIL 유지·GPU 시험 미실행이다. 자동 모델 교체·설치·구매0이다. A안 승인도 표준 launcher 전환·상시 GPU 활성화·LLD 전체 자원 정책 개정을 승인하지 않는다.

공식 [v0.33.3 envconfig L219–222](https://github.com/ollama/ollama/blob/v0.33.3/envconfig/config.go#L219-L222)는 Vulkan discovery와 integrated GPU 선택 옵션을 정의한다. 실제 과거 CPU/P750 제외 로그와 시간의 파일·SHA는 [문제015](DESIGN-ISSUE-015-FIXED-MODEL-GPU-LATENCY.md)에 고정했다. 옵션 존재는 이 호스트에서의 성공 증거가 아니다.

현재 이 ADR는 미승인 제안이며 GPU 실행·새 시험·코드/서비스/기본 설정 변경은0이다. 기존 VMware 구조·고정 버전·AI 검토/운영 조치 분리·정식10 PASS/4 BLOCKED와 이전 FAIL은 변경하지 않는다.
