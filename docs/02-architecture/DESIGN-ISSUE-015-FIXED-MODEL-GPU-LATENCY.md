# DESIGN-ISSUE-015 — 고정 모델 지연과 기존 Intel GPU의 제한 시험

Date: 2026-11-29 KST. Status: **DRAFT / NOT APPROVED**. 실제 GPU 시험·기준 변경의 승인이 아니다.

## Original Design

[ADR-019](ADR-019-MODEL-RUNTIME-ACTIVATION.md)는 Qwen2.5 7B-Instruct Q4_K_M·Ollama0.33.3 Windows native·문맥8192와 전체 파일 SHA를 고정하며 Vulkan 승인이 아니다. [최신 구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) §65의 GPU8GB 권장/CPU 허용과 달리 [LLD](../03-design/08_LOW_LEVEL_DESIGN.md) §35는 NVIDIA CUDA·최대6GB·CPU fallback을 명시한다. 따라서 Vulkan 및 별도 자원 기준은 명시적 결정이 필요하다.

## Observed Problem

[EV-INTEL-033](../../evidence/EV-INTEL-033/metadata.md)의 실제 CPU 실행은 native120652.4443ms, 입력1837토큰/66239.778999ms, 출력273토큰/50076.539ms였다. 15초 목표는 FAIL이며, 단계 수치가 품질 통과를 뜻하지 않는다.

후행 CPU 관측은 출력200토큰 생성30730.388ms, 입력1337토큰/41194.866ms, native 전체75935.3532ms였다. `OUTPUT_OR_TRANSPORT_INVALID` FAIL이며 품질 인수가 아니다. 출처는 `runtime/observation-question-contract-2026-11-29/native-bounded/model-session-20261129-050053-2370c414/native-response-001.private.json`의 `numeric_performance`, SHA256 `e522e0c2b6a6ffd7311296795cb8e3dea9d057ab23be118437913ddb5ed9af01`이다. 서로 다른 입력의 시간 차이를 개선 효과로 계산하지 않는다.

## Root Cause / Verified Capability Boundary

CPU 입력 처리·생성 지연이 관측됐으며 입력 축소만으로15초를 보장할 수 없다. [기존 검토](../04-deployment/FIXED_MODEL_PERFORMANCE_REVIEW_2026-11-29.md)의 우선순위2는 미적용이다. EV-INTEL-033의 stderr 7–8행은 P750 Vulkan을 발견한 뒤 기본 정책으로 제외하고 CPU를 선택했다. 장치 발견은 offload·가속 성공 증거가 아니다.

그 비공개 로그는 `runtime/ai-briefing-grounding-performance-2026-11-29/native-once/model-session-20261129-041925-51bf7706/owned-model-server.private.stderr.log`, SHA256 `bac466a5effd5734fb8a958d535f3d242195b510d258e5fec397a9780e4f2824`다. 공식 [v0.33.3 envconfig](https://github.com/ollama/ollama/blob/v0.33.3/envconfig/config.go#L219-L222)는 Vulkan discovery/integrated GPU 옵션을 제공하지만 호스트 실행·속도를 증명하지 않는다.

## Proposed Change

[후보 ADR-021](ADR-CANDIDATE-021-BOUNDED-VULKAN-TRIAL.md)의 A안: 기존 P750 Vulkan으로 소유 임시 서버 한 번만 시험한다. 격리한 Python 자식 프로세스에서만 `OLLAMA_IGPU_ENABLE=1`을 설정하고 기존 owned factory를 사용한다. 표준 launcher·HTTP profile·부모/전역 환경은 바꾸지 않는다.

예외는 기존 Vulkan backend와 관측 `size_vram` 8GiB 중단 기준이다. OS 강제 상한이 아니며 표본으로 peak를 보장하지 못한다. 공유 메모리를 전용 VRAM으로 보지 않는다. 모델·runtime·8192·전체 pin·동결한 현재 품질 후보의 동일 요청 본문·출력640은 유지한다. 최대1회/300초, 재시도·CPU fallback 추론0이며 대상 선택을 전송 전에 확인할 수 없으면 요청하지 않는다.

## Requirement / Security / Test Impact

- 시작 전 가용 RAM·디스크 각각8GiB 이상과 기존 owner/cache/loopback11434 조건을 확인한다. 다른 서버가 있으면 채택·종료하지 않고 중단한다.
- 실제 backend/장치·offload·관측 메모리·native/client 단계 시간과 근거/질문 품질을 별도 판정한다. GPU 선택 실패·자원 압박·8GiB 이상 관측·실행 불확실성에는 소유 서버만 중단한다.
- dispatch 후 CPU fallback이 드러나면 실패로 보존하며 요청0으로 보고하거나 CPU로 다시 생성하지 않는다. 기존 입력/출력 보호·원문 기록 제한·승인 분리는 그대로다.
- 설치·다운로드·드라이버·새 모델·VMware/VM/네트워크·전역 환경 변경·하드웨어 구매는 없다. 기존 cache·소스·초안·검토·FAIL·정식 gate를 보존한다.

## Migration / Decision Required

승인돼도 소유 Popen handle만 정리하고 자식 환경을 끝낸다. 표준 GPU 채택·LLD 전체 자원 기준 변경은 승인되지 않는다. 느려지거나 품질이 실패할 수 있다. B안은 CPU와15초 FAIL 유지·GPU 시험 미실행이다. 어느 안도 자동 모델 변경·구매로 이어지지 않으며 AGENTS.md §25에 따라 결정 전 적용은 보류한다.

이 설계 제안 자체는 검토 문서2개뿐이며 GPU 코드·시험·서비스/모델 실행·GPU 적용은0이다. 별도 CPU A~G 실행의 실제 실패는 [EV-INTEL-034](../../evidence/EV-INTEL-034/metadata.md)에 보존하며 GPU 효과로 해석하지 않는다.
