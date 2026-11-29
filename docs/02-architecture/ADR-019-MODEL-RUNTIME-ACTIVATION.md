# ADR-019 — Qwen2.5 유지·Ollama0.33.3의 제한된 실제 연동

Date: 2026-11-26 KST
Status: **APPROVED**

Decision authority: 사용자가 변경 검토 후 **“C안 승인: 런타임만 0.33.3 (권고)”**를 명시적으로 선택했다. 일반 진행 지시·설치 상태·기존 문서의 approved_role을 승인으로 추정하지 않았다.

## Decision

[공식 구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) §12/§65의 Ollama0.5.x runtime 선택을 이 범위에서 **Ollama0.33.3 Windows native**로 대체한다. 승인 모델 **Qwen2.5 7B-Instruct Q4_K_M**, context8,192는 유지한다. LLD의0.1.x PROPOSED와 하위 Qwen3.5 선정/lock 선언은 이번 실제 모델의 활성화 근거로 사용하지 않는다.

정확한 모델은 `qwen2.5:7b-instruct-q4_K_M`이다. 공식 registry의858B manifest SHA는 `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`, 주 weight는4,683,073,952B/SHA `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730`다. config/system/template/license도 [승인 lock](../ai/approved-model-runtime-lock.json)의 전체 SHA와 길이를 고정한다. Runtime 실행 파일은 관측된36,912,520B/SHA `e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5`로 제한한다.

## Authorized application

- 기존 설치 runtime과 Qwen3.5/cache를 보존한다. Runtime 재설치·업그레이드·다운그레이드는 하지 않는다.
- 위 모델1개와 고정 보조 파일을 취득하고 전체 SHA/길이를 확인한다. 모델 파일을 Git에 넣지 않는다.
- 명시한 cache를 실제 `OLLAMA_MODELS`로 전달해 시작한 소유 native 서버만 사용한다. 정확한 loopback11434·소유 Popen PID/시작·실행 파일·server0.33.3·tag/manifest와 검증 cache를 연결한다. 다른 서버를 이름만 보고 채택하거나 종료하지 않는다.
- `web-sql-20261125`·`diagnostic-20261124`에 각1회 실제 추론한다. 원문/자격증명을 자동 전달하지 않고 승인된 facts·사건별 지식만 사용한다. 결과는 기존 BENIGN/분류 오탐·14단계 조사와 분리된 미검토 초안이다.
- 자동 fallback·재시도·도구·승인/차단·규칙 적용은0이다. 시간 초과/불완전 출력/근거 불일치는 실패로 기록하며 dispatch 이후 실행0을 꾸미지 않는다.
- 완료/실패 후 provider/session 환경을 복귀하고 이 작업이 소유한 서버 handle만 종료한다. 취득한 cache와 설치/기존 모델은 보존한다.

## Unchanged baseline and acceptance

VMware 4VM/3zone·무L3 패시브 Sensor·Suricata8.0.6·Snort3.12.2.0·DAQ3.0.27·Wazuh4.14.7·ATT&CK19.2 및 기존 evidence/security/phase 정책은 유지한다. Docker loopback을 host.docker.internal/0.0.0.0/host networking으로 바꾸지 않는다.

이 ADR는 변경의 승인이다. 로컬 weight·실제 서버·추론·품질·상시 앱 재배포·전체 E2E의 PASS 증거가 아니다. 실제 결과는 별도 실행 기록에서 원천 시각·native 명령/API 출력·파일 SHA와 함께 판정한다. 이 결정 문서/lock은 활성화 후 수정하지 않고 후속 결과는 별도 기록으로 남긴다.

## Rationale and references

모델군·양자화·context를 유지하면서 runtime 예외 하나로 변경 범위를 좁힌다. 이전 runtime을 따로 배포하는 A안과 새9B 모델 기준까지 채택하는 B안은 선택하지 않았다. [적용 검토서](../04-deployment/MODEL_ACTIVATION_CHANGE_REVIEW_2026-11-26.md), [후보019](ADR-CANDIDATE-019-MODEL-RUNTIME-ACTIVATION.md), [문제010](DESIGN-ISSUE-010-MODEL-RUNTIME-AUTHORITY.md)의 비교와 복구 범위를 따른다.

공식 출처: [Ollama0.33.3 release](https://github.com/ollama/ollama/releases/tag/v0.33.3), [정확한 Qwen2.5 태그](https://ollama.com/library/qwen2.5:7b-instruct-q4_K_M), [registry manifest](https://registry.ollama.ai/v2/library/qwen2.5/manifests/7b-instruct-q4_K_M). 공식 게시 metadata·설치 파일 서명과 실제 모델 실행 증거는 별개다.
