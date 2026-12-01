# 실제 모델 연결 변경 검토 — C안 권고

Date: 2026-11-26 KST. **사용자 결정 대기, 실제 모델 활성화 BLOCKED**.

## 결정할 변경

승인된 **Qwen2.5 7B-Instruct Q4_K_M / context8,192**는 유지하고 Ollama runtime 기준만 **0.5.x → 현재 설치된0.33.3**으로 바꾸는 [ADR019 C안](../02-architecture/ADR-CANDIDATE-019-MODEL-RUNTIME-ACTIVATION.md)이다. VMware 4VM/3zone·무IP 패시브 Sensor·Suricata/Snort/DAQ/Wazuh/ATT&CK 버전은 바꾸지 않는다.

현재 설치 파일은 SHA `e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5`,36,912,520B이고 Authenticode는 Valid/Ollama Inc.로 관측됐다. 공식 [0.33.3 release](https://github.com/ollama/ollama/releases/tag/v0.33.3)와 고정 버전 API 소스가 있다. 설치 파일 해시·서명과 실제 실행 서버의 버전·신원은 별개이며 후자는 적용 단계에서 확인한다.

공식 모델 exact tag는 [`qwen2.5:7b-instruct-q4_K_M`](https://ollama.com/library/qwen2.5:7b-instruct-q4_K_M)이다. 실제 수신한 [registry manifest](https://registry.ollama.ai/v2/library/qwen2.5/manifests/7b-instruct-q4_K_M)는858B/SHA `845dbda0ea48ed749caafd9e6037047aa19acfcfd82e704d7ca97d631a0b697e`다. 주 모델은4,683,073,952B/게시 SHA `2bada8a7450677000f678be90653b85d364de7db25eb5ea54136ada5f3933730`이며 config/system/template/license도 각각 고정한다. 이는 게시 metadata이며 로컬 weight 검증 결과가 아니다.

A안은 이전0.5.13 runtime을 별도로 확보해야 하고, B안은 Qwen3.5 9B 모델 기준까지 변경해야 한다. C는 기존 모델군과 서명된 설치 runtime을 사용해 변경 범위를 runtime 하나로 좁힌다. 기존 Qwen3.5 cache와 설치 파일은 보존한다.

## 적용 범위와 복구

1. C안 승인 시 별도 승인 ADR와 정확한 lock을 발행한다. 현재 승인 pin은 비어 있어 서버/모델 I/O 전에 차단된다.
2. 명시한 cache와 loopback `127.0.0.1:11434`로 이 작업이 소유한 서버만 시작한다. 기존 다른 서버를 임의 종료하거나 이름/digest만 보고 채택하지 않는다. 모델1개 약4.68GB와 고정 보조 파일을 취득한다.
3. 전체 model/config/layer SHA·길이, 실제 소유 PID/시작/실행 파일, server0.33.3·tag/manifest와 cache 연결을 확인한다. source 또는 신원이 다르면 추론하지 않는다. 호스트 자원이 부족하면 VM을 임의 중지하지 않고 중단한다.
4. 보존 웹·진단2사례에 각각1회 실제 추론한다. 자동 fallback·재시도·도구·승인/차단·규칙 변경은0이다. timeout/불완전 JSON/근거 불일치는 실패로 남기고 실행0으로 꾸미지 않는다. 기존 BENIGN/분류 오탐은 새 미검토 AI 초안과 분리한다.
5. 완료/실패 후 provider/session 환경을 복귀하고 이 작업이 시작한 서버의 Popen handle만 종료한다. 설치 runtime·기존 모델·새 cache는 삭제하지 않는다. 상시 앱 재배포나 전체 E2E 완료를 선언하지 않는다.

## 적용 전 완료한 구현·소프트웨어 검사

전체 모델 byte pin/approved ADR·lock/소유 server/cache 신원 경계, 직접 미활성 provider 호출 차단, 구조화 JSON·전후 identity·불확실한 dispatch 기록, 별도 사건 AI 초안 POST/GET를 구현했다. 기존 사건 판정/조사14단계·미실행 인텔리전스 카드는 보존한다.

구현 묶음의 관련452개 회귀가 PASS(12.75초)였다. 예외 범위를 좁히고 import를 정리한 뒤 영향28개도 PASS(0.73초)다. 중복을 합산하지 않는다. 입력은 합성 fixture·fake HTTP이며 실제 모델·서버 PASS가 아니다. 관련 Ruff 진단도 해소했다. private 원문은 `runtime/model-integration-2026-11-26/`에 보존했다. 현재까지 설치·모델 다운로드·서버 기동·추론은0이다.

기준 변경 결정이 필요한 이유는 [AGENTS.md §25](../../AGENTS.md#25-change-management)의 **“Only an approved ADR may redefine the baseline.”**와 사용자의 변경 전 근거·권고 제시 지시다. 코드 준비나 문서의 approved_role 문자열을 이 승인으로 대체하지 않는다.
