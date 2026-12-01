# VERSION-DRIFT-005 — Ollama client와 AI 모델 기준선

Observed: 2026-11-25 Asia/Seoul. 실제 관측 시각은 아래 JSON을 따른다.

Baseline Version: [공식 구현계획 §12](../04-deployment/10_IMPLEMENTATION_PLAN.md)의 Ollama `v0.5.x`, Qwen2.5 `7B-Instruct (Q4_K_M)`, 로컬 `127.0.0.1:11434`.

Detected Version: 설치된 native client의 `--version`은 **0.33.3**을 반환했다. 조회 당시 `ollama.exe` 프로세스와 Windows11434 LISTEN은 없었고 CLI도 실행 중인 instance에 접속하지 못했다고 출력했다. **서버 버전·실제 로딩 모델·weight blob 무결성·추론 가능 여부는 NOT VERIFIED**다. 프로세스/포트 부재를 제품 미설치로 해석하지 않는다.

추가 기본 경로 조회에서는 Qwen3.5의4b/9b manifest를 발견했고 각 파일 SHA는 기존 model-lock의 두 digest와 일치했다. 해당 경로의 Qwen2.5 디렉터리는 없었다. 이는 [manifest metadata 대조](VERSION-DRIFT-005-model-manifest-observation.json)이며 실제 weight blob 무결성·사용자 승인 권위·다른 설치 경로·실행 서버를 검증하지 않는다. 문서의 approved_role 문자열을 서버 측 인가로 사용하지 않는다.

Current Official Stable: 공식 latest-release API의 조회 결과는 **v0.40.18**, draft=false/prerelease=false, published_at=`2026-11-24T04:18:13Z`였다. 이는 `2026-11-24T17:06:45.958099Z`의 조회값이며 자동 업그레이드 근거가 아니다. [공식 release](https://github.com/ollama/ollama/releases/tag/v0.40.18), [공식 latest API](https://api.github.com/repos/ollama/ollama/releases/latest).

Compatibility Impact: client 버전과 문서 기준의 차이를 확인했지만 실제 서버·모델이 확인되지 않아 API/schema·token/context·메모리·지연 호환성을 검증하지 않았다. 하위 AI 문서의 Qwen3.5/Ollama0.33.3 승인 선언과 상위 공식 동결 기준의 적용 권위를 확인해야 한다. 현재 client를 승인 runtime으로 간주하거나 모델을 임의로 교체하지 않는다.

Security Impact: 버전 차이만으로 취약점 존재·안전성을 단정하지 않는다. live 도입에는 명시한 모델·digest, 로컬 바인딩, 호출 예산, 입력/출력 보안 검사와 서버 측 권한 검증이 별도로 필요하다. AI 요청 경로의 inline guardrail은 승인 기능이며 passive network IDS를 inline IPS로 바꾸는 행위와 구분한다.

Decision: **KEEP_BASELINE** — 공식 기준선과 모델 선택을 변경하지 않는다. 관측한 client는 live 인수가 아니며 upgrade/downgrade·서버 기동·모델 pull·추론을 수행하지 않았다.

ADR Required: **YES — 현 client/Qwen3.5 채택으로 상위 모델/runtime 기준을 변경하려는 경우.** 이번 관측과 승인된 Python·DLP·인가·RAG 안전경계의 독립 구현에 새로운 아키텍처 승인을 요구하는 의미는 아니다.

## Evidence

[선별 실제 관측 JSON](VERSION-DRIFT-005-observations.json)은 native 프로세스/listener/file metadata, exact native client command/stdout·exit0, 공식 API 선택 metadata를 원래 시각·SHA와 구분해 보존한다. client 출력의 경고와 미검증 server/model 상태를 성공으로 바꾸지 않았다.

## Phase Result

Phase: AI runtime drift 관측과 적용 범위 분리

Status: PASS — client와 공식 release metadata의 관측·기록 범위.

### Completed

- native 설치 파일·client 버전과 조회 당시 프로세스/listener 부재를 기록했다.
- 제품·모델 권위 결정과 기존 승인 보안 기능의 구현 누락을 구분했다.

### Runtime Values

client0.33.3과 두 manifest SHA를 관측했다. server/실제 로딩 모델/weight blob 무결성/추론은 NOT VERIFIED다. client 실행과 공개 metadata 요청·작은 manifest 읽기만 수행했다.

### Tests / Evidence

설치 파일 SHA pin 후 native `--version` exit0·출력 SHA, 공식 API HTTP200·draft/prerelease·시각을 기록했다. 모델 테스트는 수행하지 않았다.

### Issues / Changes

모델/runtime 선택 권위·실제 digest·자원·안전 통제는 미인수다. drift 문서와 작은 선별 JSON만 추가했다. 기존 버전·배포·서비스는 변경하지 않았다.

### Git / Gate / Next Phase

Branch main; 새 commit 없음. live AI·GATE-E2E-01·Final Release는 BLOCKED다. 현재 설치 정보와 승인 연혁을 대조하고 모델 선택에 독립적인 안전경계 구현을 계속한다.
