# 로컬 모델 연결 준비 — 2026-11-26

Phase: 기존 분석 전용 provider의 실제 모델 연결 준비.
Status: **BLOCKED — 모델/runtime 권위와 실제 실행 신원 미확인.**

연결할 코드와 필요한 값을 정리한 준비 문서다. 설치·업그레이드·다운그레이드·모델 pull·서버 기동·추론은 수행하지 않았다. VMware 4VM/3zone·패시브 Sensor·고정 IDS/SIEM 버전을 유지한다. 이 차단은 실제 모델 활성화에 적용하며 보존 사건 조회·분석 카드·보고서 기능을 중단시키지 않는다.

## 1. 적용 권위와 관측을 분리한다

| 구분 | 현재 근거 | 이번 준비의 해석 |
|---|---|---|
| 상위 승인 기준 | [공식 구현계획 §12](10_IMPLEMENTATION_PLAN.md#12-ai-baseline-사양-및-런타임-확정): Ollama `v0.5.x`, Qwen2.5 `7B-Instruct (Q4_K_M)`, context 8,192; 같은 문서 `IMP-CHANGE-001`은 Qwen2.5 7B를 APPROVED로 기록 | 기준선 유지. 정확한 patch 버전·배포 태그·전체 digest는 아직 이 준비 문서에 확정할 수 없음 |
| 하위 선택 선언 | [모델 선정 문서](../ai/01-model-runtime-selection.md)는 Qwen3.5 9B·Ollama 0.33.x+를 승인으로 표시 | 상위 기준을 대체하는 승인 ADR 확인 전에는 적용 권위로 사용하지 않음 |
| 하위 lock 값 | [model-lock.json](../ai/model-lock.json)은 Ollama `0.33.3`, primary `qwen3.5:9b`, digest `6488c96fa5faab64bb65cbd30d4289e20e6130ef535a93ef9a49f42eda893ea7`를 선언 | 비교할 역사적 선언값. 현재 실행 모델·blob 무결성·승인 역할의 증명이 아님 |
| 이전 실제 관측 | [VERSION-DRIFT-005](../09-troubleshooting/VERSION-DRIFT-005-OLLAMA-CLIENT-MODEL-AUTHORITY.md): client `0.33.3`, 당시 process/listener 부재; 기본 경로의 Qwen3.5 manifest SHA는 lock과 일치 | 당시 client/manifest 관측만 보존. 서버 버전·실제 로딩 모델·weight bytes·추론은 NOT VERIFIED |

`KEEP_BASELINE`을 유지한다. 현재 client가 설치됐다는 이유로 상위 기준을 변경하거나, lock의 `approved_role` 문자열을 승인 근거로 쓰지 않는다. 위 과거 관측을 현재 프로세스·포트 상태로 재사용하지 않는다.

새 읽기 전용 관측은 **2026-11-26T02:54:07.0807046Z**의 [EV-REPO-030](../../evidence/EV-REPO-030/metadata.md)에 연결한다. 실제 client 파일 SHA는 `e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5`이며 `--version` exit0 출력은 client `0.33.3`과 “could not connect to a running Ollama instance” 경고를 함께 포함한다. OS 프로세스 조회와 listener 조회는 모두 성공했고 `ollama.exe` 1개, 11434 LISTEN 0개를 관측했다. 프로세스의 서버 역할은 **NOT VERIFIED**이며 소프트웨어 부재·서버 실행·모델 로딩을 추정하지 않는다. 서버 버전·모델/weight 신원·추론은 여전히 미확인이다. 같은 시점의 host memory/volume 값도 단일 시점 관측이며 모델 수용성·weight 무결성·성능 PASS가 아니다. 서버 기동·설치/pull·추론 요청은0이다.

다음 권위 결정은 한 가지다. 상위 기준을 적용한다면 **정확한 Ollama 0.5.x patch와 Qwen2.5 7B Q4_K_M의 태그·전체 digest를 확정**한다. 현재 관측 계열인 0.33.3/Qwen3.5를 채택한다면 **상위 기준을 명시적으로 대체하는 승인 ADR와 정확한 runtime/model digest를 먼저 확정**한다. 이번 문서는 어느 쪽도 임의로 선택하지 않는다. 이 결정은 설치나 모델 다운로드 명령의 실행 승인과 구분한다.

## 2. 재사용할 연결 경로

새 모델 서버·adapter·검증 runner를 만들지 않는다. [기존 OllamaProvider](../../analyzer/ai/providers/ollama_provider.py) → [분석 전용 orchestrator](../../analyzer/ai/orchestrator.py) → 기존 API/조사 화면을 사용한다. [묶음B 코드 경계](AI_ANALYSIS_ONLY_EXECUTION_2026-11-26.md)의 입력 선택·참조 결속·초안 표시를 유지한다.

| 설정/동작 | 기존 구현 계약 |
|---|---|
| 연결 주소 | 정확히 `http://127.0.0.1:11434`; 외부 endpoint·환경 proxy·redirect 거부 |
| 모델 선택 | 명시한 `model` 또는 `LLM_MODEL`만 사용; 생략하면 거부. provider가 기본 모델/버전을 선택하지 않음 |
| 기본 활성화 | `LLM_PROVIDER=disabled`; 실제 선택 전에는 provider 미설정 유지 |
| 실패 처리 | `enable_fallback=False`; 호환 인자로 true를 보내도 Mock 대체 없음. 실패 결과를 캐시하지 않음 |
| 호출 시간 | provider timeout은 `0 < seconds <= 300`; 실제 첫 시험에는 명시적 180초를 준비값으로 사용. 모델 성능이나 완료 보장이 아니며 실패 시 재제출하지 않음 |
| 입력 한도 | provider의 네 문자열 합계 65,536자; orchestrator의 선택된 JSON context는 각 최대 16,384자, RAG 전달은 최대 8,192자. URI/payload/raw_data/private 경로 자동 전달 없음 |
| 응답 한도 | HTTP JSON 최대 512KiB, 내부 분석 JSON 최대 256KiB; UTF-8·중복 key·NaN/Infinity·형식 위반 거부 |
| 생성 옵션 | 현재 코드의 context 8,192, `num_predict=1024`, `temperature=0.1`, `stream=false`, `think=false`. 승인 runtime에서의 호환성은 실제 시험 전 NOT VERIFIED |
| 결과 의미 | 사건 ID가 다르거나 존재하지 않는 근거/지식 참조면 거부. 자동 조치·도구 호출·승인 요청은0. 모든 모델 결과는 분석가 미검토 초안 |

`health_check()`의 `/api/tags` exact-name 일치는 설치된 이름 조회다. 서버 실행 버전·weight digest·실제 로딩·추론 준비의 증명이 아니다. provider가 반환하는 `model_executed=true`도 로컬 generate 응답을 수신했다는 범위이며 `model_identity_verified=false`를 유지한다. 별도 실제 신원 확인 없이 이 값을 승인된 모델 실행으로 승격하지 않는다.

이번 연결 준비 대상은 **기존 Windows 호스트에서 native로 실행하는 dashboard/backend**다. 그 프로세스의 `127.0.0.1`은 Windows 호스트를 가리키지만, Docker dashboard의 `127.0.0.1`은 컨테이너 자신을 가리킨다. 따라서 현재 exact-loopback provider로 Docker에서 Windows Ollama에 연결된다고 간주하지 않는다. `host.docker.internal`로의 자동 치환, `0.0.0.0` 바인딩, sidecar나 host networking 추가는 이번 범위에 없다. Docker의 실제 모델 연결은 **NOT VERIFIED**이며 별도 배치·노출 결정이 필요하다.

## 3. 채울 연결 명세

아래는 실행 설정이 아닌 **미완성 검토 명세**다. null을 임의의 기본값으로 바꾸지 않는다. `expected_*`는 권위 결정에서, `observed_*`는 새로운 실제 관측에서 각각 채운다. 모델 이름·digest·서버 버전이 다르면 활성화하지 않는다.

```json
{
  "status": "BLOCKED",
  "enabled": false,
  "endpoint": "http://127.0.0.1:11434",
  "provider": "ollama",
  "execution_scope": "ANALYSIS_ONLY",
  "authority_decision_reference": null,
  "expected_server_version": null,
  "expected_client_version": null,
  "expected_model_name": null,
  "expected_model_manifest_sha256": null,
  "expected_model_blob_sha256": null,
  "observation_utc": "2026-11-26T02:54:07.0807046Z",
  "observation_evidence_id": "EV-REPO-030",
  "observed_client_version": "0.33.3",
  "observed_client_sha256": "e4fe6bd835fe146659f5c969dccaff2e25a9de63d90ee204ca5d11b9034b0ca5",
  "observed_server_version": null,
  "observed_listener_binding": [],
  "observed_process_count": 1,
  "observed_process_role": "NOT VERIFIED",
  "observed_process_identity": null,
  "observed_model_name": null,
  "observed_model_manifest_sha256": null,
  "observed_model_blob_sha256": null,
  "fresh_host_resource_evidence": "EV-REPO-030",
  "timeout_seconds": 180,
  "fallback_enabled": false,
  "model_activation_result": "BLOCKED"
}
```

같은 미완성 명세를 [비실행 JSON](../ai/local-model-connection.preparation.json)에도 보존한다. 애플리케이션은 이 파일을 읽거나 활성화 설정으로 적용하지 않는다.

manifest digest와 model layer/blob digest는 서로 다른 대상이다. 전체 manifest 값만 맞춰 실제 weight bytes 검증으로 표현하지 않는다. 필요한 blob이 여러 개면 이름·크기·digest의 명시적 목록으로 후속 실제 관측에 보존한다. 모델/runtime 승인과 자원 예산이 미확정인 동안 package·digest·용량 값을 만들어 채우지 않는다.

## 4. 구현 묶음 완료 후 진행 순서

1. Root의 client 파일/버전·실행 프로세스·11434 listener 읽기 전용 관측을 §1에 반영했다. 당시 listener는0개였으며 자동으로 서버를 기동하지 않았다. 이를 추론 준비 완료로 해석하지 않는다.
2. 후속 허용 범위에서 실제 서버가 준비된 경우에만 서버 버전·모델 목록·현재 로딩 상태와 원래 digest 대상을 읽기 전용으로 대조한다. 현재는 listener가 관측되지 않아 이 단계가 미완료다. 조회 불가·응답 불일치·범위 밖 binding은 그대로 BLOCKED이며 과거 manifest나 단순 태그 일치를 서버 신원으로 대체하지 않는다.
3. §1의 모델/runtime 권위를 한 번 결정하고 §3의 expected 값을 고정한다. 실제 bytes·digest와 자원/노출 조건이 확인되지 않으면 연결을 활성화하지 않는다. 필요 설치·다운로드·기동은 후속 명시 범위로 진행하며 이 문서의 효과가 아니다.
4. 조건이 갖춰진 뒤 기존 provider에 **승인된 한 모델만 명시적으로** 선택한다. 먼저 보존된 `web-sql-20261125` 한 사례의 재검증된 카드에서 facts·기존 근거 ID·unknown·기존 review만 전달한다. 원문 PCAP/payload·민감 경로·계정·자격증명은 전달하지 않는다.
5. 이어 `diagnostic-20261124`를 같은 경로로 비교한다. 웹의 BENIGN·SQL 실행 미확인·ACK 첨부≠요청 전체, 진단 ICMP의 BENIGN과 역사적 분류 FALSE_POSITIVE를 구분하는지 분석가가 검토한다. 의미적 지지·기각과 근거를 기록하며 실제 검토자를 발명하지 않는다. 두 사건은 모델 품질의 전체 분모가 아니다.

검증은 구현 묶음 뒤에 한 번 수행한다. 연결 실패·timeout·invalid JSON이면 원인을 기록하고 중단하며 다른 모델/Mock으로 자동 재시도하지 않는다. 검토 결과가 저장되기 전 모델 초안은 기존 사건 판정·탐지 튜닝·지식 승인·방화벽 정책을 바꾸지 않는다.

## 5. 준비 결과와 남은 범위

Completed: 기존 provider 재사용 경로, 연결 예산, 미완성 명세, 실제 조회·첫 두 사건의 연결 순서를 작성했다.

Runtime Values: §1의 새 관측 시각에 client0.33.3·프로세스1개(역할 미확인)·11434 LISTEN 0개를 기록했다. 과거 VDR005/lock 선언과 분리했고 server/model/blob 신원은 null로 유지한다. host memory/volume은 해당 시점의 값이며 capacity PASS가 아니다.

Tests / Evidence: 문서 작성자는 새 테스트·lint·native/model/network 조회·추론을 수행하지 않았다. Root의 구현 묶음 검증은402 PASS(6.39초)·해당 Ruff/Compose 검사 PASS이며 가짜 모델 응답/로컬 소프트웨어 범위다. Root가 확보한 새 client/OS metadata 원문은 [EV-REPO-030](../../evidence/EV-REPO-030/metadata.md)에 연결한다. [기존 코드 경계 증거 EV-REPO-029](../../evidence/EV-REPO-029/metadata.md)와 이번 소프트웨어 검증 모두 실제 모델 인수를 대신하지 않는다.

Issues: 권위 결정·정확한 server/model 기대값·실제 server/model/blob 신원·모델 수용 자원 평가·추론과 분석가 검토가 미완료다. 현재 native Wazuh GUI·원문 저장/ADR018·서비스 전환·전체 SIEM/TUNE/E2E/Release의 기존 결과를 변경하지 않는다.

Changes: 이 준비 문서와 비실행 JSON에 Root의 읽기 전용 관측을 반영했다. 모델/runtime 설치·다운로드·기동·서비스·VM·네트워크·기존 sealed evidence 변경 없음.

Git: 새 stage/commit/push 없음.

Gate: 실제 모델 활성화·모델 기반 사례 검토 = **BLOCKED**. 문서 준비나 provider 설정 상태를 전체 프로젝트 완료로 보고하지 않는다.

Next Phase: 확보한 client/OS 관측을 기준으로 §1의 모델/runtime 권위를 결정하고 정확한 기대 버전·모델·digest를 채운다. 현재 listener 부재를 자동 기동·모델 pull의 허가로 해석하지 않는다.
