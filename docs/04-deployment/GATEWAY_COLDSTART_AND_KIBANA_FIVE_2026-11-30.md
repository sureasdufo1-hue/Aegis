# Gateway 냉기동 선택 설정과 Kibana 5건 확인 — 2026-11-30

증거: `evidence/EV-AI-COLDSTART-001/`. **선택한 냉기동은 64.09초·90.63초였으며 15초 목표는 FAIL이다.** 직전 전체 구성의 98.67초보다는 짧았지만 변동이 크고 안정적인 성능 개선으로 일반화하지 않는다. 실제 Kibana 화면의 대상 5건 대조는 PASS다. 이전 FAIL·GUI BLOCKED·공식 gate 레지스트리는 덮어쓰지 않았다.

## 관측과 적용 범위

기존 전체 구성 시험의 native load는 93,102ms였다. 로그에는 CPU 기본값에서 mmap을 해제한 기록, 일반 CPU 1,483.70MiB와 CPU_REPACK 2,976.75MiB 버퍼가 있었다. [고정 Ollama 0.33.3 scheduler](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/server/sched.go)는 CPU mmap 기본 해제와 명시 옵션의 분리를 구현한다. 이 사실만으로 재배열이 지연의 유일한 원인이라고 단정하지 않는다.

첫 `use_mmap=true` 후보는 실제 load_mode=mmap으로 실행됐지만 HTTP503·native done=false/완료 카운터 미제공으로 실패했다. 약 99.14초를 정상 완료 지연으로 계산하지 않는다. Native partial response receipt가 있으므로 생성이 없었다고 주장하지도 않는다. CPU_Mapped 4,460.45MiB + CPU_REPACK 2,976.75MiB가 관측됐고, 같은 시간 host free RAM이 **3,654,479,872 bytes**까지 내려가 기존 ELK 5GiB 가드가 작동했다. 후보는 배포하지 않고 원복했다.

시험 client의 최초 `elk_guard_remained_running=true`는 ENDED만 확인해 정리 중 상태를 놓친 값이었다. 원 파일을 별도 보존하고 RESOURCE_LIMIT_OBSERVED 시각과 대조해 false로 바로잡았다. 이후 시험은 자원 중단 관측과 ENDED를 모두 확인한다. 실패를 성공한 전체 구성 시험으로 집계하지 않는다.

정지한 같은 ELK 세 데이터 볼륨을 다시 cold copy·SHA 확인하고, 동일 컨테이너·볼륨·source/private pin으로 표준 실행기를 재기동했다. 종료 시각 **16:03:12 KST**, RAM/저장소/ES 1GiB 가드, 힙·컨테이너 메모리 제한은 유지했다. 4개 VM과 Wazuh는 내리지 않았다. 별도 물리 디스크로 보이는 E:는 사용 가능한 모델 저장소로 확인되지 않아 cache를 이동하지 않았다. C:/I:의 한 시점 대기열 관측만으로 지속적인 디스크 병목을 입증하지 않는다.

현재 적용한 변경은 다음과 같다.

- 신뢰된 Gateway private 설정의 `owned_model.cpu_repack` **bool 선택값**을 추가했다. 생략 시 true라 기존 다른 모델 경로의 기본값을 유지한다. 이 Gateway의 선택 프로필만 false다. HTTP 요청으로 이 값이나 다른 모델·문맥·endpoint를 선택할 수 없다.
- 소유 native child의 환경에만 `LLAMA_ARG_REPACK=0`을 전달한다. 호스트 환경은 변경하지 않는다. 동일 배포본의 `llama-server --help`에서 옵션·환경변수를 확인하고 해당 파일 SHA를 기록했다. [upstream 인자 처리](https://raw.githubusercontent.com/ggml-org/llama.cpp/master/common/arg.cpp)의 의미를 참고했으며, 이 최신 소스를 고정 배포본 버전 증명으로 대신하지 않는다.
- mmap은 원래 기본값, 모델 파일·양자화·8K 문맥·출력 상한·신원 재확인·입출력 검사·감사·60초 idle unload는 그대로다. warm-up/preload 생성은 0회다. 실제 두 로딩에서 CPU 일반 버퍼 4,460.45MiB와 CPU_REPACK 버퍼 0건을 확인했다.
- 소유 수명 시작/정리의 리스너 관측은 기존 attestation의 Windows IPv4+IPv6 IP Helper API를 재사용한다. 느린 PowerShell 조회를 제거했으며 미관측을 빈 목록으로 대체하지 않는다. 이름으로 다른 프로세스를 채택하거나 종료하지 않는다.

## 같은 입력·전체 구성의 실측

ELK·Wazuh 6종과 원래 4개 VM을 실행한 상태다. 직전 성능 시험과 바이트가 같은 합성 입력을 사용했고, 전체 Windows 부하나 OS 파일 캐시를 통제한 실험은 아니다. 두 정상 요청 직전에 `/api/ps` resident model 0을 확인했다. 첫 완료 후 **60.317초** idle·자동 unload를 확인한 다음 두 번째를 호출했다. 서버 기동 때 기존 전체 SHA 검증은 수행하지만 모델을 미리 로딩하거나 지연을 숨기지 않았다. 아래는 모델 수명 냉기동이며 OS 재부팅/디스크 캐시 냉기동 보장은 아니다.

| 항목 | 직전 전체 구성 | 선택 설정 1회 | 선택 설정 2회 |
|---|---:|---:|---:|
| HTTP | 200 | 200 | 200 |
| 전체 왕복 | 98,671.986ms | 64,089.870ms | 90,634.090ms |
| native load | 93,102.124ms | 53,934.769ms | 79,507.763ms |
| prompt 평가 | 3,594.119ms | 8,403.025ms | 8,462.099ms |
| 출력 token | 8 | 6 | 8 |
| 완료 | stop | stop | stop |
| 15초 목표 | FAIL | **FAIL** | **FAIL** |

부하·캐시·출력 길이도 영향을 주므로 감소분 전부를 flag 하나의 효과로 주장하지 않는다. prompt 평가는 이번 표본에서 느려졌다. 짧은 chat에 한정한 선택 프로필이며 긴 보안 브리핑/일반 throughput·품질 개선은 미검증이다. 필요하면 같은 private 설정을 true로 바꾸고 정상 종료·재기동해 기존 프로필로 복귀한다. 다른 모델 provider의 기본 true를 일괄 false로 바꾸지 않았다.

차단 재시험은 HTTP403·생성 0회로 기능 PASS였지만 전체 왕복 **82.204ms**로 이번 50ms 조건은 FAIL이다. 이전 22.606ms mmap 후보의 차단만 통과했다고 이를 덮지 않았다. cold 샘플 2회가 정상 완료된 사실과 SLA를 구분한다. No-repack 시험 중 1초 자원 표본의 RAM 최솟값은 **6,859,198,464 bytes**였고, 새 ELK 가드에는 자원 정지 관측이 없었다.

## 실제 Kibana 화면

기존 `soc_elk_analyst` 세션, `soc-lab-live` 공간의 Discover를 사용했다. 새 권한·API key·인증서 우회·비밀번호 변경 없이, **02:55:30~02:58:00 UTC(11:55:30~11:58:00 KST)**와 원천 LF hash 5개를 고정했다.

초기 화면 확인 후 실패 후보로 ELK가 정지·복구된 뒤 다시 실제 reload했다. **04:04:58.376 UTC**의 full accessibility tree에서 Documents(5), 실제 문서 행 5개, 각 행의 아래 문서 ID/원천 해시 쌍을 대조했다. 규칙100136/level10 3건, 100135/level3 2건과 `NOT_VERIFIED` 표시를 확인했다. API 수치를 화면 PASS로 대체하지 않았고 스크린샷 파일을 생성했다고 주장하지 않는다. 결과 탭은 유지했다.

| 문서 ID | Manager LF hash |
|---|---|
| `a80cdfd8277479692d0bf8227a09782445626f293adcff1bb90aa71b3fd6386b` | `a18998331535d7ef471e96808bd9ca33820d18f2b05750395decff2c0a2a1eaa` |
| `c38d60dec3fc774acdf0f9092b2618993029276a6d36525f10333becd0e32b9f` | `18cf702d0150643a2b768f1ed81e6a1bc6a9f476a856759f244cbf6535f57493` |
| `001b6ef2a15d559c329a27f748827484b0cb943fbde9aff0aabd6ca0adbdd618` | `da29fb9bc3b90604118229a02013f8de710a5924a2f94541f995475ea2c37470` |
| `3edab08060fa6aa1ae014c7090e691394db4e9dca620ec8c79ab7751525f8a23` | `a3cd08ecd636a4fde008dded53b660b9ccf70d93db41f3f247ec7e5d38ca480e` |
| `1b030daf9052b5509621606b500485c4cd7b10d863ca9ab910166909d15c0c69` | `4203cc8276894ac96b91502f4f00c818650b833868b0e4a65e3173f9f7ed3421` |

이는 EV-ELK-RESOURCE-001에서 Gateway→Manager→Wazuh Indexer→ELK로 대조했던 같은 5건의 GUI 후속 관측이다. 이번 냉기동 새 3건이나 일반 침해 경보 5건으로 바꿔 부르지 않는다. 합성 자료·수신 메타데이터·분석가 판정·조치 승인은 분리한다. 이전 GUI BLOCKED는 당시 기록으로 보존한다.

## 배포·검사·복구

현재 선택 Gateway 실행 경로:

```powershell
python -u -X utf8 scripts/run_ai_gateway.py --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-coldstart-2026-11-30/no-repack01/gateway-model-config.private.json --siem-config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-coldstart-2026-11-30/no-repack01/relay-config.private.json --port 18080
```

이미 실행 중이다. 시험의 생성 예산 2회 수명은 정리했고 listener가 남지 않았음을 native로 확인했다. 이후 운영용 생성 예산 2회·사용0인 수명으로 복귀했다. 복구 첫 시도는 30초 준비 제한 구간에서 version 확인 이전 약 31초에 RuntimeError로 끝났고 generate0인 BLOCKED로 보존했다. 고정된 error_type만으로 구체적인 원인을 확정하지 않는다. 같은 설정의 다음 명시적 기동에서 신원·liveness를 확인했다. 무제한 자동 재시도나 timeout 변경은 하지 않았다. 살아 있는 운영 수명의 최종 정리는 아직 관측하지 않았다.

최신 로컬 영향 검사 **165 PASS**, 기존 Starlette/httpx 경고 1건, Ruff 통과다. 중간 101/162/164 검사를 합산하지 않는다. 기존 untracked activation 시험 파일은 수정 전 bytes로 유지했으며 새 환경 경계 검사는 기존 tracked host-model 시험에 넣었다. mock 검사와 native 추론/GUI를 구분하고 전체 E2E·정식 gate·릴리스를 승격하지 않는다. 기만·AI Canary는 v3.0이다.

복구 사본·실패 후보 소스·partial native receipt·ELK 정지 기록·volume tar·새로운 관측은 runtime에 보존한다. manifest는 immutable snapshot/닫힌 receipt만 결속한다. 원문 prompt/response·키·자격증명은 Git에 넣지 않는다. 고정 VMware·Suricata/Snort/Wazuh/ELK·모델/runtime·저장소 위치·원본 cache는 유지했다.
