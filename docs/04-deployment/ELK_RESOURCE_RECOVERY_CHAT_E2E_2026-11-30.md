# ELK 자원 회복·동일 구성 chat 재검증 — 2026-11-30

증거: `evidence/EV-ELK-RESOURCE-001/`. 기존 VMware 4개 VM·Wazuh 3종·ELK 8.19.20·Qwen2.5 7B Q4_K_M/8K·Ollama 0.33.3을 유지했다. 이전 FAIL과 공식 gate 레지스트리는 수정하지 않았다. 기만·AI Canary는 v3.0이다.

## 자원 부족 원인

이전 ELK 운전은 11:15:50 KST에 host free RAM **5,351,469,056 bytes**가 기존 최소 **5GiB(5,368,709,120 bytes)** 아래로 내려가 정리됐다. 11:16:16 KST에 세 컨테이너 정지가 기록됐다. 관측한 `OOMKilled`는 세 컨테이너 모두 false다. 가드에 의한 여유 메모리 부족 종료이며 Elasticsearch OOM 또는 JVM 누수를 입증하는 자료는 아니다.

이번 분석 시작 때 Windows free RAM은 약 13.69GB, WSL RSS는 약 12.53GB였다. 실행 중인 Wazuh 3종의 사용량 합은 약 2.8GiB였고 WSL에는 약 6.58GB의 page cache와 회수 가능한 캐시가 있었다. Windows/VM/다른 앱을 포함한 공유 호스트의 여유 부족과 WSL 캐시 보유가 함께 관측됐다. 과거 시점의 프로세스별 자료가 없어 특정 앱이나 ELK의 누수를 원인으로 단정하지 않는다.

이 Lab 디버깅에서 Docker WSL의 clean cache를 **단 한 번** `sync` 후 `drop_caches=3`으로 회수했다. Cached는 **6,582,312,960 → 833,290,240 bytes**, WSL MemFree는 **13,538,664,448 → 21,157,232,640 bytes**였다. Windows로 메모리가 반환되기까지 기다린 뒤 host free RAM이 16GiB 기동 기준을 넘었음을 다시 확인했다. [Linux 공식 문서](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/vm.html#drop-caches)는 clean cache 회수의 비파괴성과 캐시 재구성의 I/O 비용을 설명한다. 반복 자동 eviction이나 누수 해결책으로 사용하지 않는다.

`.wslconfig`의 24GB 메모리/8GB swap, JVM 힙(ES 4GiB·Logstash 1GiB), ELK 컨테이너 제한(6/2/3GiB), host 입장 16GiB·실행 중 5GiB 기준을 모두 유지했다. 사용자 앱 종료·VM suspend·Wazuh 정지·WSL 재시작은 하지 않았다. 장기 운영을 위한 WSL 자동 회수 설정 변경은 이번에 적용하지 않았다.

## 복구와 기동

중지 상태인 기존 컨테이너에서 세 데이터 볼륨을 create-only tar로 복사하고 SHA-256을 기록했다. ES 5,867,520B, Kibana 6,656B, Logstash 67,118,080B였다. 정확한 컨테이너 ID·RepoDigest·mount·source/private pin을 기존 표준 실행기로 재확인했다. 동일 컨테이너를 start했으며 recreate·volume 삭제·offset/PQ 초기화·자격증명 교체는 없다.

첫 시도는 RAM 약 15GB를 유지했으나 Kibana 냉기동이 기존 120초 준비 제한을 초과해 `STARTUP_READINESS_UNAVAILABLE`로 끝났다. 세 서비스 정리 기록과 이 실패를 보존했다. 모델 요청은 보내지 않았다.

수정은 `scripts/run_elk_session.py`의 **Kibana 준비 상한만 240초**로 한정했다. ES/Logstash 120초, ES 동일 기동 수명의 60초 barrier, TLS·인증·라이선스·green 검사, 10초 자원 관측, 절대 ES 1GiB·저장소 한도와 전체 종료 시각 **16:03:12 KST**는 유지했다. native 파일은 기존 hash와 동일해 기존 Logstash 설정 검사의 결속을 재확인하고, 현재 Compose 구문 검사는 실행기에서 다시 수행했다. 과거 설정 검사 출력을 새 native 실행으로 표시하지 않는다.

현재 실행 명령:

```powershell
python -u scripts/run_elk_session.py run --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/elk-resource-recovery-2026-11-30/attempt02/session.private.json --expected-sha256 e23f522be094995308023f51e88c9a2c22161d45e22fb22f0d41ae056a127bfc
```

이 실행기는 이미 동작 중이므로 중복 실행하지 않는다. 두 번째 기동은 ES TLS/인증·Trial/green, Kibana 인증된 `/api/status=available`, 실제 Logstash 두 파이프라인을 확인했다. 실행기 준비 관측은 ES 84.33초, Kibana 32.45초였다. Logstash의 실행기 STARTUP_READY는 프로세스 시작 확인이므로 별도 내부 API로 ingress/sink 두 파이프라인을 확인한 뒤 chat을 호출했다. 두 번째 Kibana가 120초 이내 준비됐으므로 240초 변경만으로 native 기동이 빨라졌다고 주장하지 않는다.

실행기 영향 검사 **54 PASS**, Ruff 통과. 240초 유한 상한과 120초 이후 준비 성공, 기존 deadline·자원·정리 조건을 mock 검사로 확인했다. native 운영 성공과 mock 검사를 구분한다.

## 동일 서비스 구성에서 실제 chat

ELK 3종·Wazuh 3종·원래 4개 VM이 실행 중인 조건이다. 호스트의 모든 백그라운드 부하를 동일하게 통제했다는 뜻은 아니다. EV-AI-PERF-001의 차단·정상 연결 확인 요청 파일을 그대로 사용했으며 **두 종류 모두 본문 SHA-256이 직전 성능 시험과 같다**. 입력은 합성 시험 자료이고 공격/침해 실증으로 승격하지 않는다.

| 사례 | HTTP | 전체 TLS 왕복 | 모델 생성 기록 | 해당 표본의 목표 |
|---|---:|---:|---|---|
| 차단 1 | 403 | 38.733ms | 0→0 | 50ms 이내 |
| 차단 2 | 403 | 15.889ms | 0→0 | 50ms 이내 |
| 차단 3 | 403 | 41.459ms | 0→0 | 50ms 이내 |
| 정상 냉기동 | 200 | 98,671.986ms | 0→1 | **15초 초과, FAIL** |
| 정상 연속 호출 | 200 | 1,546.023ms | 1→2 | 해당 표본만 15초 이내 |

차단은 모두 보안 사유로 backend 전송 전에 발생했다. 정상 두 응답은 고정 모델·done_reason=stop·각 8토큰 생성이었다. 냉기동 native load는 **93,102.124ms**, 연속 호출은 **3.361ms**였다. 모델 로딩이 여전히 냉기동 지연의 주원인이다. ELK가 꺼진 앞선 12.46초를 전체 구성의 정상 응답 시간으로 사용하지 않는다. 60초 뒤 모델을 내리는 현 정책에서 다음 요청은 다시 느릴 수 있다. preload를 시간 밖으로 숨기거나 모델을 바꾸지 않았다.

**이번 세 차단 표본의 50ms 조건만 PASS**, 정상 냉기동 목표는 FAIL이다. 이전 58.784ms FAIL은 그대로다. 적은 표본으로 p95/p99·장시간 SLA·일반적인 정상 응답 목표를 승인하지 않는다.

chat 구간 1초 표본 100개에서 host free RAM 최소 **7,408,148,480 bytes**였다. 실행기 전체 관측에서는 이보다 낮은 표본도 있었지만 기존 5GiB 기준 위였다. 실제 관측 기간·최솟값·6개 컨테이너/4개 VM 상태는 workload snapshot과 summary에 기록한다. 지연/메모리 조건을 통과시키려고 중간에 ELK나 VM을 내리지 않았다. 이 관측을 24시간 안정성으로 확대하지 않는다.

## 감사 → SIEM → 화면의 판정

새 FINAL 5건의 Gateway record/request ID·원문 LF SHA·projection hash가 Wazuh Manager와 일치했다. Wazuh Indexer의 같은 ID/규칙/source hash 5건, 기존 Logstash를 거친 Elasticsearch의 같은 Manager LF hash 5건을 대조했다. 기존 제한 reader의 권한·범위·만료는 유지했으며 Wazuh 앱 reader에 관리자 fallback을 넣지 않았다. Manager 내부 관리 읽기는 이 시험의 명시적 대조에만 사용했다.

이 범위의 전달/색인 연결은 **PASS**다. queue 접수를 색인 성공으로 대체하지 않았고, 기존 record/payload는 바꾸지 않았다. provenance는 `NOT_VERIFIED`, 입력은 합성, 침해 판정은 별개다.

**현재 실제 GUI 확인은 BLOCKED**다. 내장 브라우저의 기존 탭 조회는 40초 timeout/kernel reset, 같은 브라우저 연결은 service_info timeout, Windows computer-use 앱 조회도 timeout이었다. Kibana API available·ES 조회 5건은 실제 화면 표시의 증거가 아니다. 이전 Discover 화면을 새 화면 PASS로 재사용하지 않았으며, 새 화면 이미지나 Documents 5를 관측했다고 주장하지 않는다. 새 자동화 패키지 설치·인증서 경고 우회·권한 확대는 하지 않았다.

## 현재 상태와 남은 항목

ELK는 동일 구성·볼륨으로 가드 아래 실행 중이다. 종료 시각과 자원 조건은 그대로이며 중단 시 원문/볼륨/PQ·이전 FAIL을 보존한다.

시험 후 Gateway 복구의 첫 시도에서는 모델 시작 전 자원 조회용 PowerShell/CIM/Storage 호출이 15초에 timeout됐다. `start_attempted=false`, `generate_requests=0`인 실패 receipt를 보존했다. 이를 메모리 부족이나 모델 오류로 바꾸지 않았다. 기존 ELK 가드와 같은 Windows `GlobalMemoryStatusEx` + 디스크 free byte 직접 조회로 **owned_runtime의 자원 조회만** 바꿨다. 8GiB RAM·C 여유 기준, 관측 실패의 중단, 실제 파일 SHA·리스너/프로세스 신원 확인은 유지했다. 실패를 0이나 오래된 관측으로 대신하지 않는다. 실제 직접 조회는 한 표본에서 0.159ms였고 API 값과 8GiB 기준 충족을 기록했다. 이 수치를 일반적인 조회 SLA로 확대하지 않는다.

이 자원 조회·기존 모델 경계 영향 검사 **87 PASS**를 추가로 확인했다. 실행기 54건과 별도 집합이며 중복 재실행 수를 더하지 않는다. chat 측정 뒤 추가된 수정은 시작 전 자원 관측 경로이며 chat 검사/생성/전달 코드는 변경하지 않았다. 수정 뒤 실제 모델 기동·신원 확인·Gateway liveness를 별도로 기록하고 앞선 추론을 새 프로세스의 추론 성공으로 재사용하지 않는다.

시험의 모델 2회 수명은 소유 서버 정리 후 같은 Gateway 구성으로 재기동해 운영 예산 2회를 복구했다. 새 프로세스의 liveness/수신 주소는 snapshot으로 확인하며 이를 새 추론 인수로 간주하지 않는다.

남은 항목은 GUI 도구 복구 후 실제 화면 5건 대조, 전체 구성에서 냉기동 지연의 추가 개선, 더 긴 부하 관측이다. 전체 E2E·릴리스 PASS를 선언하지 않는다. 자동 cache eviction·WSL 재시작·힙 축소를 무조건 추가하기보다 현재 호스트 전체 메모리 예산과 측정된 모델 로딩 비용을 먼저 기준으로 삼는다.
