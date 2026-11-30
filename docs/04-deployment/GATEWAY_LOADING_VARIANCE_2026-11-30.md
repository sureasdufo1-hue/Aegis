# Gateway 냉기동 편차·모델 로딩 조사 — 2026-11-30

냉기동 15초 목표는 **FAIL**이다. 마지막 현재 프로필의 실제 chat은 52.32초였고, 이 한 번을 안정적인 개선으로 일반화하지 않는다. 이번에 확인하고 수정한 결함은 **모델 종료 후 자식 프로세스가 남는 메모리 정리 오류**다. 모델이 적재된 상태의 새 종료 경로는 실측 PASS다. 기만·AI Canary는 v3.0으로 유지한다.

증거: `evidence/EV-AI-COLDSTART-002/`. 이전 `EV-AI-COLDSTART-001` 및 모든 FAIL·BLOCKED 기록은 유지한다. 공식 gate 레지스트리는 변경하지 않는다.

## 부하와 입력

동일한 ELK 8.19.20 세 컨테이너·볼륨·메모리 설정과 Wazuh 4.14.7 세 컨테이너, VMware VM 4개를 유지했다. 각 성공한 묶음의 시작/끝에 6개 컨테이너 실행·OOM 없음과 VM 프로세스 4개를 확인했다. ELK 기존 5GiB RAM 가드·저장소 조건·16:03:12 KST 종료 시각은 유지했다. 이번 수집 구간에 가드 중단 기록은 없었다. OS·브라우저·백그라운드 부하 전체를 통제한 벤치마크는 아니다.

고정 Ollama 0.33.3·Qwen2.5 7B Q4_K_M·8K, 시스템 지시·출력 상한 1024·60초 idle unload·신원 재확인·입출력 검사·감사·TLS 검증을 유지했다. 이전과 같은 합성 chat 요청 바이트의 SHA는 `b8e647cc0e506185fd129700382ffd730f9f5dc1ce65922cf9b988d068341a28`다. 실제 침해 증거나 분석가 승인으로 취급하지 않는다. 호출 직전 resident model 0을 확인했다. 모델 수명 냉기동이며 OS 파일 캐시 냉기동은 아니다. preload 생성은 하지 않았다.

## 로딩 병목과 편차

| 실제 측정 | HTTP 전체 | native load | prompt 평가 | 출력 token | 결과 |
|---|---:|---:|---:|---:|---|
| 현재 설정 재측정 1 | HTTP 시간 기록 실패 | 87.10초 | 12.02초 | 8 | native 완료, HTTP 수치 미집계 |
| 현재 설정 재측정 2 | 75.10초 | 66.47초 | 7.18초 | 8 | HTTP200, 15초 FAIL |
| mmap + no-repack 후보 1 | 79.38초 | 69.99초 | 7.51초 | 6 | HTTP200, 15초 FAIL |
| mmap + no-repack 후보 2 | 78.28초 | 67.35초 | 9.32초 | 8 | HTTP200, 15초 FAIL |
| 현재 설정·정리 수정 후 | 52.32초 | 40.23초 | 8.88초 | 8 | HTTP200, 15초 FAIL |

첫 재측정은 native 응답을 받은 뒤 임시 측정 스크립트의 상대/절대 경로 오류로 HTTP receipt 저장에 실패했다. native receipt와 자원 표본은 보존했다. 이 표본에는 pytest 실행도 겹쳤으므로 깨끗한 A/B 기준으로 사용하지 않는다. 이후 경로 처리를 수정했다. 중간 검사 수를 최종 검사에 합산하지 않는다.

현재 설정의 첫 두 구간에서 물리 디스크 읽기 약 4.54GiB·3.05GiB가 관측됐고, 마지막은 약 2.25GiB였다. 첫 모델 프로세스의 read counter 증가량은 약 4.36GiB였다. 프로세스 read counter와 시스템 물리 읽기는 서로 다른 측정이다. 마지막에도 native load가 전체 HTTP 시간의 약 77%를 차지했다. 모델 로딩이 주요 지연 구간이며, 매번 큰 가중치를 다시 읽는 비용과 파일 캐시/공유 I/O 상태가 편차의 유력한 원인이다. 이 상관관계를 디스크만의 인과 효과, AV 병목 또는 정리 수정의 지연 절감량으로 단정하지 않는다.

Windows 저장소 조회에서 C:·I:는 모두 Disk 0, HGST HUS722T2TALA604 SATA **HDD**로 확인됐다. I: 이동만으로 별도 디스크 효과가 생기지 않는다. 이번에는 모델 cache를 이동하거나 디스크·방화벽·백신·VM/ELK 부하를 변경하지 않았다.

mmap 후보는 [고정 버전 scheduler](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/server/sched.go)와 [옵션 정의](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/api/types.go)를 확인한 뒤 실제 native `load_mode=mmap`과 CPU_REPACK 버퍼 부재를 대조했다. 후보 두 번의 편차는 작았지만 현재 설정보다 빠르다는 근거가 없고 2회로 안정성을 증명할 수 없다. **후보 코드·설정·실패/성공 관측은 runtime에 보존하고, 제품 코드의 mmap 선택 옵션은 원복했다.** 운영은 직전 `cpu_repack=false`·mmap runtime 기본값이다.

## 메모리 정리 결함과 수정

이전 종료 receipt는 부모 Ollama·11434 리스너 종료만 확인했다. 실제로는 그 부모가 시작한 `llama-server` PID 19600이 약 5GiB RSS로 남았다. 다음 후보 기동은 free RAM 7,132,164,096 bytes에서 기존 8GiB 시작 조건에 막혀 generate0으로 중단됐다. 모델 파일·공유 서비스가 문제가 없다고 가정해 가드를 낮추지 않았다.

기존 native receipt의 부모 PID 23040, 수집 중 관측한 자식 PID·시작 시각·부모 관계·설치 경로·runner 전체 SHA를 대조한 뒤 해당 자식 하나만 정리했다. 여유 RAM은 약 6.6GiB에서 11.6GiB로 회복했다. 이전 부모/리스너 PASS를 전체 프로세스 트리와 메모리 반환의 증거로 사용하지 않는다. 이는 재기동 실패의 확인된 원인이며, 앞선 모든 냉기동 편차의 원인으로 확대하지 않는다.

`stop_owned_server`는 이제 살아 있는 소유 부모에서 자식을 관측하고 시작 시각·설치 경로를 확인한다. 소유 Ollama/llama-server와 해당 부모의 Windows System32 conhost만 허용하며 이름 전체 종료는 하지 않는다. 부모 종료 후 확인한 자식을 정리하고 잔존 여부를 확인한다. 불명확한 자식, 관측 전 부모 종료, snapshot 이후 자식 생성, 미종료는 성공으로 처리하지 않는다. psutil의 PID 재사용 확인을 유지한다. snapshot 방식이 모든 적대적 프로세스 생성 경쟁을 격리하는 OS sandbox라고 주장하지 않는다.

후보 수명 종료 때 터미널 Ctrl+C가 래퍼만 끝내고 Gateway를 남긴 별도 실패도 보존했다. 해당 수명에는 최종 native 종료 receipt가 없으며 정상 CLI 정리 PASS로 계산하지 않는다. 저장된 PID·시작 시각·명령/부모 관계를 확인해 그 수명만 복구했다. 종료 경로에는 선택적 `--stop-file`을 추가했다. 처음에 존재하지 않는 절대 로컬 경로를 운영자가 생성하면 **이 CLI의** `server.should_exit`만 설정한다. 새 HTTP 종료 API·권한·자동 조치는 없다.

실제 마지막 chat 완료 직후 이 신호로 종료했다. **CLI exit0**, native generate1, 부모 PID23892와 소유 자식 3개 종료·잔존0·리스너 없음·모델 cache 보존을 확인했다. 독립 관측에서도 Ollama/llama-server 잔존0이었다. 이것이 이번 정리 PASS의 범위다. API/model 기능 완료 및 15초 SLA와 구분한다.

## 운영 복귀와 확인

```powershell
python -u -X utf8 scripts/run_ai_gateway.py --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-loading-variance-2026-11-30/operation01/gateway-model-config.private.json --siem-config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-coldstart-2026-11-30/no-repack01/relay-config.private.json --stop-file C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-loading-variance-2026-11-30/operation01/operator.stop --port 18080
```

이 경로로 현재 실행 중이다. TLS health200, 모델 resident0·생성0/예산2, loopback native 리스너, ELK/Wazuh 6종·VM 4개를 확인했다. 새 운영 수명의 종료는 아직 관측하지 않았다. 종료가 필요하면 위 **operation01/operator.stop** 파일만 생성한다. 재기동에는 새로 존재하지 않는 stop-file 경로를 선택하고 설정/복구 기록을 유지한다.

최종 영향 검사 **177 PASS**, Ruff 통과. native 추론/실제 종료와 mock 검사를 분리한다. 기존 untracked `tests/test_model_activation.py`는 원 사본을 보존하고 기존 FakeProcess 시험 한 곳의 ancestry mock·새 반환 필드만 맞췄다. 그 전체 파일을 이번 커밋에 편입하지 않으며 manifest에 로컬 bytes를 결속한다. 신규 회귀 검사는 tracked host-model 시험에 둔다. 키·암호·원문 prompt/response·private 설정·원본 데이터는 Git에 넣지 않는다.

## 다음 개선의 조건

현재 증거로 소프트웨어 설정 하나만 바꿔 15초를 보장할 수 없다. 다음 하드웨어 조치는 **별도 SSD/NVMe가 실제로 사용 가능할 때** 동일 SHA의 모델 cache를 그 장치에 배치하고 기존 HDD 원본을 보존하는 것이다. 현재는 대상 장치가 없어 적용하지 않았다. 그때도 OS 파일 캐시 상태·주변 부하를 기록하고 동일 chat을 재측정해야 한다. 단순한 warm 유지나 preload를 냉기동 개선으로 집계하지 않는다.
