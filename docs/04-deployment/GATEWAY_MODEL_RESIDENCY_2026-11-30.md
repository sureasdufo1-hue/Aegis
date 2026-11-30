# HDD Gateway 모델 상주 시간 조정 — 2026-11-30

이번 Gateway의 모델 상주 시간을 **60초→180초**로 적용했다. 75초 유휴 뒤 동일 모델 runner 재사용과 180초 유휴 뒤 자동 해제는 실측 PASS다. **냉기동 15초 목표는 계속 FAIL**이며 재사용 시간을 냉기동으로 집계하지 않는다. 증거: `evidence/EV-AI-RESIDENCY-001/`.

## 구현과 유지 범위

- 신뢰된 운영 설정 `owned_model.keep_alive_seconds`를 추가했다. **정수 60~300초**만 허용하며 생략 시 기존 60초다. 이번 운영 프로필만 180초를 선택했다. 음수·무제한·0·bool·실수·문자열은 거부한다.
- backend도 같은 경계를 검증하며 HTTP chat 데이터에서 상주 시간을 선택하지 않는다. 기존 요청 스키마는 추가 필드를 거부한다. [고정 Ollama 0.33.3 계약](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/api/types.go)의 요청별 `keep_alive`를 사용한다. host 환경이나 다른 provider의 기본 상주 시간은 변경하지 않는다.
- Qwen2.5 7B Q4_K_M·8K·Ollama 0.33.3, 원본 HDD cache·전체 SHA 검증, `cpu_repack=false`·mmap 기본값, 1024 출력 상한, TLS·신원 재확인·검사·감사·생성 예산을 유지했다. VMware·Wazuh·ELK 고정 버전·볼륨·자원 제한·기존 가드·16:03:12 KST ELK 종료 시각도 유지했다. SSD/NVMe 이전은 보류다.
- 무입력 preload·명시적 unload·주기적인 warm-up 생성은 없다. 승인/조치·분석가 판정·실측/합성 자료 구분은 바꾸지 않는다. 기만·AI Canary는 v3.0이다.

## ELK 실행 상태의 실측

동일한 ELK/Wazuh 컨테이너 6종과 VMware VM 프로세스 4개가 시작/끝에 실행 중이었다. 같은 합성 chat 요청 바이트 SHA는 `b8e647cc0e506185fd129700382ffd730f9f5dc1ce65922cf9b988d068341a28`다. 각 요청에서 고정 모델의 완료 응답을 받았다.

| 구분 | HTTP | 전체 왕복 | native load | 15초 판정 범위 |
|---|---|---:|---:|---|
| 첫 모델 수명 냉기동 | 200 | **78.542초** | 66.607초 | 냉기동 FAIL |
| 75.186초 유휴 후 모델 재사용 | 200 | **2.216초** | 0.141초 | 이 재사용 표본만 기준 충족 |
| 즉시 모델 재사용 | 200 | **1.831초** | 0.007초 | 이 재사용 표본만 기준 충족 |
| 180초 자동 해제 후 냉기동 | 200 | **123.434초** | 113.799초 | 냉기동 FAIL |

첫 냉기동 직전 resident model 0을 확인했다. 이후 75초 동안 생성 요청 없이 기다린 뒤 동일 digest·runner PID/시작 시각이 두 재사용 응답 전후에 유지됨을 확인했다. 기존 60초를 넘긴 공백에서 가중치 재적재 없이 요청을 처리한 것이 이번 개선 근거다. 실제 네 요청은 **냉기동 2건·재사용 2건**이며, 기존 설정에서 네 번 모두 로딩됐을 것이라고 가정하지 않는다.

재사용도 동일 입력을 사용해 prompt cache 효과가 포함될 수 있다. 2초대를 다른 질문·긴 보안 브리핑·모든 동시 요청의 지연으로 일반화하지 않는다. native load 메타데이터가 작게 남는 것과 새로운 runner/가중치 적재는 구분한다.

마지막 재사용 완료 뒤 **180.206초**에 resident model과 runner가 모두 없어졌다. 강제 unload를 호출하지 않았다. 다음 냉기동의 새 runner도 구분했다. OS 파일 캐시·브라우저·백그라운드 I/O 전체는 통제하지 않았으므로 냉기동은 모델 수명 기준이고, 123초를 상주 옵션 자체의 악화 효과로 단정하지 않는다. HDD에서 다시 로딩할 때의 큰 편차와 이전 FAIL은 유지한다.

약 1초 간격 자원 표본 452개의 여유 RAM 최솟값은 **6,387,544,064 bytes(약 5.95GiB)**였다. 이번 구간에는 기존 5GiB ELK 가드 중단 기록이 없었다. 180초 설정은 모델을 더 오래 보유하는 만큼 메모리 점유 시간도 늘린다. 장시간/최대 동시 부하 안정성은 미검증이다.

## 종료·운영 복귀

시험 예산은 생성 4회였다. 실제 4회 후 로컬 종료 신호로 CLI exit0·소유 자식 종료·리스너 없음·cache 보존을 확인했다. 이전 운영 수명도 생성0 상태로 같은 종료 경로에서 정리했다. 부모/리스너만 종료했던 과거 오류와 모든 FAIL·BLOCKED 기록은 보존했고 공식 gate 레지스트리는 변경하지 않았다.

현재 운영 명령:

```powershell
python -u -X utf8 scripts/run_ai_gateway.py --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-residency-2026-11-30/operation01/gateway-model-config.private.json --siem-config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-coldstart-2026-11-30/no-repack01/relay-config.private.json --stop-file C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-residency-2026-11-30/operation01/operator.stop --port 18080
```

180초 설정·새 생성 예산 2회로 복귀하며 preload는 하지 않는다. 운영 시작 상태는 별도 receipt로 확인하고, 아직 끝나지 않은 운영 수명의 종료를 PASS로 미리 판정하지 않는다. 60초로 되돌리려면 소유 stop-file로 정리한 뒤 private 설정 값을 60으로 바꾸거나 생략하고 새로운 미존재 stop-file 경로로 기동한다. 코드·설정의 변경 전 사본은 runtime에 보존한다.

최종 영향 검사 **201 PASS**, Ruff 통과다. mock 검사·native 추론·자동 만료·프로세스 정리의 범위를 구분한다. 이번에는 새 검증 도구나 대시보드 판정 규칙을 추가하지 않았으며, 기존 임시 측정 흐름을 네 사례의 실측에 맞춰 사용했다. private 설정·키·원문 prompt/response는 Git에 넣지 않는다.
