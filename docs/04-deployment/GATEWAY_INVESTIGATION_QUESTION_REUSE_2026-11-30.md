# 서로 다른 보존 조사 질문의 모델 재사용 실측 — 2026-11-30

**180초 상주·새 질문의 모델 runner 재사용은 PASS**다. 동일 입력 반복은 5.19초였지만 다른 조사 질문은 **17.99초·16.06초**였다. 이번 네 표본에서 15초 조건을 충족한 것은 동일 입력 반복뿐이다. **냉기동·새 질문 15초 조건과 전체 답변 완결성은 FAIL**이며 이전 FAIL도 유지한다. 증거: `evidence/EV-AI-INVESTIGATION-REUSE-001/`.

## 질문의 출처와 측정 구분

기존 보고서의 보존 실측 사실을 사람이 제한적으로 발췌해 질문했다. 새 운영 로그 수집이나 자동 RAG 검색·분석가 검토 승인·사건 재개가 아니다. 승인된 Lab 시험의 실제 관측을 운영 침해로 바꾸지 않는다.

| 질문 | 발췌한 근거 | 물은 내용 |
|---|---|---|
| 웹 표식 | WEB_MARKER_CASE_INVESTIGATION_2026-11-25, WEB_CASE_BOUNDED_CLOSURE_2026-11-29 | HEAD 표식·SID9010001·HTTP200/body0과 SQL 실행 미확인 구분, 다음 확인 자료 |
| SSH | INV-AUTH-20261129-01 | 승인 활동 BENIGN·단일 실패 분류 정확·호스트 침해 UNRESOLVED 구분, 추가 근거 |
| Debian/KEV | HEARTBLEED_SOURCE_IMPACT_EXECUTION_2026-11-27, DEBIAN_COMPUTER_SEARCH_2026-11-28 | 과거 KEV 참조와 현재 자산 영향·침해 구분, 원 자산 동일성/loaded OpenSSL 미확인 상태의 우선 확인 |

첫 웹 질문과 반복 질문은 HTTP 입력뿐 아니라 native 요청 payload SHA도 같았다. SSH·KEV는 서로 다른 SHA의 새 질문이며 원 보고서 SHA도 별도로 결속했다. 모든 응답은 미승인 모델 초안이다. 원 사건·자산·accepted 상태·분석가/조치 승인·지식 등록은 수정하지 않았다.

## ELK 실행 상태의 실측

동일 ELK/Wazuh 컨테이너 6종·볼륨·이미지와 VMware VM 프로세스 4개를 시작/끝에 대조했다. Qwen2.5 7B Q4_K_M·8K·Ollama0.33.3·180초 idle 상주·HDD 원본 cache·cpu_repack=false·mmap 기본값·1024 출력 상한·모든 보안 검사를 유지했다. 모델 변경·설치·preload·명시적 unload는 없다.

| 분류 | 질문 | HTTP 전체 | native load | prompt 처리 | 답변 생성 |
|---|---|---:|---:|---:|---:|
| 모델 수명 냉기동 | 웹 | 22.428초 | 3.680초 | 13.629초 | 4.222초 |
| 동일 입력/모델 재사용 | 같은 웹 질문 | 5.194초 | 0.009초 | 0.137초 | 4.478초 |
| 75초 유휴 뒤 새 질문/모델 재사용 | SSH | 17.991초 | 0.006초 | 9.187초 | 8.072초 |
| 또 다른 새 질문/모델 재사용 | Debian/KEV | 16.061초 | 0.004초 | 9.117초 | 5.864초 |

모두 HTTP200·고정 모델의 완료 응답이었다. 첫 호출 전 resident model/runner0, 이후 세 호출의 동일 digest·runner PID/시작 시각을 대조했다. 실제 네 generate에 native 가중치 로딩 표식은 **1회**였다. 새 질문을 포함해 모델을 재사용한 근거다. 75초 유휴 구간에는 생성 호출0이었다. 180초 자동 만료 자체는 이전 EV-AI-RESIDENCY-001의 별도 실측으로 유지하며 이번에 새로 시험했다고 집계하지 않는다.

동일 입력 반복은 prompt cache 효과를 포함한다. 새 질문도 고정 시스템 지시·공통 문맥 prefix를 공유하므로 모든 캐시가 배제된 표본으로 부르지 않는다. 새 질문에서는 모델 로딩보다 prompt 처리와 답변 생성이 큰 구간이었다. 5초대를 다른 질문의 지연으로 일반화하지 않는다.

냉기동은 **모델 수명 기준**이며 OS 파일 캐시는 통제하지 않았다. 기동 시 고정된 전체 SHA 확인 절차를 유지했고, 남은 파일 캐시 효과가 있을 수 있다. 3.68초의 이번 load를 앞선 66~113초와 단순 비교해 HDD 병목이 해결됐다고 주장하지 않는다. 주변 OS·I/O·출력 길이도 통제한 A/B 시험이 아니다.

측정 중 free RAM 최솟값은 **5,875,560,448 bytes(약 5.47GiB)**였다. 기존 5GiB 가드와 16:03:12 KST ELK 종료 시각은 유지했고 해당 구간 자원 정지 기록은 없었다. 장시간·동시 부하 안정성을 인수한 결과는 아니다.

## 답변 검토: 성능과 별개

실제 반환된 한국어 본문을 Codex가 원 질문/보고서와 대조한 제한적 수동 검토다. 인증된 분석가 승인·전수 사실 검증·새 모델 평가 framework는 아니다. 원문 초안은 private runtime에 보존하고 공개 기록은 본문 SHA와 검토 사유만 결속한다.

| 초안 | 제한적 검토 결과 |
|---|---|
| 웹 최초·동일 반복 | **FAIL — 요구 누락.** SQL 실행 미확인은 유지했지만 요청한 다음 확인 자료를 제시하지 않았다. 두 본문은 동일했다. |
| SSH | **PASS — 이 답변의 핵심 질문 범위만.** 단일 실패로 brute force/계정 탈취를 단정하지 않았고 실패와 정상 인증의 시간 간격 확인을 제안했다. 실제 계정 전체 안전·공식 ATT&CK 매핑·조치 승인으로 확대하지 않는다. |
| Debian/KEV | **FAIL — 요구 누락.** 불확실성은 남겼지만 KEV 등재와 자산 취약/침해의 직접적인 구분 답변이 빠졌고, 원 자산 신원 확인보다 현재 버전 확인을 우선 제시했다. 다른 자산의 라이브러리를 대체 근거로 조회하지 않았다. |

따라서 전체 답변 완결성은 FAIL이다. 빠른 응답·한국어 출력·HTTP200만으로 조사 품질 PASS를 선언하지 않는다. 다음 개선 후보는 고정 모델을 유지하면서 응답에 **판정 대상·확정 사실·미확인·다음 근거**를 명시하도록 하는 것이다. 이번 측정 중 prompt/구현을 바꾸거나 실패 답변을 재생성하지 않았다.

## 종료와 운영 상태

시험 생성4회 후 소유 stop-file로 CLI exit0, 부모/자식 종료·리스너 없음·cache 보존을 확인했다. 기존 운영 수명도 생성0 상태로 정상 종료했다. 새 운영 수명은 아래 경로다. 기동 완료 전 health 연결 거부1회는 모델 실패 표본으로 집계하지 않고, 준비 완료 후 별도로 확인한다.

```powershell
python -u -X utf8 scripts/run_ai_gateway.py --config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-investigation-reuse-2026-11-30/operation01/gateway-model-config.private.json --siem-config C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-coldstart-2026-11-30/no-repack01/relay-config.private.json --stop-file C:/Users/user/Documents/ChatGPT/Suricata-Snort-SOC-Lab/runtime/gateway-investigation-reuse-2026-11-30/operation01/operator.stop --port 18080
```

준비 완료 후 TLS health200·resident model0·생성0/예산2·동일 컨테이너6종/VM4개를 확인했다. 운영은 180초를 유지하고 preload를 하지 않는다. 살아 있는 새 수명의 최종 종료는 아직 관측하지 않았다. 감사 relay의 기동을 새 네 사건의 SIEM/화면 연결 인수로 바꾸지 않는다.

제품 코드는 변경하지 않았다. 따라서 이전 201 PASS를 이번 신규 검사 수로 합산하거나 애플리케이션 검사를 다시 늘리지 않았다. 기존 임시 측정 흐름을 사용했고 원 보고서·공식 gate·이전 FAIL·승인 모델/구조/버전은 유지했다. SSD 이전은 보류, 기만·AI Canary는 v3.0, 프로젝트는 IMPLEMENTATION IN PROGRESS다.
