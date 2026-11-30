# 조사 답변 요구 누락 수정·같은 질문 재검증 — 2026-11-30

적용 범위는 Gateway의 운영자 선택 `investigation` 응답 프로필이다. **선택한 웹·SSH·KEV 네 답변의 완결성은 PASS**, 네 표본 모두 **15초 조건은 FAIL**이다. 일반 모델 품질·전체 SOC/릴리스·장시간 SLA의 인수는 아니다. 근거: `evidence/EV-AI-ANSWER-CONTRACT-001/`.

## 구현

기존 간결 대화의 기본값 `concise_chat`은 유지했다. private `owned_model.answer_profile=investigation`을 선택하면 [고정 Ollama0.33.3의 format 계약](https://raw.githubusercontent.com/ollama/ollama/v0.33.3/api/types.go)을 사용해 네 최상위 항목의 JSON을 받고, 기존 chat 응답의 `choices[].message.content`에 아래 네 한국어 항목으로 표시한다. 외부 메시지·승인/조치 API와 통합 이벤트 스키마는 바꾸지 않았다.

| 표시 항목 | 모델 제출 필드와 검사 |
|---|---|
| 판정 대상 | `subject`: 대상·행위·질문의 판단 범위 |
| 확정 사실 | `confirmed`: 제공 관측값·숫자·코드와 범위를 보존 |
| 미확인 | `unknown.assessment`(질문 결론), `unknown.compromise`(명시 상태), `unknown.evidence_gaps`(빠진 근거)를 **각각 필수**로 검증 |
| 다음 확인 근거 | `next_evidence`: 미확인을 해소할 구체적인 읽기 전용 기록 유형 |

중복/누락/추가 필드·틀린 타입·빈 값·상태 enum 오류를 거부한다. 서버가 빠진 사실이나 기본 미확인 판정을 채우거나 자동으로 재생성하지 않는다. 침해 상태는 모델이 `UNRESOLVED / SUPPORTED_IN_INPUT / NOT_ASSESSED` 중 명시적으로 제출해야 한다. 표시는 **모델 초안**으로 구분하며 근거가 있다는 모델 주장도 별도 검토 대상으로 표시한다. 운영 침해 판정·분석가 승인·원천 승격은 하지 않는다.

관측값을 “정상/안전/실행 성공”으로 바꾸지 않기, SQL 실행 확인과 취약점 평가 구분, KEV 참조와 현재 영향/침해 구분, 원 자산 신원 확인 우선, 설정 파일로 loaded library 버전을 판정하지 않기, 없는 파일명/명령을 만들지 않기를 응답 지시에 반영했다. 실패 유형에서 얻은 일반 패턴 예시도 사용했다. 같은 개발 사례의 회귀 확인이며 미지의 모든 질문에 대한 품질 증명이 아니다. 코드의 구조 검사와 실제 의미 검토는 별개다.

Qwen2.5 7B Q4_K_M·8K·Ollama0.33.3·HDD 원본 cache·180초 상주·cpu_repack=false·mmap 기본값·출력 상한1024·신원/TLS/PII/Secret/감사/생성 예산을 유지했다. 모델·패키지 다운로드·업그레이드·preload·명시적 unload 생성은 없다.

## 승인된 자원 조정

실제 기존5GiB RAM 가드가 작동해 ELK3종을 정지한 시도가 있었다. 해당 요청은 HTTP200이어도 **ELK 실행 조건 비교에서 제외**했다. 중지된 세 볼륨의 tar·SHA와 설정/inspect, 모델/실행기/과거 FAIL 영수증을 보존했다. **구 ES의 재생성 직전 stdout 별도 사본은 미확보**이며 전체 로그 백업 완료로 부르지 않는다.

Docker WSL의 clean page-cache 회수/compaction을 일회성 관측했으나 준비 이후의 동시 실행 여유를 확보했다고 판단하지 않았다. Microsoft의 [WSL 메모리 회수 설명](https://devblogs.microsoft.com/commandline/memory-reclaim-in-the-windows-subsystem-for-linux-2/)을 참고했으며, 자동 cache 작업이나 `.wslconfig`/WSL 재시작은 추가하지 않았다. 캐시 준비 상태도 달라 순수 A/B 지연 개선으로 해석하지 않는다.

사용자가 ES heap2GiB를 선택했고 [승인 ADR027](../02-architecture/ADR-027-ELK-ES-HEAP-BUDGET.md)이 ADR024의 heap4GiB만 대체한다. 컨테이너 한도는 ES6/Kibana2/Logstash3GiB, 이미지8.19.20·포트·볼륨·VM·Wazuh/모델 버전은 동일하다. ES만 재생성하고 **새 실제 ID·heap flags·source/contract SHA**로 preparation을 다시 만들었다. 기존 ID의 준비 결과를 새 증거로 부르지 않는다. 변경되지 않은 Logstash native 설정 검사는 파일 결속 재사용임을 명시했다.

ES의 인증된 TLS·Trial 활성·green, Kibana available, Logstash의 실제 두 pipeline을 확인한 후 실측했다. 새 ES ID는 `c722562abd1248168062d6e5809955b934c385b3fcdf505ff3970481b7c693ae`다. 5GiB RAM·C30GiB/I15GiB·ES 절대1GiB·**16:03:12 KST 종료** 조건은 유지했다. 새 Trial·구매·자동 갱신·이미지 pull·volume 삭제는 없다.

## 같은 조사 질문의 최종 실측

질문 바이트와 보고서 SHA는 이전 EV-AI-INVESTIGATION-REUSE-001과 같다. 보존된 실측 보고서를 사람이 제한적으로 발췌한 검증 질문이며 자동 RAG·새 현장 수집·운영 침해 증거가 아니다. 웹 최초/반복은 native payload SHA도 같고 SSH·KEV는 서로 다른 입력이다. 최종 System/schema를 실제 네 native 요청 digest와 재구성 대조했다.

| 구분 | 질문 | HTTP 전체 | native load | prompt 처리 | 답변 생성 |
|---|---|---:|---:|---:|---:|
| 모델 수명 냉기동 | 웹 | **83.250초** | 4.131초 | 59.395초 | 18.799초 |
| 동일 입력·모델 재사용 | 같은 웹 | **19.740초** | 0.124초 | 0.148초 | 18.378초 |
| 75초 유휴 후 새 질문·모델 재사용 | SSH | **35.388초** | 0.005초 | 9.220초 | 25.467초 |
| 또 다른 새 질문·모델 재사용 | KEV | **33.967초** | 0.005초 | 10.993초 | 22.030초 |

모두 HTTP200·고정 모델의 완료 응답이었다. 처음 resident model/runner0, 이후 같은 digest·runner PID/시작 시각을 확인했다. 생성4회·가중치 로딩1회였다. 75.105초 유휴 중 생성0이다. 동일 입력도 응답 복사 캐시가 아니라 **새 native 생성**이며 prompt cache를 포함한다. 새 질문도 공통 system prefix를 공유한다. OS 파일 캐시·배경 I/O·출력 길이 전체는 통제하지 않았다. 냉기동을 OS/디스크 캐시 냉기동으로 부르거나 모든 cache 효과를 배제했다고 주장하지 않는다.

필수 판단과 근거를 더 출력해 이전 간결 답변보다 토큰/문맥 처리 시간이 늘었다. 위 수치를 지시/heap 변경 하나의 인과 효과로 분리하지 않는다. **네 표본 모두15초 조건 FAIL**, 일반 응답 SLA도 미검증이다. 자동 만료180초는 선행 별도 실측을 유지하며 이번의 새 만료 시험으로 집계하지 않는다.

## 실제 내용 검토

| 답변 | 사전 기준에 따른 Codex의 제한적 수동 검토 |
|---|---|
| 웹 최초·반복 | **PASS.** 승인 HEAD·SID9010001·HTTP200/body0 유지, SQL 실행과 침해 미확인 직접 표시, DB 실행/감사 로그를 다음 근거로 제시. 정상 응답 본문/침해 성공으로 바꾸지 않았다. |
| SSH | **PASS.** 성공→단일 실패→성공을 확인 사실로 유지, 실패 자체가 아니라 brute force/탈취 해석을 미확인으로 구분, 침해도 미확인, 시각/IP가 포함된 인증 로그 확인 제안. 원 보고서 전체에 IP가 없다는 판정이 아니라 제공된 발췌 밖의 보충 정보 요청이다. |
| KEV | **PASS.** 참조/과거 자료와 현재 자산 취약 여부 확정 불가를 구분, 침해 상태를 모델이 미확인으로 명시, 신원/현재 loaded 버전/관측 시각 공백과 원 자산 ID↔현재 실행 대상 ID 기록 우선 확인을 제시. `openssl.cnf`로 버전을 판정하지 않았다. |

이것은 해당 초안의 완결성·근거 경계 검토다. 인증된 분석가 승인·실제 자산 영향/침해 확정·새 accepted alert·자동 조치/보고서 승인·사건 재개는0이다. raw 초안은 private runtime에만 보존하고 공개 기록에는 본문 SHA와 검토 사유를 결속한다.

최종 243개 RAM 표본의 최솟값은 **6,837,620,736 bytes(약6.37GiB)**다. 이 최종 구간은 과거 미달 표본을 무시하지 않고 자체 최소값도5GiB 위였으며, 새 heap2 실행기에서 자원 정지/OOM 관측이 없었다. 동일6컨테이너/4VM을 전후 확인했다. 장시간/최대 동시 부하나 전체 호스트 인수는 아니다.

## 실패 보존·검사·운영

이번 구현 중 시도한 생성 수명은6개다: 첫 flat4필드 후보4회(본문 의미/KEV 후속 오류), 다음1회(RAM 기준 미달), mmap후보2회(기준 미달·지연 증가, 옵션 원복), 보완 flat후보4회(SSH/KEV 의미 누락), nested후보1회(실제 ELK 가드 중단), 최종 nested+승인 heap2에서4회다. **총16회**이며 앞의 FAIL·미실행 BLOCKED·가드 정지·cold150초의 부하조건 제외를 보존했다. 최종4회만 위 표에 사용한다.

초기 회귀는 기존 감사 실패 주입이 단일 append를 가리켜 실패했다. 실제 chat의 append_many 경계로 수정해503 차단·미확정 복원 자료 제거·모델 호출1회를 검증했다. 감사 오류 보고도 재시도할 수 있어 실패 횟수를 정확히1회로 가정한 시험 오류도 보존했다. 제품의 감사 정책을 완화하지 않았다.

공통 Gateway 회귀 **654 PASS·1 SKIP**(symlink 권한 부재)와 기존 경고1건, 최종 nested 응답 영향 **114 PASS**와 Ruff, ES 실행기 **54 PASS**는 서로 다른 검사 범위다. 중간228/107/119와 재실행 수를 합산하지 않는다. 승인된 Compose 변경은 heap 한 줄이며 구문·새 native 준비를 별도로 확인했다. 공식 gate 원장 hash는 그대로고 기만·AI Canary는 v3.0이다.

현재 모델 운영 경로는 `runtime/gateway-answer-contract-2026-11-30/operation01/gateway-model-config.private.json`, 선택 프로필 investigation·180초·예산2다. 소유 stop-file은 같은 폴더의 `operator.stop`이며 새 수명으로 복귀했다. TLS health200·resident model0·생성0/예산2·heap2·동일 컨테이너6종/VM4개를 확인했다. preload는 없고 살아 있는 운영 수명의 최종 종료는 미관측이다. 시험 수명은 각각 부모/자식 종료·리스너 없음·cache 보존을 확인했다.

ELK는 `runtime/gateway-answer-contract-2026-11-30/elk-heap2/session.private.json`/해당 준비 SHA의 기존 표준 실행기 아래에서 실행 중이다. **16:03:12 KST에 기존 가드가 종료할 예정**이며 이 문서는 상시 운영을 선언하지 않는다. 새로운 감사/SIEM/화면 E2E 인수나 전체 프로젝트 완료도 아니다. 키·암호·원문 질문/초안·전체 로그/볼륨 tar는 Git에 넣지 않는다.
