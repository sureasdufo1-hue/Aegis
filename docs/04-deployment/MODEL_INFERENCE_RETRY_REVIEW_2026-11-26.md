# 동일 모델의 제한된 추론 보완 검토

> **후속 결정/실행:** 사용자가 “웹 추가1회·진단1회 진행”을 선택했다. 아래는 적용 전 검토 이력이다. 실제 생성2건·의미 FAIL·사후 거절 수정·종료 결과는 [실행 기록](LOCAL_MODEL_INTEGRATION_EXECUTION_2026-11-26.md)을 따른다.

Date: 2026-11-26 KST. 새 모델·runtime 변경안이 아니다. 승인 ADR019의 Ollama0.33.3/Qwen2.5 7B Q4_K_M/context8,192·고정 SHA를 유지한다.

## 실제 관측

- 승인 후 모델 취득 exit0, manifest/config/전체4layer와 실행 파일 SHA 검사 및 소유 서버 PID25508·server0.33.3·명시 cache 연결을 통과했다.
- 웹 요청은 `2026-11-26T04:41:32.853356Z`에 보냈으나180초 안에 완성 응답을 받지 못했다. 반환은503·`generate_request_dispatched=true`, `generate_response_received=false`, `model_executed=null`, `execution_outcome=UNKNOWN`이다. 자동 Mock·재시도·승인/조치 생성은 없었다.
- 서버 진행 로그에는 입력1,876토큰과 마지막 부분 생성585토큰, 보고된 생성률 약5.65tok/s가 있다. 완성 JSON·정상 종료·분석 품질의 PASS가 아니다. 작은1사례를 전체 모델 성능으로 일반화하지 않는다.
- 진단 사례는 미호출이다. 소유 서버 handle을 종료했고 `2026-11-26T04:45:03.9693037Z`의 실제 OS 조회에서11434 LISTEN0건을 확인했다. 모델 cache는 보존했다.

원문: `runtime/model-integration-2026-11-26/native-session-receipt-02.private.json`, `actual-case-web-sql-20261125-02.private.json`, `owned-server-02.private.stderr.log`, `session02-port-closure-01.private.json`. 실행 소스는 `native-run02-source/`에 보존했다.

## 준비한 보완

1. prompt를 `analysis-only-v3-compact`로 기록하고 요약240자, 사실2/가설1/미확인2/다음 조사1/지식 인용1개 이내로 제한한다. 전체 hash/tuple 반복을 줄인다. JSON schema와 수신 후 검사에도 같은 한도를 적용한다. 근거·판정/출처·secret·조치 경계는 유지한다.
2. 기존 provider 허용 상한인 **300초**를 명시한다. 현재 관측으로 남은 생성 시간이180초를 넘을 수 있어 제안하는 값이며300초 성공을 보장하지 않는다.
3. 이미 취득한 고정 cache를 재검증하고 pull/download를 반복하지 않는다. 동일한 소유 loopback 서버만 사용한다.

구현 후 영향받은 provider/orchestrator/사례 API **85개 로컬 회귀가 PASS(2.07초)**다. 합성/fake HTTP 검사이며 실제 추가 추론은 아직 하지 않았다. 이전180초 실패를 소급 PASS로 바꾸지 않는다.

## 추가로 결정할 실행 범위

**웹 추가1회와 아직 호출하지 않은 진단1회**, 각각 최대300초다. 자동 재시도·다른 모델·추가 다운로드는 없다. 끝나면 소유 서버/session만 복귀하고 cache를 보존한다. 완성 출력·근거/신원 검사를 통과한 항목만 한정 PASS로 기록한다.

추가 선택이 필요한 이유는 사용자가 승인한 이전 C안이 **보존 사례별1회 추론**과 **자동 재시도0**으로 한정됐기 때문이다. 이번 웹 요청1회는 부분 생성만 관측됐어도 사용한 요청으로 기록하며 승인 횟수를 임의 초기화하지 않는다. 이 문서는 추가 요청 승인이나 실제 출력 PASS가 아니다.
