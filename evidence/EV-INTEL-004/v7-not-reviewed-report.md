# demo\-web · 격리 패치 대상

Scope: registered local read-only results.
Origin: HISTORICAL_MEASURED
Context SHA-256: d8c3e161ecc3415a7597f4524603a20045a51a5303da45755cda86a806875cab

Measurement, vulnerability judgment, incident verdict, response phase, and approval remain separate.

- Binding: patch / 87c6f1b8\-cdb2\-4828\-b7ff\-1d2e0d352213 · 지정 state의 native targetEngineId와 등록 demo\-web의 연결; 다른 엔진/VM과 별도 · SHA-256 4b182f25984d46de75b04851263cb0529200b61ff2c47ea0e0977cac97705bb4 · HISTORICAL_MEASURED
- Response GHSA\-xvch\-5gv4\-984h: phase resolved; vulnerability judgment unaffected; approval record CONSUMED\_RECORD\_NOT\_REUSABLE · HISTORICAL_MEASURED
  - Recorded active artifact component: minimist; version 1\.2\.6; product SHA-256 72a8f5824b722a534a44e45dbff1afaa2bc986ab5ef2da6e841f1d918da6ddc6. This retained snapshot does not establish a current deployment.
- OpenVEX CVE\-2021\-44906 / 72a8f5824b722a534a44e45dbff1afaa2bc986ab5ef2da6e841f1d918da6ddc6: fixed · HISTORICAL_MEASURED
- OpenVEX CVE\-2021\-44906 / 79ad91fb1e87b8dd5112ced26726a507d8c868ad3293aca4c519861e4adba22d: affected · HISTORICAL_MEASURED

Source references:

- asset-ref-bd1608ee06e92753c6a19991 · patch / NATIVE\_PATCH\_CASE\_SNAPSHOT · HISTORICAL_MEASURED · SHA-256 4b182f25984d46de75b04851263cb0529200b61ff2c47ea0e0977cac97705bb4
- asset-ref-e9bb44cb9b7b9b59d3c83b16 · patch / OPENVEX\_SNAPSHOT · HISTORICAL_MEASURED · SHA-256 106e615fc6cecd30c3689d33c96de57264619035739a986f70f442563246b498

The read-only source adapter created no actions or approval requests and executed no model.
Any AI draft and its review appear separately.

## AI 조사 브리핑 — 미검토

모델 초안이며 기존 사건 판정과 구분합니다.

생성 시각: 2026\-11\-27T01:05:53\.041839Z
초안 참조: ce18dd496af8372c30a18dd229c85be68c61f47e6afab2ad67a4acfab90c80ec

작성 방식: 관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델이 선택하며, 조사 질문은 모델이 작성합니다.

보존 대응 발췌 1건의 패키지는 minimist이며 기록 버전은 1\.2\.6입니다\. 제품 관측 발췌 2건의 제공된 고유 식별자는 1개이며 CVE\-2021\-44906가 포함됩니다\.
근거: A1, A2

### 다음 조사 질문

- 인용한 발췌의 관측 필드를 구분해 기록 관계를 대조하는 기록은 어디에 있나요?
  - 이유: 이 비교는 보존 기록의 연결 범위를 확인하며 현재 배포를 판정하지 않습니다\.
  - 근거: A1, A2
- 현재 배포 버전이나 관측 시각은 이 보존 발췌의 사실로 확정할 수 없는 기록은 어디에 있나요?
  - 이유: 입력은 보존 관측이므로 현재 실행 상태는 별도 시점의 기록으로 구분해야 합니다\.
  - 근거: A1, A2

### 미확인

- 이 모델 발췌에는 SOC 사례 자료가 제공되지 않았습니다\.
- 이 모델 발췌에는 취약점 평가 결과 자료가 제공되지 않았습니다\.

### 사용한 근거와 검토 참고 지식

- A1 · asset\-ref\-bd1608ee06e92753c6a19991 · SHA-256 4b182f25984d46de75b04851263cb0529200b61ff2c47ea0e0977cac97705bb4
  - 종류/해시 범위: NATIVE\_PATCH\_CASE\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-bd1608ee06e92753c6a19991
  - 참고 내용: Registered retained patch case snapshot
- A2 · asset\-ref\-e9bb44cb9b7b9b59d3c83b16 · SHA-256 106e615fc6cecd30c3689d33c96de57264619035739a986f70f442563246b498
  - 종류/해시 범위: OPENVEX\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-e9bb44cb9b7b9b59d3c83b16
  - 참고 내용: Registered retained OpenVEX product statements
