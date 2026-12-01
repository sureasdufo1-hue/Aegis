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

## AI 조사 브리핑 — 채택

모델 초안이며 기존 사건 판정과 구분합니다.

생성 시각: 2026\-11\-27T01:25:52\.284799Z
초안 참조: f9903ce2ebcda57b2aa8735add1e4d38d8817501b809cde34f37fc59e012a8e5

작성 방식: 관측 요약·범위 설명은 실측값에서 정리한 문장 중 모델이 선택하며, 조사 질문은 모델이 작성합니다.

보존 대응 발췌 1건의 패키지는 minimist이며 기록 버전은 1\.2\.6입니다\. 제품 관측 발췌 2건의 제공된 고유 식별자는 1개이며 CVE\-2021\-44906가 포함됩니다\.
근거: A1, A2

### 다음 조사 질문

- 관측 필드 minimist 1\.2\.6와 CVE\-2021\-44906을 확인하려면 어떤 제품 관측 기록을 대조해야 합니까?
  - 이유: 이 비교는 보존 기록의 연결 범위를 확인하며 현재 배포를 판정하지 않습니다\.
  - 근거: A1, A2
- 현재 실행 제품의 버전과 관측 시각을 확인하려면 어떤 새 기록을 확보해야 합니까?
  - 이유: 현재 배포 버전이나 관측 시각은 이 보존 발췌의 사실로 확정할 수 없습니다\.
  - 근거: A1, A2

### 미확인

- 현재 실행 제품의 버전과 관측 시각은 보존 발췌만으로 확인되지 않았습니다\.

### 사용한 근거와 검토 참고 지식

- A1 · asset\-ref\-bd1608ee06e92753c6a19991 · SHA-256 4b182f25984d46de75b04851263cb0529200b61ff2c47ea0e0977cac97705bb4
  - 종류/해시 범위: NATIVE\_PATCH\_CASE\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-bd1608ee06e92753c6a19991
  - 참고 내용: Registered retained patch case snapshot
- A2 · asset\-ref\-e9bb44cb9b7b9b59d3c83b16 · SHA-256 106e615fc6cecd30c3689d33c96de57264619035739a986f70f442563246b498
  - 종류/해시 범위: OPENVEX\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-e9bb44cb9b7b9b59d3c83b16
  - 참고 내용: Registered retained OpenVEX product statements

### 별도 로컬 검토

검토자 표시: Codex 위임 검토
결정: ACCEPT
사유: 제공된 보존 실측의 패키지·버전·CVE, 제품 2행과 고유 식별자 1개를 대조했습니다\. 기록 연결 질문과 현재 실행 버전·관측 시각 질문의 근거와 역할을 확인했으며, 현재 배포 판정이나 조치 승인은 포함하지 않습니다\.
로컬 자기 신고 검토이며 원 사건 판정·모델 원문·조치는 변경하지 않습니다.
