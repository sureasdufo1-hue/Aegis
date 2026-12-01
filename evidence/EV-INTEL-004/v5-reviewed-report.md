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

## AI 조사 브리핑 — 기각

모델 초안이며 기존 사건 판정과 구분합니다.

생성 시각: 2026\-11\-27T00:27:58\.814332Z
초안 참조: d47b4fa412b6f9496452854bfe1b6ceddc9a672684418a01ab71e5bfa586bdd9

보존 대응 사례에서 버전 1\.2\.6의 minimist 패키지와 취약점 GHSA\-xvch\-5gv4\-984h, CVE\-2021\-44906 관련\. OpenVEX 문서에서 두 취약점 식별자 확인\.
근거: A1, A2

### 다음 조사 질문

- 보존 대응 사례와 OpenVEX 문서의 관측을 비교하라\.
  - 이유: 보존 대응 사례에서 특정 패키지 버전과 취약점 식별자를 확인했으나, OpenVEX 문서에서는 취약점 식별자만 확인됨\.
  - 근거: A1, A2
- 현재 배포 버전은 어떻게 확인할 수 있나?
  - 이유: 현재 배포 버전은 제공된 참조에서 확인할 수 없음\.
  - 근거: A1, A2

### 미확인

- SOC 사례
- 취약점 평가 결과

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
결정: REJECT
사유: 제품 관측 2행에 같은 CVE\-2021\-44906이 반복되는데 요약이 취약점 식별자 2개로 오해될 수 있게 서술했습니다\. 비교 문구는 구체적인 조사 질문이 아니며, 모델에 생략된 해시가 원 자료에 없는 것처럼 읽힐 수 있습니다\. 조사 초안을 기각하고 별도 검토 의견을 기록합니다\.
로컬 자기 신고 검토이며 원 사건 판정·모델 원문·조치는 변경하지 않습니다.

검토자 수정 의견: 보존 대응 사례에는 minimist 1\.2\.6과 GHSA\-xvch\-5gv4\-984h·CVE\-2021\-44906이 기록되어 있습니다\. OpenVEX 문서 1개의 제품 관측 2행에는 같은 CVE 식별자 1개가 반복됩니다\. 전체 제품 해시는 원 자료와 분석가 화면에 보존되어 있으며 현재 배포 상태는 이 과거 자료로 확정되지 않습니다\.
