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

생성 시각: 2026\-11\-27T00:43:15\.459298Z
초안 참조: 252988a26569e0553f95558398eb15a48ba97ee7a2e2f7282fe8a635bfc4eea0

제공된 보존 대응 사례는 버전 1\.2\.6의 minimist 패키지에서 GHSA\-xvch\-5gv4\-984h 사례와 CVE\-2021\-44906 취약점 식별자를 포함한다\. OpenVEX 문서는 CVE\-2021\-44906만을 언급한다\.
근거: A1, A2

### 다음 조사 질문

- 보존 대응 사례와 OpenVEX 문서의 관측을 비교해보세요\. 이 두 자료는 각각 어떤 취약점 식별자를 포함하고 있습니까?
  - 이유: 보존 대응 사례는 두 취약점 식별자를 포함하지만, OpenVEX 문서는 하나만 언급한다\.
  - 근거: A1, A2
- 현재 배포 상태를 확인하기 위해 어떤 기록을 확인해야 하나요? 현재 배포 상태는 어떻게 확인할 수 있습니까?
  - 이유: 현재 배포 상태는 원문/PCAP를 확인해야 하지만, 이 정보는 제공되지 않았습니다\.
  - 근거: A1, A2

### 미확인

- SOC 사례와 취약점 평가 결과는 미제공 자료로, 현재 배포 상태를 확인하는데 필요한 정보가 없습니다\.

### 사용한 근거와 검토 참고 지식

- A1 · asset\-ref\-bd1608ee06e92753c6a19991 · SHA-256 4b182f25984d46de75b04851263cb0529200b61ff2c47ea0e0977cac97705bb4
  - 종류/해시 범위: NATIVE\_PATCH\_CASE\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-bd1608ee06e92753c6a19991
  - 참고 내용: Registered retained patch case snapshot
- A2 · asset\-ref\-e9bb44cb9b7b9b59d3c83b16 · SHA-256 106e615fc6cecd30c3689d33c96de57264619035739a986f70f442563246b498
  - 종류/해시 범위: OPENVEX\_SNAPSHOT / REGISTERED\_SOURCE\_RESULT\_BYTES\_OR\_SAFE\_PROJECTION
  - 원천 근거: asset\-ref\-e9bb44cb9b7b9b59d3c83b16
  - 참고 내용: Registered retained OpenVEX product statements
