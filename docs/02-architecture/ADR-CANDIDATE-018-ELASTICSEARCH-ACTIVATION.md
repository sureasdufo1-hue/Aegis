# ADR-CANDIDATE-018 — 격리된 Elasticsearch8.19.20 활성화와 유한 Trial 선택

Date: 2026-11-25, Asia/Seoul  
Status: **DRAFT — 사용자 선택 대기, 실제 ES/Trial 미활성화**

## Context

[ADR-017](ADR-017-UNIFIED-EVENT-CONTRACT.md)은 “이 ADR은 새 제품 기동·기존9200 재할당·새 backend 배치 승인이 아니다.”라고 범위를 정했다. [실제 readiness](../04-deployment/STORAGE_READINESS_EXECUTION_2026-11-25.md)에서 기존 Wazuh4.14.7/Indexer127.0.0.1:9200은 running, 구 ES8.17.3은 stopped로 관측했다. 승인8.19.20은 image cache·비활성 private 입력까지만 준비했다.

Basic에서는 필요한 필드 수준 접근 제한(FLS)이 지원되지 않는다. 이를 제거하거나 admin을 대시보드 계정으로 재사용해 통과시키지 않는다. 실제 원문 저장/reader 권한 인수에 앞서 새 대상 활성화와 라이선스의 명시적 선택이 필요하다.

## Options

| 안 | 선택 범위 | 한계 |
|---|---|---|
| A | `soc-elasticsearch-81920`, localhost9201, 새 `soc-es81920-validation-data`, 단일 내부 network와 명시적30일 Trial에서 한정 Lab 실측 | 실제 적격성·license type/status/발행/만료·FLS를 확인해야 함. 기간 만료/unknown은 BLOCKED. 영구 Release 인수 아님 |
| B | ES/Trial 미기동 유지, 현재 Wazuh의 metadata 읽기 연동을 먼저 진행 | ES Data Stream 원문 저장 인수는 보류. Wazuh를 전체 ECS 저장 대체재로 승격하지 않음 |

A는 짧은 Lab 인수 기간을 수용할 때만 권고한다. Basic 후보는 보존하며 A를 승인하지 않으면 Trial 설정을 실제 실행용으로 선택하지 않는다. 유료 라이선스 구매·자동 갱신은 이 결정 범위가 아니다. B를 선택해도 기존 architecture/pin과 미완료 gate는 유지한다.

## A의 고정된 적용 범위

- 이미지: `docker.elastic.co/elasticsearch/elasticsearch:8.19.20@sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52`.
- [단일 Compose](../../infrastructure/storage-preparation/elasticsearch-81920.compose.yml), [명시적 Trial 후보](../../infrastructure/storage-preparation/elasticsearch-81920-trial.yml.example), 수동 기동/restart=no, heap4GiB·limit6GiB.
- 기존 Wazuh9200·구 ES container/image/`soc-es-data`·VM 네 역할과 세 zone·고정 버전은 보존한다. 구 volume을 새 image에 mount하거나 migration하지 않는다.
- TLS/비기본 secret은 private 입력만 사용한다. CA issuer key mount·Windows trust 설치·공개 포트·paid license 자동 적용·host sysctl/WSL 자원 변경은 포함하지 않는다.
- 승인 Data Stream profile의 exact stream/generation/write backing 이름·UUID·strict mapping과 읽기/create-only 역할을 실제 관측·검토한 뒤에만 적용한다. role/FLS·권한 정/음성·원문 exact create/readback을 순차 인수한다.
- 검증용 합성 문서와 실제 EVE 사건의 source profile·관제 수치를 분리한다. 실제 원천에 없는 risk/confidence/시각/IP를 기본값으로 만들지 않는다.

## 기동 직전 admission과 중단

현재 준비 기록은 GO가 아니다. 기동 직전 자원과 exact name/port/volume/이미지·TLS identity를 다시 확인한다. 기존 recovery bytes는 [EV-HOST-021](../../evidence/EV-HOST-021/metadata.md)로 보존했으며 physical DR/native 전체 복구와 다르다.

한정 차수의 제안 guard는 **host free RAM≥10GiB(새 limit6GiB+host reserve4GiB)**, C: free≥20GiB, I: free≥10GiB다. 이 값은 프로젝트 전역 요구나 제품 성능 보장이 아니라 이 실행의 보수적 중단 경계다. current host/WSL/container 관측과 단일 실행 조건을 충족하지 않으면 시작하지 않는다. 실제 가동 중 host RAM4GiB·C20GiB·I10GiB 아래로 내려가거나 준비 이후 data growth가1GiB를 넘으면 새 작업을 중단하고 상태/로그를 보존한 뒤 새 container만 정상 정지한다. volume quota를 강제한다고 주장하지 않는다.

첫 저장 인수는 최대16문서·전송32MiB로 제한하는 별도 실행 예산을 강제해야 한다. Trial type/status/expiry 미확인·만료, FLS 원문 노출, 광범위 role, 원문 mismatch·쓰기 불확실성이 있으면 다음 gate를 진행하지 않는다. 자동 Trial 재시작·유료 전환·권한 완화·다른 backing 추적·문서 삭제/덮어쓰기는 없다.

## Recovery / Evidence

실패하면 exact 새 container만 정상 정지하고 새 volume·불확실 문서·장부·원문·사본은 보존한다. `down -v`/prune/구 volume 삭제는 하지 않는다. 기존 Wazuh 경로와 승인9개 최소조건 PASS/5 BLOCKED는 별도로 유지한다.

실제 새 제품·license·TLS·최소권한·FLS·저장/재조회의 근거가 확보된 범위만 PASS를 부여한다. 이 후보·이미지·TLS 파일·로컬416개·복구 사본이 있다는 사실로 전체 SIEM/E2E/Release를 승격하지 않는다. 후보와 [구체적 활성화 검토서](../04-deployment/ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)는 같은 A/B 선택을 설명하며 이 문서는 승인 전까지 DRAFT다.
