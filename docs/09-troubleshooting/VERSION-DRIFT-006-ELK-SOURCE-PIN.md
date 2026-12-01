# VERSION-DRIFT-006 — ELK 소스 pin과 승인 Elasticsearch 기준의 차이

Date: 2026-11-25, Asia/Seoul  
Status: **BLOCKED — 원격/운영 버전 인수 전, 새 기동 승인 아님**

Baseline Version: Elasticsearch **8.19.20**, [요구사항](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md)의 FR-CORE-ELK-001과 [저장 계약](../../infrastructure/storage-preparation/README.md). Wazuh4.14.7의 Indexer/OpenSearch와 별개다.  
Detected Version: 기존 `infrastructure/elk/docker-compose.elk.yml`와 `config/elasticsearch.yml`에 **8.17.3**이 선언되어 있다. 이는 읽은 소스의 pin이며 현재 실행 엔진 버전이라는 주장이 아니다. 부모 실행 주체가 이후 승인8.19.20 이미지를 준비했고 RepoDigest `sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52`로 새 후보를 고정했다. 이미지 cache와 기동 엔진 인수는 구분하며 새 ES/Trial activation은0이다. 기존 이미지·중지 컨테이너 관측은 별도 readiness 기록을 따른다. 이 문서 작성 에이전트는 Docker를 실행하지 않았다.  
Current Official Stable: **NOT VERIFIED**. 공식8.19 문서의 예시 태그가 변하더라도 승인8.19.20을 대체하지 않는다.  
Compatibility Impact: 기존8.17.3 데이터 볼륨을8.19.20에 직접 연결하면 실데이터 포맷/마이그레이션·원복 영향이 발생할 수 있어 금지한다. 새로운 exact container/empty volume에서만 별도 인수를 제안한다.  
Security Impact: 기존 소스는 HTTP TLS off와 기본 자격 fallback을 포함한다. 이를 새 경로에 승계하지 않으며 실제 default 자격을 사용 중이라고 추정하지 않는다. 새 후보는 TLS·필수 private secret file·loopback9201·수동 기동·Basic 초기화를 명시한다. [8.19.20 공식 license 구현](https://github.com/elastic/elasticsearch/blob/v8.19.20/x-pack/plugin/core/src/main/java/org/elasticsearch/license/XPackLicenseState.java)상 Basic은 FLS를 지원하지 않으므로 원문을 숨기는 metadata reader의 기대 조건은 불충족/BLOCKED다. 실제 license를 관측하기 전 사용권을 추정하지 않으며 trial·유료 license를 자동 시작하지 않는다.  
Decision: **KEEP_BASELINE**. 승인8.19.20을 유지하는 별도 후보만 작성했다. Basic 후보는 보존하고, FLS의 유한 Lab 검증을 위한 별도30일 Trial config도 DRAFT로 추가했다. Trial은 사용자 명시 승인과 실제 적격성·활성 license/만료 관측 전까지 사용하지 않는다. 영구 license/Release 인수는 별도다. 기존 source/8.17.3 이미지/컨테이너/`soc-es-data`는 보존한다. 자동 upgrade·pull·기동·데이터 migration·유료 license 적용·갱신은 없다.  
ADR Required: **YES — 새 backend binding/volume 활성화의 명시적 결정 필요**. 승인 ADR-017은 새 기동/배치 승인이 아니라고 명시한다. 이 drift 기록이 활성화를 승인하지 않는다.

[구체적 활성화 검토서](../04-deployment/ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)와 [Compose 후보](../../infrastructure/storage-preparation/elasticsearch-81920.compose.yml)를 함께 검토한다. source pin 차이의 발견·파일 작성·컨테이너가 존재한다는 사실은 새 runtime PASS가 아니다.
