# 실제 저장 readiness — 대상 발견·TLS·복구와 Data Stream 정합

Date: 2026-11-25, Asia/Seoul. 사용자 요청에 따라 실제 저장 대상을 읽기 전용으로 발견하고 복구·후보 준비와 승인 Data Stream 구현을 정합화했다. 전체 원문 저장·최소권한·현재 UI 수집 인수는 아직 수행하지 않았다.

## 확인된 대상

| 대상 | 실제 관측 | 적용 범위 |
|---|---|---|
| 기존 Wazuh | manager/indexer/dashboard 이미지4.14.7, running; Indexer127.0.0.1:9200 | 기존 Primary SIEM 유지 |
| Indexer engine | nodes API2.19.5, security plugin 존재; root는 호환 응답7.10.2 | root 숫자를 ES7.10.2 또는 Wazuh4.14.7의 엔진 버전으로 오인하지 않음 |
| 기존 Elasticsearch | 이미지8.17.3, exited/running=false/exit137, 구 `soc-es-data` | 기동·원본 migration 없이 보존. exit137을 OOM으로 단정하지 않음 |
| 새 Elasticsearch 후보 | 8.19.20 image만 cache 준비; server 미기동 | 단일 loopback9201·새 별도 volume·명시적 활성화 선택 필요 |

기존 Wazuh에서 `soc-*` alias 응답은0, 해당 Data Stream도0이었다. 이 관측을 모든 물리 index가 없다는 사실로 확대하지 않는다. 기존 Wazuh9200을 Elasticsearch로 취급하거나 재할당하지 않았다.

## 실제 TLS와 읽기 전용 조회

[EV-WAZUH-006](../../evidence/EV-WAZUH-006/metadata.md)은 실제 CA·hostname·기존 leaf pin을 검증했다. 익명 root GET은401이고, 인증 GET8개는200이다. cluster health는green이며 authinfo·nodes/plugin·role/mapping·soc alias/stream metadata를 수집했다. admin은 한정 조회에만 사용했고 service identity로 배치하지 않았다. 비밀번호·key·raw EVE는 공개 기록에 포함하지 않는다.

첫 observer는 root `distribution` 필드를 요구해 BLOCKED였다. 해당 compatibility 응답을 보존하고 nodes API로 실제 버전을 확인하는 새 observer를 실행했다. 기존 계정·role·mapping·alert 문서는 변경하지 않았다. 이 PASS는 TLS와 metadata 조회뿐이며 새 읽기 계정의 최소권한·FLS·원문 차단을 입증하지 않는다.

## 구 데이터 복구 사본

[EV-HOST-021](../../evidence/EV-HOST-021/metadata.md)의 source는 중지된 ES의 `soc-es-data`다. volume 생성 identity는2026-09-22T07:05:45Z로 전후 일치했다. 실제 존재하는 고정 Wazuh4.14.7 이미지의 **Python entrypoint만** 실행한 일회성 helper가 source를 읽기 전용으로 열었다. `/init`·Wazuh 서비스·ES 엔진은 시작하지 않았다. helper는 network none·cap-drop ALL·no-new-privileges·256MiB·0.5CPU로 제한하고 종료 후 자동 제거했다.

첫 helper는 UID1000이 image Python 경로를 통과하지 못해 exit126, collector 미시작이었다. 기존 manager에서 실제 경로의 gid999를 조회하고 그 보조 group만 추가한 새 helper로 재시도했다. source volume과 기존 container는 변경하지 않았다.

- 1,044 entries, source15,211,773bytes.
- `I:/SOC-Lab-Recovery/elasticsearch-preactivation-20261125-01/soc-es-data.cold.tar`:17,018,880bytes.
- tar SHA-256: `555539e267113626e7810e3675584a76a5834752eaac8da0efd714432a5e8158`.
- 전체 tar member와 source를 재대조하고, 선택115B 파일을 새 파일로 복원했다. Windows에서 tar/복원 파일 SHA를 독립 계산해 모두 일치했다.

이것은 bytes 보존과 선택 파일 복원이다. native ES 전체 복구·독립 물리 DR·과거 index의 실제 경보 출처를 인증하지 않는다. 복구 폴더는 private ACL이며 raw archive/manifest를 Git에 추가하지 않는다. C:/I:는 같은 Disk0다.

## Data Stream 구현 보완

승인 계획의 `soc-*` Data Stream과 기존 regular-alias 전용 writer의 차이를 수정했다. 별도 alias를 임의 생성해 fixture에 맞추지 않는다.

- `TargetLayout.DATA_STREAM`은 stream·generation·선별 descriptor·현재 write backing 이름/UUID/순서를 결속한다. 이름의 날짜/generation 문자열로 진실성을 추정하지 않는다.
- 고정8.19.20 [공식 create 명세](https://raw.githubusercontent.com/elastic/elasticsearch/v8.19.20/rest-api-spec/src/main/resources/rest-api-spec/api/create.json)의 `require_data_stream=true`를 사용한다. regular alias의 `require_alias=true`는 호환 경로로 유지한다.
- policy/layout·stream create_doc·exact backing read·FLS metadata projection·transport backing allowlist를 연결했다. 같은 원문과 전체 문서의 exact readback 검사는 유지한다.
- rollover 등으로 응답 backing이 달라지면 안전하게 검증한 응답 index와 response SHA를 실패 receipt에 남기고 GET·재시도를 하지 않는다.

[EV-REPO-020](../../evidence/EV-REPO-020/metadata.md)은 구현 묶음 후 **416 passed, 2 skipped in9.87s**, exit0이다. JUnit418개·실패0·오류0·생략2·9.735초다. 생략2개는 기존 Windows symlink 생성 제한이며 PASS로 승계하지 않는다. 이 시험은 합성 fixture·transport 교체 기반이고 실제 Data Stream 쓰기 인수가 아니다.

## 비활성 기동 후보의 실제 준비

[활성화 검토서](ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)와 [Compose 후보](../../infrastructure/storage-preparation/elasticsearch-81920.compose.yml)를 준비했다. image는 실제 pull 완료한 다음 tag+digest로 고정했다.

`docker.elastic.co/elasticsearch/elasticsearch:8.19.20@sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52`

고정 이미지의 관측 크기는2,173,716,987bytes, linux/amd64다. pull은 cache 준비이며 server 기동이 아니다. 기존8.17.3 이미지·volume·Wazuh를 교체하지 않았다.

새 local TLS CA/node certificate와 비기본 bootstrap secret, Basic/Trial의 **비활성 private config**를 ignored/private 경로에 준비했다. CA issuer key는 service에 mount하지 않고 Windows trust store도 바꾸지 않았다. 최초 strict SID 검사는 Python이 생성한 `OWNER_RIGHTS` ACE를 포함하지 않아 중단됐다. 신규 폴더2개의 정규화 시도는 SeSecurityPrivilege 오류로 거부돼 권한 상승하지 않았다. 후속 실제 검사는 모든10객체의 owner가 현재 사용자이고 allow ACE가 해당 owner·owner-bound OWNER_RIGHTS·SYSTEM·Administrators뿐임을 확인했다. 기존 자격 파일의 ACL은 변경하지 않았다.

고정8.19.20 이미지에서 server가 아닌 `/bin/sh` helper만 실행해 UID1000:0의 cert/key/config/password 입력 읽기를 확인했다. network none·read-only·cap-drop ALL이며 ES·license 초기화는 없다. kernel `vm.max_map_count=262144`, nofile65536을 관측했다. [고정8.19.20 bootstrap source](https://raw.githubusercontent.com/elastic/elasticsearch/v8.19.20/server/src/main/java/org/elasticsearch/bootstrap/BootstrapChecks.java)의 max-map 최소값1<<18과는 일치하지만 native startup·heap/mlock·전체 bootstrap을 통과했다고 주장하지 않는다. host sysctl은 변경하지 않았다.

두 profile의 최종 Compose 해석은 단일 component·loopback9201·mem_limit6GiB·restart=no·internal network·새 external volume을 확인했다. 첫 해석에서 standalone Compose가 secrets uid/gid/mode를 무시하는 경고가 나와 그 세 필드를 제거하고 재확인했다. 실제 파일 권한과 container UID 읽기 증거를 별도로 사용한다. Compose는 secret의 **경로**만 해석하며 secret 값을 출력하지 않았다. 새 data volume/network/server는 아직 만들지 않았다.

host snapshot08:28:03.2926385Z/한국17:28의 free RAM은12,555,812KiB, C:58,360,295,424bytes, I:37,827,502,080bytes다. Docker MemTotal25,201,061,888bytes는 여유량이 아니다. snapshot 후 image/backup 준비로 사용량이 달라졌으므로 승인 후 실제 기동 직전에 예산·reserve·현재값을 다시 확인해야 한다.

## 활성화 결정과 남은 인수

Basic은 필요한 FLS를 제공하지 않는다. 이 차이는 [고정8.19.20 license source](https://github.com/elastic/elasticsearch/blob/v8.19.20/x-pack/plugin/core/src/main/java/org/elasticsearch/license/XPackLicenseState.java)로 확인했다. Basic에서 전체 guarded profile이 인수됐다고 주장하거나 FLS를 제거해 통과시키지 않는다.

[ADR-017](../02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)의 “이 ADR은 새 제품 기동·기존9200 재할당·새 backend 배치 승인이 아니다.” 범위를 유지한다. 따라서 **A: 별도8.19.20/TLS9201/새 volume+명시30일 Trial로 한정 실측**, 또는 **B: ES 중지 유지·현재 Wazuh metadata 읽기 우선**을 사용자에게 제시했다. 새 ES server·Trial은 아직 시작하지 않았으며 유료 구매·갱신은 포함하지 않는다. 실제 Trial type/status/eligibility·발행/만료·FLS는 활성화 후의 별도 gate다.

전체 실제 EVE 이벤트에는 source가 제공하지 않는 필수 risk/confidence·명시 분류 등의 검토된 source profile도 필요하다. 이를0/기본값으로 채우지 않는다. 실제 서버의 격리 기술 시험 자료와 실제 사건 데이터·native EVE/SIEM 인수를 구분한다. 현재 dashboard collector는 미연결이다.

## Phase Result

Phase: 실제 저장 readiness와 승인 Data Stream 연결 보완  
Status: **BLOCKED — 새 활성화·라이선스 선택과 실제 writer 인수 전**

### Completed

- 현재 Wazuh TLS/읽기 metadata, 구 ES cold 사본·선택 복원, 고정 image·private 입력·UID 읽기·Compose 해석을 확보했다.
- Data Stream 연결 구현과 로컬416개를 확인하고 미검증/실패 이력을 보존했다.

### Runtime Values

- 기존 Wazuh4.14.7 running/OpenSearch node2.19.5; 기존 ES8.17.3 stopped.
- 새8.19.20 cache만 준비, ES server/Trial/data stream/role/user 신규 적용0.

### Tests

- 로컬416 PASS·2 SKIP, 최종 Basic/Trial Compose 해석, 실제 TLS/익명401/인증 GET8개200.
- source/tar/선택 복원 SHA 대조와 nonserver mount 읽기. 실제 FLS/RBAC·write/readback·native ES 복구는 미수행.

### Evidence

- [EV-WAZUH-006](../../evidence/EV-WAZUH-006/metadata.md), [EV-HOST-021](../../evidence/EV-HOST-021/metadata.md), [EV-REPO-020](../../evidence/EV-REPO-020/metadata.md).
- private `runtime/storage-readiness-2026-11-25/`의 observer·snapshot·원본·preimages·후보와 I: cold 사본.

### Issues

- 활성화/Trial 선택, 새 기동의 현재 자원 예산, 실제 FLS·최소권한·정확한 저장/재조회·source profile·현재 수집이 남아 있다.
- 기존 원문 UTF-8 FAIL, 생략2개, 물리 DR/native 전체 복구 미인수는 유지한다.

### Changes

- source/profile/후행 시험 보완과 새 후보·증거·문서, 비활성 private 입력·image cache·cold backup을 추가했다.
- VM·망·Suricata/Snort·기존 Wazuh 설정·구 ES 데이터·정식 원장은 변경하지 않았다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: 기록된 local/TLS/backup/preparation 범위만 PASS; 실제 저장·전체 SIEM/E2E/Release **BLOCKED**.  
Result: 기존 원장9개 최소조건 PASS/5 BLOCKED 유지.

### Next Phase

사용자 활성화 선택에 따라 검토서의 기동 직전 자원·identity·복구 gate부터 순서대로 진행한다. 선택 전에는 실제 ES/Trial을 시작하지 않는다.
