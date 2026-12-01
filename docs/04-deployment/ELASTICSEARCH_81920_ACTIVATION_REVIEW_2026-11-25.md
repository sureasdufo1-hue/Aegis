# Elasticsearch8.19.20 단일 구성요소 활성화 검토서

Date: 2026-11-25, Asia/Seoul  
Status: **DRAFT / BLOCKED — 명시적 적용 결정과 사전 인수 전**  
Scope: 기존 승인 Core 구성요소 Elasticsearch8.19.20 한 개를 별도 저장 대상에서 인수하기 위한 구체적 후보다. 기존 Wazuh·VMware·Suricata/Snort 경로를 교체하지 않는다. 최초 문서/후보 작성 후 부모 실행 주체가 private 입력·초기 compose 해석·구 볼륨 read-only 사본/선택 복원·승인 이미지 준비를 수행했다. 아래 완료 범위와 미완료를 구분하며 **새 ES 기동·Trial 활성화·계정/인덱스 적용은0**이다.

## 필요한 결정과 근거

[ADR-017](../02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)의 저장소 경계는 다음과 같다.

> 이 ADR은 새 제품 기동·기존9200 재할당·새 backend 배치 승인이 아니다.

따라서 공통 이벤트 계약 A안 승인만으로 아래 binding·container·volume을 활성화하지 않는다. 검토할 결정은 **승인 Elasticsearch8.19.20 단일 구성요소와 명시적 유한 Trial을 함께 허용할지, 또는 ES를 중지 상태로 유지할지**다. 아래 A안에 명시한30일 Trial 이외의 라이선스 구매·자동 연장·일반 ELK 전체 기동·Kibana·Logstash·Ollama·새 VM·망 변경은 포함하지 않는다. [VERSION-DRIFT-006](../09-troubleshooting/VERSION-DRIFT-006-ELK-SOURCE-PIN.md)은 기존 소스8.17.3과 승인 pin의 차이를 기록하며 적용 승인이 아니다.

## 검토할 두 선택지

| 선택 | 명시적으로 허용할 범위와 한계 |
|---|---|
| **A — 한정 Lab 활성화 +30일 Trial** | ES8.19.20·TLS·loopback9201·새 empty volume을 사용하고 [별도 Trial 설정 후보](../../infrastructure/storage-preparation/elasticsearch-81920-trial.yml.example)의 `xpack.license.self_generated.type: trial`을 **사용자가 명시적으로 승인한 경우에만** 사용한다. 실제 Trial 활성화·자격/적격성·발행/만료 시각·FLS 실효성을 기록한다. 구매·유료 설치·자동 연장을 수행하지 않는다. |
| **B — ES 중지 유지** | 새 ES를 기동하지 않고 현재 승인된 Wazuh 경로의 **metadata 읽기 전용 연결**부터 진행한다. 실제 읽기 권한·원문 비노출·출처/현재성 검증은 여전히 필요하다. 영구 license 또는 별도 승인 데이터 경계를 결정할 때까지 ES의 FLS/원문 저장 인수는 BLOCKED로 남긴다. 이 선택이 승인 ES Data Stream 요구나 전체 E2E를 충족했다고 표기하지 않는다. |

**짧고 유한한 Lab 검증 기간을 수용한다면 A를 권고한다.** 기간 제한을 수용하지 않거나 적법한 Trial 사용 가능성이 확인되지 않으면 B가 적절하다. 어느 안도 영구 라이선스·운영/최종 Release 인수가 아니다. 실제 license가 미확인·비활성·만료됐거나 FLS가 작동하지 않으면 해당 reader/FLS·전체 연결을 BLOCKED로 유지한다. A의 정상 관측도 검증한 license 유효 기간과 한정 Lab 범위에만 귀속한다.

## 구체적인 후보

| 항목 | 후보와 보존 범위 |
|---|---|
| 이미지 | `docker.elastic.co/elasticsearch/elasticsearch:8.19.20@sha256:e4797708584bd0df7c746b33a6640d243018a0ae8c8b088391c6f4675a3bef52`, `pull_policy: never`. 부모의 pull exit0과 RepoDigest를 확인해 tag+digest로 고정했다. 실행 엔진·서명 검증의 증거는 아님. |
| container / hostname | `soc-elasticsearch-81920`, 기존 `soc-elasticsearch`와 구분 |
| cluster / node | `soc-es81920-validation` / `soc-elasticsearch-81920`, single-node |
| host endpoint | **`127.0.0.1:9201` → container HTTPS9200**. Wazuh의9200과 관리443/1514/1515를 유지 |
| transport | container loopback9300과 TLS만, host 미노출 |
| data | external 새 volume **`soc-es81920-validation-data`**. 명시적으로 준비한 empty volume만 허용 |
| 기존 data | **`soc-es-data`를 연결·수정·이름변경·삭제하지 않음**.8.17.3 자료 migration 없음 |
| network | 별도 internal bridge `soc-es81920-validation-net`, Wazuh/Lab zone 네트워크에 연결하지 않음. 실제 host-loopback 접근성은 후행 검증 |
| 메모리 | 기존 소스 profile의 heap **4GiB**(`-Xms4g -Xmx4g`), container limit **6GiB**를 그대로 후보로 사용. 실제 여유를 보장하는 값은 아님 |
| 기동 방식 | `activation-review` profile, `restart: no`. 다른 스택·자동 재기동 없음 |
| 로그 | json-file10MiB×3 설정. 실제 로그/볼륨 증가와 image/cache 공간은 별도 관측 |

공통 Compose 후보는 [elasticsearch-81920.compose.yml](../../infrastructure/storage-preparation/elasticsearch-81920.compose.yml)이다. 기존 [Basic 설정 후보](../../infrastructure/storage-preparation/elasticsearch-81920.yml.example)는 그대로 보존했고, A안 전용으로 [별도 Trial 설정 후보](../../infrastructure/storage-preparation/elasticsearch-81920-trial.yml.example)를 추가했다. 어느 파일을 private `AEGIS_ES81920_CONFIG_FILE`에 복사할지도 명시적 선택이며 자동 전환하지 않는다. 기존 `infrastructure/elk/docker-compose.elk.yml`은8.17.3·HTTP·기본 자격 fallback·다른 서비스까지 포함하므로 이 후보와 함께 적용하지 않는다. 기존 파일은 원복·출처 이력으로 보존한다.

## 필수 private 입력

Compose의 `${...:?}`는 누락 시 구성 단계에서 중단하며 기본 secret fallback이 없다. 실제 파일·값은 Git·채팅·public evidence에 넣지 않는다.

| 환경변수 | 명시적 입력과 사전 조건 |
|---|---|
| `AEGIS_ES81920_CONFIG_FILE` | 검토한 example을 private 경로에 배치한 **기존 regular file**의 절대 경로. SHA와 승인본을 대조 |
| `AEGIS_ES81920_TLS_DIRECTORY` | `ca.crt`, `node.crt`, `node.key`를 포함하는 private local directory. key는 승인된 ES 전용 key이며 Wazuh private key를 재사용하지 않음 |
| `AEGIS_ES81920_BOOTSTRAP_PASSWORD_FILE` | 새 비기본 bootstrap 자격의 private regular file. 내용은 환경변수/argv/healthcheck/log에 삽입하지 않고 `ELASTIC_PASSWORD_FILE`로 전달 |

CA·key/certificate 결속·유효기간·SAN `localhost`, `127.0.0.1`, `soc-elasticsearch-81920`과 실제 사용 identity를 검증한다. 하나의 PEM node 인증서를 HTTP/transport에 쓰는 이 후보는 필요한 EKU와 chain을 모두 검토해야 한다. 이 예시는 암호화되지 않은 PEM key를 전제로 하며 passphrase 보호 key를 사용하려면 Elasticsearch keystore secure settings를 별도로 준비·검토한다. passphrase를 YAML에 넣지 않는다.

Elasticsearch 기본 실행 사용자 uid:gid1000:0이 private config/cert/key/secret을 읽을 수 있고 data를 쓸 수 있어야 한다. host NTFS ACL·reparse/UNC/volume mapping과 실제 Docker Desktop secret/bind mount 권한을 확인한다. 초기 실제 compose 해석은 local/non-Swarm secrets의 uid/gid/mode가 무시된다는3개 경고를 냈으므로, 이 후보에서 해당3개 요청 필드를 제거했다. **실제 Windows private ACL과 후행 uid1000 mount readability 확인만 사용하며 mode0440 등이 적용됐다고 표기하지 않는다.** 권한 실패를 root 실행·공개 ACL·빈 자격·TLS 검증 해제로 우회하지 않는다. `bind.create_host_path: false`와 external volume은 없는 경로를 디렉터리로 자동 생성하거나 구 volume을 묵시적으로 채택하지 못하게 한다.

부모는 ignored/protected root에 ES 전용 TLS·비기본 강한 bootstrap 자격·비활성 config 사본을 준비했다. `runtime/storage-readiness-2026-11-25/candidate-acl-01.private.json`은 **2026-11-25T08:39:09.94267Z**의10개 객체 ACL 확인과 service starts0·OS trust changes0을 기록한다. OWNER_RIGHTS를 포함한 owner-bound 보호를 확인했지만 이것을 container uid1000 가독성으로 승계하지 않는다. 자격 값·private key·신뢰 설치·실행 설정 활성화는 public artifact에 포함하지 않는다.

이후 부모가 정확한8.19.20 이미지의 **non-server helper**를 `--entrypoint /bin/sh`, network none, user1000/group0, cap-drop ALL로 실행해 private cert/config/bootstrap 파일의 실제 가독성=true를 별도로 확인했다. 내용이나 자격을 출력한 인수가 아니며 ES/JVM 서버·license/Trial을 활성화하지 않았다. 관측한 `vm.max_map_count=262144`는 고정8.19.20 [MaxMapCountCheck의 한계 `1 << 18`](https://github.com/elastic/elasticsearch/blob/v8.19.20/server/src/main/java/org/elasticsearch/bootstrap/BootstrapChecks.java)와 일치했고 nofile65536도 관측했다. sysctl을 바꾸지 않았다. 이는 선택한 전제 확인이며 **다른 native bootstrap checks와 실제 ES startup은 NOT VERIFIED**다.

## 라이선스·FLS 중단 조건

보존된 Basic config 후보는 `xpack.license.self_generated.type: basic`을 명시한다. 공식8.19 문서는 Basic과30일 Trial 초기화를 구분한다. 승인된 정확한8.19.20의 [공식 license 구현](https://github.com/elastic/elasticsearch/blob/v8.19.20/x-pack/plugin/core/src/main/java/org/elasticsearch/license/XPackLicenseState.java)은 Basic에서 field/document access control이 비활성화됨을 명시한다. 따라서 **Basic 후보는 원문을 숨기는 FLS reader 인수의 기대 조건을 충족하지 못하며 해당 단계는 BLOCKED**다. 이를 단순 지원 UNKNOWN으로 두거나 role JSON의 `field_security`만으로 동작할 수 있다고 전제하지 않는다.

A안의 새 Trial config는 Basic 파일을 변경하지 않은 별도 후보이며 `trial` 초기화를 명시한다. 검토 가능한 비활성 private 사본·경로·SHA 준비는 가능하지만 **사용자의 명시적 A안 승인 전에는 실제 실행 설정으로 선택하거나 기동하지 않는다.** 새 volume이 실제 empty인지 확인하고, 기존 Basic/다른 cluster 데이터나 trial 이력을 덮어써서 적격성 조건을 우회하지 않는다. 실제 `GET /_license`의 type/status/발행·만료 시각과 사용 가능/적격성 관측을 보존하며30일을 추정한 시각으로 evidence를 만들지 않는다. 이미 active Trial인 상태의 trial-status API 결과와 새 Trial 시작 가능 여부는 구분한다. 실패했을 때 trial-start API·다른 volume/ID·유료 license로 자동 재시도하지 않는다. 이 후보에는 구매·유료 license 설치·자동 갱신·결제 작업이 없다.

**Basic 후보의 가능한 기술 범위는 TLS·인증·제품/버전·제한된 생성/재조회 확인까지**이며 FLS reader·현재 대시보드 전체 인수로 진행할 수 없다. A안에서는 적법하게 활성화된 유효 Trial의 실제 관측 후에만 FLS 검증을 진행한다. 영구 운영은 별도 적법한 license 또는 승인된 데이터 경계 설계가 필요하다. 모든 effective role과 정확한 metadata21필드·원문 비노출을 Data Stream/direct backing index GET·Search 양쪽에서 실제 시험해야 한다. 다른 role 때문에 `event.original`이 노출되면 인수는 BLOCKED다. 미승인 Trial·광범위 role·원문 포함 화면으로 해결하지 않는다.

Compose healthcheck는 CA를 검증한 HTTPS의 익명401만 관측한다. 이것은 인증된 cluster health·license/FLS·복구·원문 저장·SIEM/E2E의 PASS가 아니다.

## 저장소·자원·복구의 사전 조건

부모 실행 주체의 새 read-only 호스트 관측은 **2026-11-25T08:28:03.2926385Z / 한국17:28:03**다. private 원본 `runtime/storage-readiness-2026-11-25/host-discovery-01.private.json`의 존재와 SHA-256 `577e537347f011f9ef74477e5442d8c971c545ba75886f87f5dc5d80ffe80068`을 확인했다. 아래는 그 원본에서 부모가 선별한 값이며 raw artifact는 public evidence로 배포하지 않는다. 이 snapshot은 자원 조회의 근거이며 **기동 GO/admission이 아니다**.

| 새 선별 관측 | 값 |
|---|---|
| C: free | 58,360,295,424bytes |
| I: free | 37,827,502,080bytes |
| host free physical memory | 12,555,812KiB |
| Docker MemTotal | 25,201,061,888bytes — 총량이며 여유량 아님 |
| 물리 디스크 | C:/I: 모두 **Disk0**, 독립 복구 매체가 아님 |

기동 직전에는 물리 host free RAM·Docker/WSL available memory·기존 Wazuh/VM 사용량·Docker VHDX의 실제 host 경로와 free 공간·공유 물리 디스크 여부·9201 listener를 다시 관측한다. C:/I: 여유를 합산하지 않는다.6GiB limit 외 host/기존 Lab reserve와 새 image unpack/cache·초기 security/index metadata·translog·원본 보관·장부·복구 사본 예산을 확정한다. 과거 제안의50GiB reserve나 전체100GB corpus를 이번 한정 인수의 자동 합격선/확보 공간으로 바꾸지 않는다.

첫 인수는 **새 대상에 명시적으로 승인한 최대16문서·전송 원문/문서 합계32MiB 이하**라는 제안 예산으로 제한한다. 이 수치는 코드에서 강제할 observer budget의 후보이며 아직 적용/검증하지 않았다. Lucene/translog/security metadata·image growth는 이 byte 수보다 클 수 있으므로 실제 data growth와 free 공간을 관측해 중단한다. named volume의 quota를 이 Compose가 강제한다고 주장하지 않는다. 지속 수집·부하·전체 보존량 인수는 별도다.

복구 준비는 기존 container inspect의 선택 metadata·이미지 digest·기존 volume identity와 내용 사본/manifest·private config/cert의 복구 사본을 source/target별로 확인한다. 현재 `soc-es-data`는 읽기 전용 메타데이터만 확인하고 새 image로 열지 않는다. 기존 데이터 사본의 SHA/선택 복원 검증과 기존 Wazuh 복구 영수증을 확인하기 전 활성화하지 않는다. 같은 물리 디스크의 다른 파티션을 독립 DR로 표현하지 않는다. 새 volume은 명시적으로 준비한 빈 대상이며 기존 volume에서 자동 copy하지 않는다.

### 이번 차수에서 실제 확보한 준비 범위

- **기존 ES cold 사본:** private `I:/SOC-Lab-Recovery/elasticsearch-preactivation-20261125-01/backup.private.json`은 **2026-11-25T08:42:51.145104Z**에 중지된 legacy 볼륨의 read-only byte 사본을 기록한다. source read-only=true·engine start=false, 항목1044개·원본 파일 합계15,211,773bytes·tar17,018,880bytes, tar SHA-256 `555539e267113626e7810e3675584a76a5834752eaac8da0efd714432a5e8158`이다.115bytes 선택 파일을 별도로 복원해 SHA `0ac62804c33b8ccf79c8be6d909f1de55e14f6cbf5bc126f15989b561e8baa11`를 대조했다. 원본 entries 목록과 파일 내용은 공개하지 않는다. 이 PASS는 중지 볼륨의 사본/선택 복원 범위이며 실제 ES event/schema·전체 native 복구·독립 DR가 아니다.
- **최초 helper 실패 보존:** 첫 uid1000 backup helper는 실행126으로 중단했다. 부모가 실제 volume의 group999를 관측한 뒤 그 **read-only backup helper에만 명시적 group-add999**를 적용해 재시도했다. 이것은 새 Elasticsearch 기동·uid0 우회·원본 볼륨 권한 변경이 아니다. 최초 실패를 소급 성공으로 바꾸지 않는다.
- **사본의 별도 검증·정리:** Windows에서 tar 전체 SHA와115bytes 선택 복원 파일 SHA를 별도로 대조해 둘 다 일치했다. auto-remove backup helper는 사라졌으며, 기존 Wazuh3개는4.14.7 running·구 ES의 기존 exited137 상태는 유지됐다. helper 관측을 새 ES 기동이나 구 ES의 새 종료 실패로 해석하지 않는다.
- **구성 해석:** 최초 Basic/Trial 두 후보는 각각1개 component·TLS9201·memory limit6,442,450,944bytes·restart no·internal network·새 external volume으로 해석됐다. 원본은 `runtime/storage-readiness-2026-11-25/compose-basic-01.private.json`, `compose-trial-01.private.json`에 보존했다. 그때 발견한 secrets3개 경고는 현재 후보에서 제거했으며, tag@digest 고정까지 반영한 **최종 두 profile 재해석은 부모가 별도로 수행해야 한다**. 최초 해석을 현재 파일의 최종 검사로 승계하지 않는다.
- **이미지 준비:** `runtime/storage-readiness-2026-11-25/image-pull-01.log`의 부모 실행 exit0과 RepoDigest를 받아 후보를 승인8.19.20 tag+digest로 고정했다. 이것은 승인 버전 변경·ES startup·Trial 활성화가 아니다.

I:와 C:는 앞서 관측한 같은 Disk0이므로 이 사본은 독립 물리 DR가 아니다. 위 준비가 있어도 실제 새 backend 기동 GO·전체 자원 인수·Data Stream/권한/FLS/원문 인수는 아직 아니다.

## A안이 명시적으로 승인된 후에도 순서대로 수행할 차수

1. 명시적 activation/30일 Trial 결정과 자원·복구·사본 예산, 구/새 container·volume·network·port의 exact identity를 기록한다. B안은 새 ES의 이 기동 차수를 수행하지 않는다.
2. private config/TLS/비기본 자격·image pin/digest·host bootstrap 전제와 새 empty volume을 준비·대조한다. 무단 pull·host sysctl·Docker 자원 증설을 수행하지 않는다.
3. 자격 값이 아닌 경로만 주입해 이 단일 후보의 최종 compose 구문/해석과 선택된 mount/port/resource를 확인한다. 기존 스택 compose를 함께 사용하지 않는다. 초기 두 profile 해석은 확보했으나 경고 제거·digest 고정 후 최종 재해석을 별도 기록한다.
4. 단일 container만 기동하고 실제 startup/heap/limit·TLS·auth·product·유효 Trial type/status/발행·만료·적격성·기존 Wazuh 불변과 자원 증가를 관측한다. 실패 시 다음 단계로 넘어가지 않는다. license가 Basic/비활성/미확인이면 FLS reader 인수는 BLOCKED다.
5. 승인 설계의 **Data Stream profile을 우선** 준비한다. exact stream 이름·`@timestamp`·standard mode·generation·실제 backing index 이름/UUID/순서와 현 write index membership을 관측해 검토 hash에 결속한다. 현재 `TargetLayout.DATA_STREAM` 준비/실행 경로는 이러한 membership을 확인하며 기존 regular-alias 경로와 구분하도록 수정되어 있다. 이는 source 구현이며 실제 stream·membership 인수는 아직 아니다. 기존 alias를 승인 Data Stream의 대체물로 만들지 않는다. 이 Compose는 계정/role/Data Stream/index/template를 만들지 않는다.
6. 유효한 Trial과 actual profile의 모든 조건이 확보된 범위에서 Data Stream/create-only writer·원문/장부의 bounded create/readback, reader/FLS·권한 양성/음성·원문 비노출을 시험한다. `PreparedTarget`/guarded writer 전체 profile의 실제 role/권한 조건을 만족하지 못하면 실행은 BLOCKED다. 대시보드 전체 연결과 permanent Release로 자동 승격하지 않는다. 불확실 결과의 무재시도와 원본 보존은 모든 단계에서 유지한다.

## 중단·원복

실패 시 exact 새 container의 수집을 종료하고 상태/로그를 보존한 뒤 해당 container만 정상 정지한다. 자동 restart를 켜지 않는다. 기존 Wazuh/VM/구 ELK container·volume은 조작하지 않는다. 새 volume·실패 문서·장부·원문·인증 자료의 사본은 삭제하지 않고 후속 조정에 남긴다. `down -v`, `prune`, volume rm, 구 data overwrite/migration은 이 절차에 없다. 정상 정지·mount 해제·정확한 owned identity 확인 뒤 새 config 사용을 중단하는 것이 원복이며, 이미 만들어진 불확실 문서를 삭제해 원복했다고 표시하지 않는다.

## Phase Result

Phase: 승인 저장 대상 활성화 후보 구체화  
Status: **BLOCKED — DRAFT, 적용 결정·자원/복구·실측 전**

Completed: 별도 단일 component 후보·private 입력/ACL과 non-server uid1000 가독성·선택 host bootstrap 전제·초기 두 profile 해석·구 볼륨 사본/독립 hash와 선택 복원·8.19.20 image tag@digest 준비와 한계를 기록했다.  
Runtime Values: 위 부모의08:28:03Z 자원·08:39:09Z ACL·08:42:51Z 사본 metadata와 source-only 후보를 구분한다. 새 ES/Trial activation0.  
Tests: 부모의 초기 compose 해석·사본/선택 복원과 독립 hash 대조·non-server 파일 가독성/선택 전제 확인을 확보. 최종 compose 재해석·새 ES startup/native bootstrap 전체·Trial·계정/index/FLS·전체 원문 인수는 대기.  
Evidence: private snapshot/ACL/초기 compose/backup/image pull 기록과 위 선별 hash/count. 원본 private entries·자격·key는 공개하지 않음. 사본 PASS를 ES/전체 runtime PASS로 승격하지 않음.  
Issues: 새 empty target·기동 직전 자원 admission·실제 서비스 TLS/startup·native bootstrap 전체·Trial 명시 승인/실제 유효성·Data Stream/RBAC/FLS·전체 복구의 인수 전. 이미지·private ACL·파일 가독성과 구 볼륨 사본은 위 한정 범위만 확인했다. Basic 후보는 FLS reader 기대 조건을 충족하지 못하므로 해당 인수 BLOCKED.  
Changes: 새 검토서·Compose/Basic config example·별도 Trial config example·VERSION-DRIFT-006만 작성. Basic 파일과 운영 설정은 변경하지 않음.  
Git: 기존 작업 상태 보존; 새 stage/commit/push 없음.  
Gate: 본 후보와 실제 저장·SIEM/E2E/Release **BLOCKED**. 기존 gate 원장은 변경하지 않는다.  
Next Phase: 부모 실행 주체의 나머지 확인과 명시적 activation 결정 후 단계1부터 수행한다.

## 최종 준비 기록

[실행 기록](STORAGE_READINESS_EXECUTION_2026-11-25.md)과 [ADR 후보018](../02-architecture/ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)에 실제 발견·복구·코드/설정 확인과 A/B 선택을 연결했다. 최종 Basic/Trial 두 profile의 Compose 해석은 경고 없이 통과했다. 해석 결과는 단일 고정tag+digest·loopback9201·6GiB·restart=no·internal network·새 external volume과 일치했다. 이것은 실제 기동·Trial 활성화·FLS·저장 인수가 아니다. private TLS/비기본 입력·고정 image와 owner-bound ACL/UID1000 읽기도 준비했으며 현재 ES server/Trial은 미활성화다.

## 공식 근거

- [Elastic8.19 Docker: 파일 기반 password, uid/gid와 bind mount](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/docker.html). 문서 예시의 최신 패치 태그를 승인8.19.20에 적용하지 않는다.
- [Elastic8.19 security settings: PEM HTTP/transport TLS와 secure settings](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/security-settings.html).
- [Elastic8.19 license settings: Basic과30일 trial](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/license-settings.html).
- [Elastic8.19 field-level security: role별 leaf grant와 role 결합](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/field-level-security.html).
- [Elastic8.19.20 license 구현: Basic에서 field/document access control 비활성화](https://github.com/elastic/elasticsearch/blob/v8.19.20/x-pack/plugin/core/src/main/java/org/elasticsearch/license/XPackLicenseState.java).
- [Elastic8.19 GET license API: 실제 license type/status 조회](https://www.elastic.co/guide/en/elasticsearch/reference/8.19/get-license.html).
- [Elastic8.19.20 고정 source의 BootstrapChecks: MaxMapCountCheck](https://github.com/elastic/elasticsearch/blob/v8.19.20/server/src/main/java/org/elasticsearch/bootstrap/BootstrapChecks.java).
