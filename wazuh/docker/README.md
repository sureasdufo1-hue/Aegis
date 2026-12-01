# Wazuh4.14.7 표준 배포와 웹 수신 규칙

후행 [C2 지표 설명 수정](../../docs/04-deployment/C2_INDICATOR_CLASSIFICATION_EXECUTION_2026-11-29.md)에서100104의 동일 selector/level13을 유지하고 실행·침해 확정과 포괄 MITRE를 제거했다. 기존 Manager 내부 서비스 재시작과 합성 native4입력의 범위이며 실제 C2 행위·새 전송/E2E 인수가 아니다. b911 auth snapshot은 역사로 보존하고 현재 source는3329B/b00f402e다.

2026-11-29 [auth volume 후속 적용](../../docs/04-deployment/WAZUH_AUTH_SOURCE_DEPLOYMENT_2026-11-29.md)에서 기존 `local_rules.xml` bind에 검토된 중립100103/비활성100110·100111을 반영하고 기존 Manager 서비스만 재시작했다. 이번 source와 합성 native 분류는 [EV-WAZUH-012](../../evidence/EV-WAZUH-012/metadata.md)의 범위로 읽는다. 새 전송/E2E·전체 인증 상관·100104의 침해 확정은 미인수다.

표준 소스는 이 디렉터리의 [docker-compose.yml](docker-compose.yml)이다. [호환 진입점](../../infrastructure/docker/docker-compose.wazuh.yml)은 같은 파일을 Compose include로 참조하며 별도 서비스·상대 경로를 복제하지 않는다. include를 지원하는 Compose 버전을 사용한다.

## 이번 소스 변경과 적용 상태

[EV-WAZUH-010](../../evidence/EV-WAZUH-010/metadata.md)에서 실제 한 건을 확인한 decoder/rule과 선택한 JSON decoder 옵션을 새 환경에서도 배포할 수 있도록, 아래 정확한 파일 세 개를 Manager에 read-only bind로 선언했다. `create_host_path:false`로 원본이 없을 때 빈 디렉터리를 자동 생성하지 않게 한다. 기존 local rules와 rules/decoder 디렉터리 전체를 덮어쓰지 않는다.

| 저장소 원본 | Manager 목적지 |
|---|---|
| `wazuh/decoders/soc_python_http.xml` | `/var/ossec/etc/decoders/soc_python_http.xml` |
| `wazuh/rules/soc_web_access.xml` | `/var/ossec/etc/rules/soc_web_access.xml` |
| `wazuh/config/local_internal_options.conf` | `/var/ossec/etc/local_internal_options.conf` |

정보성 규칙100130은 승인된 Agent의 기존 journald 경로를 선택한다. 원래 실측은 당시 등록 key의 `any` location에 결속돼 있으며 다른 환경의 key·Agent를 자동 허용하지 않는다. [실제 웹 로그 실행 기록](../../docs/04-deployment/WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md)의 범위·이전 FAIL을 유지한다. 2026-11-28에 기존 project/private 입력/volume을 유지해 Manager만 이 구성으로 재생성했고 같은 stats504필드·새 웹1건·실제 화면을 확인했다([후행 실행 기록](../../docs/04-deployment/JSON_DECODER_AND_STANDARD_EXECUTION_2026-11-28.md)·[EV-WAZUH-011](../../evidence/EV-WAZUH-011/metadata.md)). Indexer/Dashboard ID는 유지했다. 빈 volume 초기 배포·전체 로그 무손실은 NOT VERIFIED다.

`local_internal_options.conf`는 관측한 Suricata stats의 dynamic field504개를 처리하기 위한 한정 `analysisd.decoder_order_size=512`만 선언한다. vendor `internal_options.conf`를 교체하거나 임의의 미래 JSON까지 처리한다고 보장하지 않는다. source 변경·native 구성 검사·실제 디코딩/필드 처리 확인은 별개이며 후속 원천 변경 시 필드 수와 자원을 다시 관측한다.

Wazuh4.14.7 이미지, 기존1514/1515·443·loopback9200/55000 바인딩, 네트워크·secret/TLS 입력과 기존 영속 volume은 유지한다. Elasticsearch/Logstash/Kibana 스택과 결합하지 않는다.

## 적용 전 확인

1. 승인된 기존 Manager/Indexer/Dashboard와 volume·바인딩·이미지·설정 상태를 확인한다. 기존 `local_rules.xml`을 포함해 현재 mount의 실제 원본과 저장소 SHA를 새로 대조한다. 차이가 있으면 저장소 파일로 바꿔 컨테이너를 재생성하지 않는다. 이미 수동 배포된 목적지 파일이 있으면 원본 bytes·SHA·권한을 private 복구 사본에 보존하고 저장소의 검토된 원본과 대조한다. read-only bind는 같은 경로의 volume 파일을 가리므로 기존 내용이 다르면 바로 덮어 적용하지 않는다.
2. TLS·계정 입력은 기존 private 파일/환경을 사용한다. 아래는 저장소 루트에서 **구성 검사만** 하는 형태다. 필요한 입력이 없으면 중단하며 placeholder secret으로 배포하지 않는다. 실제 secret이 치환된 전체 `config` 출력은 채팅·Git·공개 로그에 저장하지 않는다.

   ```text
   docker compose --env-file <EXISTING_PRIVATE_ENV_FILE> -f wazuh/docker/docker-compose.yml config --quiet
   ```

3. 두 XML과 local internal options 원본이 존재하고, 해석한 mount가 정확한 개별 파일·read-only인지 확인한다. 옵션은512 하나만이며 vendor internal options는 가리지 않는지 대조한다. 새 Manager의 native 구성 검사·선택 양성/음성·512 옵션과 실제 해당 stats 처리 확인을 배포 단위에 포함한다. 검사 실패 상태에서 기존 Manager를 재시작하지 않는다. `config --quiet` 성공은 native 규칙 검사나 전송 성공을 뜻하지 않는다.
4. 실제 적용은 복구 사본·필요한 Manager 변경 범위가 준비된 별도 실행에서 수행한다. 현 영속 volume과 새 빈 volume의 재현은 구분한다. 기존 스택에 `down -v`·prune·volume 교체를 사용하지 않는다. 적용 후 같은 Agent/선택 기록의 Manager→Indexer→화면을 필요한 범위에서 확인한다.

## 원복

이 소스 변경의 편집 전 복구 사본은 private `runtime/json-decoder-bootstrap-2026-11-28/backups/standard-wazuh-mounts/`에 보존한다. 최초 두 XML mount 전 사본은 `runtime/collection-logs-2026-11-28/backups/standard-wazuh-mounts/`와 같은 원본이다. 세 번째 옵션 mount 전 Compose·시험·이 README의 사본은 `runtime/json-decoder-bootstrap-2026-11-28/backups/standard-wazuh-mounts/phase02/`에 구분한다. 운영에 아직 적용하지 않았다면 검토 후 해당 단계에서 추가한 mount만 원래 소스로 되돌리면 된다. XML/옵션 소스·기존 volume·실패 기록은 삭제하지 않는다.

적용 후 되돌릴 때는 먼저 정확한 이전 Compose와 목적지 파일/volume 사본을 확인한다. bind를 제거하면 가려져 있던 volume 파일이 다시 보이므로 그 파일을 없다고 가정하지 않는다. 필요한 Manager 재생성/구성 검사는 별도 원복 단위에서 수행하며 Indexer/Dashboard·Agent key·네트워크·버전은 바꾸지 않는다. 실제 원복을 실행하지 않은 상태에서 복구 PASS를 선언하지 않는다.
