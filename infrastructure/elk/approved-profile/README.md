# 실측 ELK SOC profile — 승인 범위와 운영 상태

**IMPLEMENTATION IN PROGRESS.** 현재/후행 실행 상태와 유한 운영 기한은 [운영 기록](../../../docs/04-deployment/ELK_SOC_BOUNDED_OPERATION_2026-11-30.md)을 참조한다. [승인 ADR024](../../../docs/02-architecture/ADR-024-ELK-SOC-ACTIVATION.md)의 ELK3종8.19.20·30일 Trial과 [승인 ADR025](../../../docs/02-architecture/ADR-025-ELK-HOST-PUBLISHING.md)의 전용 bridge·localhost 게시를 사용한다. 기존8.17.3 Compose와 합치지 않으며 승인 VMware·Wazuh·IDS·모델은 유지한다.

검토된 기존3종의 source 기반 유한 세션은 [표준 실행 안내](../../../docs/04-deployment/STANDARD_ELK_SESSION.md)를 따른다. 새 진입점은 준비 자료의 명시 pin과 foreground 기한·자원 감독만 제공하며 현재 operation01에 적용하지 않았다. 강제 process kill/호스트 종료에서 finally를 보장하거나 기존 private guard보다 강한 운영 보장을 주장하지 않는다. 아래 과거 실측 단락은 당시 범위로 보존한다.

## 마지막 실측의 범위

2026-11-29의 관측 종료 기한은 **12:50:06.366864 UTC / 21:50:06.366864 KST**였다. 종료 영수증은12:50:25.584672 UTC에 소유 Logstash·Kibana·ES의 stop exit0과 기존 stack 미조작을 기록했다. 이 기한은 만료됐으며 자동·무제한 재기동이나 Trial 자동 갱신을 허용하지 않는다.

- 초기 SSH 관련 Manager5행은 ingress/sink 카운터가 증가했어도 ES bulk400의 `@version` strict mapping 오류로 저장되지 않았다. 원5행의 실패와 원문은 보존하며, 후속 기록으로 그 저장을 복구했다고 표시하지 않는다.
- 최종 sink 필터 반영 후 **서로 다른 후속5행**을 ES metadata 문서5개와 Manager의 완성 LF 레코드 SHA로 대조했다. 기존 reader도 당시 같은 출처의5문서를 읽었다. 이는 선택한5행의 metadata 저장·조회 범위이며 패킷 대조·침해·전체 대시보드 화면/Discover·E2E·Release 인수가 아니다.
- 실제 source profile은 `provenance=NOT_VERIFIED`, `ingest_mode=ONLINE`이었다. 원천 미검토·`counts_as_accepted_alert=false`·`incident_verdict=UNRESOLVED`를 유지한다. 호스트 SSH 활동을 공격/브루트포스나 IDS 탐지 성공으로 확대하지 않는다.

## 준비된 실행 경로

`docker-compose.yml`과 `host-publishing.override.yml`을 함께 선택해 전용 `soc-elk81920-published-net` bridge를 사용한다. base의 기존 internal bridge는 보존한다. 새 bridge에는 기본 NAT 출구가 있으므로 완전한 backend egress default-deny를 주장하지 않는다. host 게시는 **HTTPS 127.0.0.1:9201 / 127.0.0.1:5602**만 허용하며 Logstash 외부 ingest 포트는 없다.

project는 `soc-elk81920`, profile은 `elk-review`이고3서비스 모두 restart=no·pull_policy=never다. 명시한 새 볼륨과 기존 Manager `docker_wazuh-manager-logs`의 읽기 전용 mount만 사용한다. 실제 uid/gid/mode·native 권한·충돌 없는 Docker 전용 subnet·loopback listener·CA/leaf SAN·TLS hostname·실효 role/FLS·license를 기동 전에 확인한다. 예시/문서/합성 시험이 이 확인을 대신하지 않는다.

Elasticsearch private 설정은 [ES8.19.20 example](../../storage-preparation/elasticsearch-81920-trial.yml.example)과 실제 승인 설정을 대조해 선택한다. Trial 승인은 영구 license·구매·만료 후 Basic으로 FLS를 제거하는 우회가 아니다. CA 발급 private key는 container에 mount하지 않는다.

Kibana는 `config/kibana.yml.example`의 TLS/ES 호스트와 private keystore를 사용한다. serviceAccountToken과 보존 encryption key3개는 별도 생성하여 private keystore에 넣고 소스/채팅/환경변수 dump로 공개하지 않는다. UI 사용자와 reader·writer를 분리한다. 브라우저 인증서 신뢰가 막히면 검증을 미확인으로 남기고 경고를 자동 우회하거나 trust store를 변경하지 않는다.

Logstash keystore에는 `SOC_ELK_WRITER_USER`와 `SOC_ELK_WRITER_PASSWORD`를 넣는다. writer는 준비된 정확 stream2개의 create_doc와 필요한 제한 metadata/monitor 권한만 받으며 template/ILM/index 생성·수정·삭제를 허용하지 않는다. ES output의 action=create는 client 동작이며 실효 서버 권한 검증을 대신하지 않는다.

`wazuh_ingest_profile`은 명시 profile JSON을 `/run/secrets/wazuh_ingest_profile.json`에 읽기 전용 제공한다. `SOC_WAZUH_PROFILE_SHA256`은 그 원 bytes의 SHA다. source_id/binding·출처·mode·허용 Agent/Manager를 지정한다. 누락/불일치는 기동 거부다. source label만으로 실측 승인·신원·현재성·침해를 입증하지 않는다.

## 수집·저장·집계의 경계

첫 경로는 Wazuh alerts 한 파일의 허용 typed metadata fragment다. 원 Wazuh 로그·Agent 구성은 변경하지 않는다. `event.original`, `full_log`, payload·자유문을 새 ES에 복사하지 않으며 전체 UnifiedSecurityEvent나 원문 저장 인수로 표시하지 않는다. manager alert timestamp와 adapter의 실제 event.ingested 시각을 구분한다. `aegis.source_record_sha256`은 원 레코드 hash이고 sealed manifest가 결속된 raw_event_ref가 아니다.

중복 ID는 원천 binding과 완성 레코드에 결속한다. 합성 native 파일/코덱에서는 LF·CRLF·한글 UTF-8·6개 완성 레코드와 미완성 EOF 미방출을 확인했고, 실제 source는 위 후속5행의 LF hash만 대조했다. 파일 회전·장애/재시작 무손실·같은 source의 실제409 중복 배제·전체 수집 건전성은 별도 미검증이다. 원문 없는 digest 오류는 `logs-wazuh.ingest_error-default`로 보낸다. stream/template/mapping·보존/용량은 신뢰된 운영자가 먼저 준비하고 원본 증거의 자동 삭제에 사용하지 않는다.

원문이 들어오는 ingress는 memory queue만 사용한다. 새 허용 metadata로 투영한 뒤 내부 pipeline을 거쳐 **sink PQ512MiB**에만 지속한다. `queue.drain=false`로 잔여 metadata를 다음 기동용 PQ에 보존하며 ES 장애 때 전체 queue가 비워질 때까지 정지를 기다리지 않는다. 이것만으로 crash/offset/복구 무손실을 입증하지 않는다. DLQ는 현재 비활성이고 bulk400 같은 실패가 자동 보관됐다고 주장하지 않는다.

Logstash `Event.new`뿐 아니라 내부 pipeline/PQ 복원 경계에서도 `@version`이 다시 생길 수 있다. producer의 제거와 **`metadata-sink.conf` 최종 output 전 `mutate { remove_field => ["@version"] }`**를 함께 유지한다. strict mapping을 완화하거나 이 transport 필드를 source 증거로 사용하지 않는다.

Kibana draft는 offline으로 생성하고 명시한 SHA를 확인한 뒤 제한된 전용 space에서만 import한다. 임의 좌표/국가/원문 update·추정 공격자/피해자·근거 없는 활성센서·침해/조치 KPI를 만들지 않는다. 모든 패널은 같은 source/provenance와 event.ingested 기간을 사용한다. 실제 원천/필드가 없으면 미확인이다. 객체 존재·패널 개수만으로 수치/화면을 인수하지 않는다.

## 기존 조사 화면의 선택 연결

표준 `scripts/run_soc_console.py`의 private host JSON에 선택 `elk_reader: {path,sha256}`을 지정한다. null/생략은 네트워크 없이 기본 off다. 선택 파일은 schema_version1·HTTPS endpoint·pin된 ca_file/credential_file·실제 exact backing indices·expected_roles·유한 review_expires_at·provenance·window_seconds·timeout_seconds·time_field를 모두 명시한다. secret은 별도 username/password JSON을 pin하며 출력하지 않는다.

읽기는 최대900초/100건·정확 backing·허용 필드·신뢰 출처만 사용한다. 권한/응답/시각/범위 불일치는 해당 ELK 기능만 불가용이고 현재 수치를 null로 둔다. 기존 Wazuh reader·사건·자산·업무·AI 검토·보고서·모델 기본 off를 유지한다. `/api/elk/*`는 loopback/same-origin·query allowlist/no-store를 적용하며 arbitrary ES 요청은 제공하지 않는다.

## 다음 한정 기동의 순서

현재 운영 창은 끝났다. 다음 기동 전에는 새 유한 종료 시각·증가1GiB 한도·소유3서비스 정지 guard를 명시하고 현재 승인 범위와 자원 조건을 확인한다. 최초 admission은 host free RAM≥16GiB·C free≥30GiB·I free≥15GiB였으며, 관측 중 RAM<5GiB·C<30GiB·I<15GiB·증가>1GiB·인가/원문 노출/범위 위반이면 새 작업을 중단한다. 과거 자원 관측을 현재 값으로 재사용하지 않는다.

1. private 경로·keystore/profile SHA·실제 고정 RepoDigest·새 볼륨/offset을 확인하고 base+승인 override를 **같은 project/profile**로 렌더링해 검토한다. private `.env`·렌더링된 credentials·키를 출력하지 않는다. source 원문·sincedb·PQ·실패 증거는 보존한다.
2. 설정 검사 후 ES의 실제 TLS/license/stream·writer/reader 권한, Kibana 준비 상태와 loopback 게시를 확인한다. 다음에 정확한 Logstash 두 pipeline과 실제 source 수신→ES 문서→기간/출처가 같은 화면·reader를 대조한다. 단순 in/out 카운터·green·객체 import를 저장/화면 PASS로 대체하지 않는다.
3. 종료 기한과 중단 조건을 실제 관측해 이번 소유3서비스만 정상 정지한다. 실패를 기록하고 무제한 재시작·재송신하지 않는다. Basic 전환·TLS 검증 해제·superuser reader·관리 포트 공개로 복구하지 않는다.

후행 인수는 실제 Kibana 수치·상세/Discover·기존 조사 연결, 같은 source 재수집·409·수집 중단/재시작·파싱 실패·PQ 복구를 미완성 범위별로 구분한다. 합성 검사와 선택5행 결과로 전체 운영·화면·정식 gate를 승격하지 않는다.

## 원복

안전한 원복 상태는 이번 소유3서비스의 정상 정지와 기존 관제 경로 유지다. reader는 생략/null이면 기본 off이며, 이미 선택된 reader의 연결 실패는 미확인/null로 둔다. 원 internal bridge로의 전환은 별도 검토한 한정 기동 범위에서만 진행하고 종료된 창을 재개하는 수단으로 쓰지 않는다. 새 bridge·볼륨·sincedb/PQ·실패/불확실 문서·Wazuh 원문·복구 사본은 삭제하지 않는다. `down -v`·prune·구 ELK/Wazuh 정지/volume 변경·VM/망 변경·관리 서비스 공개는 없다. 기존 FAIL과 정식10 PASS/4 BLOCKED를 유지한다.
