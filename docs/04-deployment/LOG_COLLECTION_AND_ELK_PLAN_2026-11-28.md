# 서버 로그 수집과 ELK 연결 진행 계획

> **후속 실측 — 2026-11-28 20:50 KST:** 사용자 승인으로4VM을 기동했고 Sensor/Victim Agent는 기존 신원·설정으로 Active에 복귀했다. 실제 Python 웹 서비스의 기존 journald→Agent002→Manager100130→Indexer 동일 문서1건→수집 로그 화면 연결을 확인했다. [후속 실행 기록](WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md)·[EV-WAZUH-010](../../evidence/EV-WAZUH-010/metadata.md). 아래 VM0/Disconnected는 이전 관측 이력이며 현재 상태로 확대하지 않는다. 새 rsyslog 원격 포트·archives·ELK는 적용하지 않았다. 별도 JSON decoder 오류가 관측돼 전체 수집 건강은 미확인이다.

2026-11-28 KST. Status: **IMPLEMENTATION IN PROGRESS**. 목적은 실제 수집 상태와 운영 로그를 먼저 보이게 하고, 기존 서버의 로그를 승인된 Wazuh 전송 경로에 연결하는 것이다. VMware 네 역할·세 zone·패시브 센서, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·승인 모델/런타임을 유지한다. 이 문서는 새 collector 서버·포트·방화벽 예외·ELK 활성화 승인이 아니다.

## 현재 관측과 이번 구현

실행 주체의 초기 실측 전달값은 Wazuh4.14.7 컨테이너3개 running(`Up 6 hours` 표시), 실행 중 VMware VM0개, Agent001 sensor/002 victim Disconnected·000 local이다. 관리443·1514·1515는 `10.77.10.10`, Indexer9200·Manager API55000은 loopback 바인딩으로 관측됐다. Manager `alerts.json`은9,439B, `ossec.log`는199,611,070B(약190.36MiB)였다. 현재 Manager 설정 파일에서는 `logall=no`·`logall_json=no`·`log_alert_level=3`을 선별 관측했다. 이는 파일 내용이며 실행 중 Manager가 로드한 실효 설정의 증명은 아니다. 상대 가동 시간과 파일 크기는 해당 조회의 snapshot이다. 정확한 수집 시각·명령 결과·SHA와 후속 상태는 이번 실행 기록에서 결속하며, 이 전달값을 현재의 지속 상태나 게이트 PASS로 승격하지 않는다. 초기 private 준비 위치는 `runtime/collection-logs-2026-11-28/`이다.

이번 대시보드에 **`LOCAL_WAZUH_COLLECTION_LOGS_ONLY`** 범위의 읽기 전용 화면을 구현하고 실제 Manager 자료를 연결했다. 기존 Docker의 정확한 Manager 컨테이너에서 고정된 두 파일을 **파일별 마지막 최대64KiB·20행, 합계 최대40행**으로 읽고 선별된 로그·수집 시각·Agent 연결 metadata를 표시한다. 응답의 `bytes`는 이번 제한 읽기량이며 전체 파일 크기나 전체 로그 수가 아니다. 전체 대용량 로그를 가져오지 않고 요청자가 경로·명령·컨테이너를 선택하지 못하게 한다. 원문 민감값을 화면에 반사하지 않는 선별 표현과 실패/미확인 상태를 제공한다.

실제 API의 `2026-11-28T09:03:00Z` 관측은 AVAILABLE·25행(과거 경보 metadata5행·시간대 미확인 운영 로그20행), 정확한4.14.7 컨테이너3개 Running, Agent000 local·001/002 Disconnected였다. 같은 차수의 VM 조회는 실행 중0개였으며 게스트를 기동하지 않았다. 18:05 KST의 실제 화면에서도 반환25행과 상태 구분을 확인했다. 영향 소프트웨어 검사91개가 통과했고, 접근성 이름 수정 뒤 UI11검사와18:07 KST 실제 필터 전체25/운영20/경보5행을 재확인했다. 실제 명령/원천·화면·수정 후 확인의 상세 결과는 [수집 로그 실행 기록](COLLECTION_LOGS_EXECUTION_2026-11-28.md)에 결속한다. 이 결과는 제한된 Manager 운영 읽기와 UI의 구현·연결 근거이며 게스트 로그 전달·전체 SIEM/E2E의 PASS가 아니다.

이 화면은 수집 운영 진단이다. Manager 운영 로그 행, 파일 크기, Agent 등록/연결을 보안 경보·현재 사건·실측 공격 성공으로 집계하지 않는다. 기존 승인 경보 목록/KPI·원천 인수·사건 판정·AI 검토·조치 승인·과거 FAIL·정식 gate 상태는 유지한다. Agent Disconnected는 이번 관측 사실이며 원인을 추정하지 않는다.

## 선택지의 장단점

| 안 | 장점 | 한계·비용 | 현재 적용/준비 상태 |
|---|---|---|---|
| 기존 Agent의 localfile/journald | 기존1514/TCP·Agent 신원·Wazuh 분석 경로를 재사용 | 실제 원천·중복·권한·Manager 처리 확인 필요. 비경보 행은 경보 인덱스에서 검색되지 않을 수 있음 | **우선안/연결 준비**. 현재 게스트 Agent Disconnected이며 신규 서비스 로그 전달은 미확인 |
| 로컬 rsyslog 파일 → 같은 Agent | 필요한 로그의 로컬 지속성과 선택 분리가 가능 | 파일/큐/rotation의 저장량·재시작/중복 부담. 기존 설치·실효 설정 미확인 | **조건부 준비**. 원격 수신 설정 없음 |
| 별도 rsyslog 원격 collector | 여러 원천의 전송/보존 정책을 한 지점에서 관리 가능 | 새 endpoint·인증·네트워크/방화벽·큐·저장소·운영 역할 필요 | **미승인 설계안**. 적용 전 DESIGN-ISSUE/ADR 필요 |
| 별도 ES/Kibana/Logstash | 승인 통합 이벤트 저장·검색/시각화 경로를 확장할 수 있음 | 현재 Wazuh와 별개 제품·계정·TLS·자원·복구·라이선스 인수 필요 | **활성화 보류**. ES8.19.20 후보 준비, ADR018 DRAFT; legacy8.17.3 기동 금지 |

## 우선순위와 완료 경계

| 우선순위 | 작업 | 현재 구분 | 다음 적용/확인 조건 |
|---|---|---|---|
| P0 | Manager 운영 로그·Agent 상태 UI | **구현·실제 연결 확인** | API25행·실제 화면과 상태 분리를 한정 확인. aria-label 수정 후 확인과 상세 근거는 [실행 기록](COLLECTION_LOGS_EXECUTION_2026-11-28.md)에 기록. 전체 수집 경로 인수와 구분 |
| P0 | 게스트 현재 로그/수집 실효 관측 | **준비** | VM이 켜진 뒤 기존 경로·권한·중복·retention을 읽고 복구 사본 확보 |
| P0 | 선택 서비스 한 경로 → 기존1514 | **준비** | 관측한 원천에 한정해 설정 검사·필요한 변경·실제 전달 확인 |
| P1 | 비경보 웹 기록의 검색/보존 | **설계 준비** | 예상 유입량·현재 증가량·가용 공간·보관 상한·민감 필드·중복을 실측하고 좁은 rule 또는 archives 경계를 결정 |
| 별도 결정 | 원격 collector·새 포트·ELK 활성화 | **미적용/결정 대기** | 필요한 DESIGN-ISSUE/ADR·자원/복구/권한 인수. 앞의 승인 내 작업을 대기시키지 않음 |

## 진행 순서

1. **운영 상태의 한정 연결을 유지한다.** 고정한 읽기 전용 경로의 실제 수집 시각·성공/실패·제한 범위·Agent 상태를 표시하는 화면과 실제25행 연결을 확인했다. 60초 만료 후 상태/행을 비우며 자동 재조회하지 않는다. 컨테이너가 실행 중이라는 사실과 게스트 로그가 도착한다는 사실을 나눈다. 좁은 후속 수정의 확인 결과는 실행 기록에 추가한다.
2. **VM이 켜진 뒤 기존 로그 경로를 관측한다.** 기존 Agent 설정, unfiltered/filtered journald 수집 여부, rsyslog 설치/실효 입력·출력, 서비스 stdout/stderr 목적지, 파일 권한·회전·journal 지속성/보존 범위를 확인한다. 원본·복구 사본을 확보하고 현재 값과 변경 후보를 대조한다. 과거 `http.server` 구성이나 표준 nginx 경로를 현재 Victim의 사실로 사용하지 않는다.
3. **서비스별 한 수집 경로를 선택한다.** 필요한 기존 journald 항목 또는 명시한 로컬 파일을 같은 VM의 Agent가 수집하고, 기존1514/TCP로 전달하게 한다. 동일 메시지를 unfiltered journald와 별도 파일 양쪽에서 중복 수집하지 않는다. 로컬 rsyslog는 필요한 지속 파일을 만드는 역할부터 검토하며 원격 수신 포트를 열지 않는다. 설정 검사 후 필요한 서비스 변경만 수행하고 실제 대상의 이벤트·Agent 전달·Manager 처리·색인/화면을 좁게 확인한다.
4. **비경보 웹 기록의 검색 범위를 정한다.** 현재 파일에서 선별한 `logall=no`·`logall_json=no`·`log_alert_level=3`과 로드된 실효 설정을 구분한다. HTTP access 행이 경보 인덱스에 없다는 사실만으로 미수집을 판정하지 않는다. 필요한 서비스/메서드/필드·예상 유입량과 실제 증가량·가용 공간·보관 상한·민감값 처리·중복 기준을 정한 뒤, 기존 Agent/Manager 안의 좁은 informational rule을 우선 검토한다. 이는 사건 판정이나 자동 조치가 아니다. 모든 이벤트 archives 수집/색인처럼 데이터 범위·권한·저장량을 넓히는 안은 위 용량 근거와 DESIGN-ISSUE 및 필요한 ADR 결정을 먼저 거친다. 전역 `logall_json`을 켜서 우회하지 않는다.
5. **ELK는 별도 활성화 결정을 따른다.** 승인된 ES8.19.20을 유지하되 후보ADR018이 DRAFT인 동안 새 ES·Trial·Kibana·Logstash를 기동하지 않는다. 현재 Wazuh 운영 로그 연결은 이 결정을 기다리는 작업으로 묶지 않는다.

Wazuh의 경보 기록과 archives의 전체 이벤트 기록은 다른 범위다. archives 기본 비활성 상태와 이번 파일의 `logall=no`·`logall_json=no` 관측에서는 경보 조건을 만족하지 않은 이벤트가 경보 인덱스에 없을 수 있다. 따라서 access 행이 검색되지 않는다는 사실만으로 미수집·이벤트0건을 판정하지 않는다. [공식 event logging 참조](https://documentation.wazuh.com/current/user-manual/manager/event-logging.html)는 이 구분을 확인하기 위한 current 문서이며 정확한4.14.7의 현재 로드 상태를 대신하지 않는다. 전체 수신 로그의 보존을 위해 archives를 즉시 켜지 않으며 위4단계의 유입량·보관 상한·권한 결정을 먼저 거친다.

## 원천별 연결표

| 원천 | 먼저 확인할 실제 값 | 우선 연결 | 판정/보존 경계 |
|---|---|---|---|
| Suricata EVE | 실제 `/var/log/suricata/eve.json`, 기존 Agent localfile·중복 여부·관측 시각 | 기존 Sensor Agent →1514/TCP | 기존 탐지/원문 증거를 보존. 현재 VM 정지 상태에서 수집 중이라고 표시하지 않음 |
| 인증 | 실제 auth 파일 또는 SSH/PAM journald 수집·시간대 | 같은 VM의 기존 Agent | 인증 실패·정상 인증과 공격/침해 판정을 구분 |
| 웹 서비스 | 현재 서비스·프로세스·stdout/stderr·access 파일/journal·request ID | 기존 Victim Agent의 선택 파일 또는 journal | 과거 정적 모듈·HTTP200은 SQL 실행/침해 근거가 아님. 존재하지 않는 nginx 경로를 만들지 않음 |
| Gateway | 실제 nftables 로그 prefix와 kernel/journal/rsyslog 출력 | 이미 승인된 수집 경로부터 확인; 원격 collector는 별도 설계 | Gateway Agent 설치·새 전송을 자동 추가하지 않음. drop과 허용/성공을 추정하지 않음 |
| 호스트 감사 | 현재 audit 서비스/규칙·출력 파일·Agent 중복 | 실제 필요한 기존 로컬 감사 자료부터 선택 | auditd 설치·전역 감사 규칙 추가·민감 필드 수집 확대를 자동 수행하지 않음 |
| DB | 엔진·인스턴스·서비스·감사 설정·접근 경로·요청 연결 | **NOT VERIFIED**. 실제 엔진 확인 후 해당 로그 경로만 설계 | DB 부재/안전을 추정하거나 맞춤 모듈·새 DB를 먼저 만들지 않음 |

## Wazuh와 ELK의 경계

[ADR017](../02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)은 Primary SIEM인 **Wazuh Indexer/OpenSearch**와 **Elasticsearch 통합 이벤트 저장소**를 구분한다. Wazuh Dashboard의 내부5601과 Elasticsearch용 Kibana는 별도 제품/계정/목적지다. 기존9200을 Elasticsearch로 바꾸거나 Kibana를 Wazuh Indexer에 연결하지 않는다.

[후보ADR018](../02-architecture/ADR-CANDIDATE-018-ELASTICSEARCH-ACTIVATION.md)·[활성화 검토서](ELASTICSEARCH_81920_ACTIVATION_REVIEW_2026-11-25.md)는 ES8.19.20의 별도 loopback9201·새 volume·TLS·명시적 유한 Trial 선택을 다루며 **아직 DRAFT**다. 이 문서는 A/B를 선택하지 않는다. 기존 legacy `infrastructure/elk/docker-compose.elk.yml`의8.17.3·HTTP·기본 자격 fallback·넓은 포트 바인딩은 [VERSION-DRIFT006](../09-troubleshooting/VERSION-DRIFT-006-ELK-SOURCE-PIN.md)에 기록돼 있으므로 그대로 기동하거나 새 수집 경로에 승계하지 않는다. 구 파일·volume·실패 기록은 보존한다.

| 안 | 적용 전 조건 |
|---|---|
| 기존 Agent의 선택 localfile/journald, 기존1514/TCP | 현재 설정/중복·권한·보존량 관측, 복구 사본·설정 검사, 필요한 실제 전달 확인 |
| 로컬 rsyslog 지속 파일 → 같은 Agent | 실제 설치·입력·파일 권한·rotation·중복 확인. 새 원격 listener 없음 |
| 원격 rsyslog collector,514/5514 또는 TLS6514 | 새 endpoint·zone/VM 역할·인증·전송/저장 권한·방화벽을 DESIGN-ISSUE/ADR로 결정. TLS 사용만으로 새 네트워크 경로를 승인한 것이 아님 |
| ES/Kibana/Logstash 활성화·archives 수집 범위 확대 | 해당 활성화/데이터 경계의 명시적 결정, 자원·복구·권한·버전 정합화 후 진행 |

## 실행·판정 원칙

설치·설정·관측만으로 수집 전체 PASS를 선언하지 않는다. 실제 연결한 원천과 수신 경로만 한정 확인하고 발생 시각·수집 시각을 분리한다. 현재성을 확인하지 못한 자료는 보존/미확인으로 표시한다. Agent 장애나 로그 부재를 자동 복구·VM 기동·방화벽 완화·재전송 성공으로 대체하지 않는다. 모델 호출·자동 조치·새 인프라 도입은 이번 수집 운영 화면의 범위 밖이다.

구현 참고와 미적용 조각은 [logging README](../../infrastructure/logging/README.md)에 둔다. 이 두 문서 작성 과정의 VM/Docker 실행·패키지 설치·포트/권한 변경·테스트는0이며 실제 읽기 구현/확인은 실행 주체의 별도 기록을 따른다.
