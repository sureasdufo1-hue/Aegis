# 기존 웹 서비스 로그의 Wazuh 연결 실행 기록

2026-11-28 KST. **PASS — 승인된 무해 HEAD 한 건의 웹 로그 경로에 한정**. 실제04의 서비스 journal→기존 Agent→Manager→Indexer→대시보드 API/화면을 같은 기록으로 확인했다. 최초01–03의 전달 FAIL과 중간 fixture FAIL을 보존한다. 전체 수집 건강·침해 판정·전체 SIEM/E2E/Release는 별도이며 **IMPLEMENTATION IN PROGRESS**다. 공개 근거는 [EV-WAZUH-010](../../evidence/EV-WAZUH-010/metadata.md)에 연결한다.

[수집 진행 계획](LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md)의 기존 Agent 경로를 사용한다. 승인 VMware 네 역할·세 zone·무L3 패시브 센서, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·승인 모델/런타임을 유지한다. 모델 호출·새 VM/NIC·방화벽/포트 변경·rsyslog 원격 listener·ELK 활성화는 없다. 과거 SQL 표식 사건과 이번 무해 웹 로그 전달 시험은 별개다.

## 관측과 적용 범위

사용자가 승인한 기존 VM 기동을 진행했고 20:25 KST 차수에서 네 승인 VM의 실행을 확인했다. 각 VM은 기존4096MiB/2vCPU 설정을 유지했다. Sensor001·Victim002는 부팅 뒤 기존 Agent4.14.7·등록 신원·CA·Manager `10.77.10.10:1514/TCP`로 자동 재연결했다. Agent 설정이나 등록 key를 바꿔 회복한 것이 아니다. unit `MainPID=0`만으로 정지를 판정하지 않고 native daemon·연결 상태·Manager의 Agent 관측을 함께 확인했다.

Victim의 실제 서비스는 `soc-victim-web.service`, PID952, `/usr/bin/python3 -m http.server 80`, 작업 디렉터리 `/var/www/lab`이었다. `StandardOutput=journal`, `StandardError=inherit`와 실제 `_SYSTEMD_UNIT=soc-victim-web.service`·`SYSLOG_IDENTIFIER=python3`·PID952의 journal 행을 관측했다. 기존 Agent에는 unfiltered journald와 `/var/log/syslog`·`/var/log/auth.log` 수집이 이미 있었다. 새 localfile이나 같은 로그의 두 번째 전송을 추가하지 않았다.

Victim Agent의 수집 상태 파일은 journald/syslog/auth 원천과 Manager connected 상태를 반환했다. 이 누적 카운터 자체는 선택한 웹 한 건의 전달 증거가 아니다. 목표는 **기존 웹 서비스→journald→기존 Victim Agent→1514/TCP→Manager의 좁은 informational 경보→Indexer→대시보드**를 같은 기록으로 확인하는 것이다.

20:41:39 KST 호스트 표본은 free memory28,290MiB, C: free78.0GiB, I: free35.21GiB, VMX process4개였다. 이는 해당 시각의 자원 관측이며 장기 보존량·무손실·최대 부하 보장이 아니다.

## 좁은 수신 규칙과 실패 수정

저장소에 추가한 파일은 [Python HTTP decoder](../../wazuh/decoders/soc_python_http.xml)와 [웹 수신 규칙](../../wazuh/rules/soc_web_access.xml)이다. decoder `soc-lab-python-http`는 python3의 제한된 GET/HEAD access 문장을 해석한다. 규칙100130/level3은 필수 method/status를 요구하며, 설명은 중립적인 **HTTP 요청 관측·method·status**만 포함한다. URL을 설명에 삽입하지 않고 공격·침해·공식 ATT&CK·자동 조치로 분류하지 않는다. 진단용100131 규칙은 추가하지 않았다.

최초 native logtest는 access 형식이 아닌 python3 메시지에서도 program-name decoder가 선택돼 빈 method/status의 목표 규칙이 발생하는 **FAIL**을 보였다. 이후 method와 status 필드 조건을 추가해 비access 음성을 제외했다. 이를 실제 서비스 로그가 전달됐다는 PASS로 확대하지 않는다.

다음 실패는 로컬 journal hostname·원격 Agent 신원·location 문자열을 같은 것으로 취급한 데서 발생했다. 최종적으로 고정4.14.7 소스에서 remoted의 수신 location 구성은 등록 key의 IP(`any`)를 사용하고 JSON의 실제 `agent.ip` label은 별도 경로로 처리함을 확인했다. 따라서 `agent.ip=10.77.30.20`을 location의 주소로 그대로 사용한 조건은 맞지 않았다. `victim` hostname 조건이나 `->` 표기의 정규식 해석 문제를 이 원인 하나와 합치지 않으며 각 실패 기록을 보존한다.

실행 주체가 대조한 공식 고정 소스는 [v4.14.7 remoted/secure.c L863–885](https://github.com/wazuh/wazuh/blob/v4.14.7/src/remoted/secure.c#L863-L885)와 [analysisd/format/json_extended.c L453–468](https://github.com/wazuh/wazuh/blob/v4.14.7/src/analysisd/format/json_extended.c#L453-L468)다. 소스 설명·fixture와 실제 요청의 Manager 도착은 서로 다른 근거로 기록한다.

적용 규칙은 hostname 조건 없이 **`(soc-victim) any->journald`**의 정확한 원격 Agent location에 결속하고, PCRE2에서 `>`를 `\x3e`로 표현한다. 같은 `/var/log/syslog` 사본과 다른 Agent는 목표 규칙에서 제외한다. `any`는 승인된 등록 key의 관측값이며 방화벽 전체 허용·모든 Agent 허용을 뜻하지 않는다. 이 규칙은 해당 Agent의 동일 형식 Python GET/HEAD 행을 대상으로 하며 unit/PID를 직접 조건으로 쓰지는 않는다. 이번 실제 한 건의 서비스 신원은 별도 journal unit·PID·boot와 대조했다.

Manager 변경 전 원본/복구 사본을 확보했다. 새 decoder/rule 파일만 배치하며 기존 규칙을 덮어쓰지 않았다. 각 재시작 전 `analysisd -t`를 포함한 구성 검사와 해당 후보의 native fixture 검사를 실행했으며 Manager 컨테이너만 네 차례 정상 재시작했다. Indexer·Dashboard·게스트 서비스를 재시작하거나 전역 archives를 켜지 않았다. 구성 검사가 성공해도 실제 이벤트 수신은 별도로 확인했다.

## 실제 요청과 fixture의 구분

실제01–03은 격리된 `10.77.20.20→10.77.30.20:80`의 승인된 무해 HEAD 요청이다. 각 실행별 `soclog-…` 표식을 사용했고 응답200·body0B 및 동일 표식의 Victim journal 행을 확보했다.

| 실제 요청 | UTC 시작 시각 | 직접 확인한 결과 | 아직 확인하지 못한 것 |
|---|---|---|---|
| 01 | 2026-11-28T11:36:40.396367Z | HEAD200·Victim journal | 해당 웹 규칙100130의 Manager 수신·후속 연결 |
| 02 | 2026-11-28T11:41:47.368150Z | HEAD200·Victim journal | 해당 웹 규칙100130의 Manager 수신·후속 연결 |
| 03 | 2026-11-28T11:44:39.791951Z | HEAD200·Victim journal | 해당 웹 규칙100130의 Manager 수신·후속 연결 |

01–03의 보존 Manager tail 조회에서는 선택 웹 규칙100130이 발견되지 않았다. 발견된 Sensor001/규칙100100의 `ET INFO Python SimpleHTTP ServerBanner`는 같은 시험에서 우연히 관측된 별도 Suricata 정보성 경보다. 이를 Victim 웹 로그 전달이나 공격/침해 성공으로 대체하지 않는다. 이 결과는 조회한 tail 범위에 한정하며 전체 저장소에 기록이 없다는 주장이 아니다.

`native-config-bundle-01`의 비access 음성 FAIL, 03/04의 원격 신원 fixture FAIL, 그 후05/06의 실제 IP를 가정한 predicate fixture 결과는 모두 보존한다. 최종07은 **derived predicate fixture**다. 정확한 registered-key location 양성1개와 syslog중복·다른 Agent·비access 음성3개가 기대대로였고 `analysisd -t` exit0이었다. 이 네 fixture의 PASS는 새 네트워크 요청·Agent 전달·Indexer·화면의 PASS가 아니다.

최종04 실제 HEAD는200이었고 같은 Victim PID952/boot의 journal을 확보했다. `2026-11-28T11:48:56.772Z`에 Manager ID **`1795866536.63148`**, Agent002, 규칙100130/level3, location=`journald`를 확인했다. journal MESSAGE의 수신 문장과 Manager `full_log`, decoded URL/method/status가 일치했다. 원문은 private 증거에만 보존하며 공개 문서에 복사하지 않는다. 이 실제 Manager 연결과 앞의 내부 source location predicate를 구분한다.

첫 Indexer 조회 `2026-11-28T11:49:00.366Z`는 HTTPS200/hits0이었다. Manager 발생 약4초 뒤의 이 조회는 그대로 보존한다. 두 번째 조회 `11:49:52.102Z`에서 같은 Manager ID의 정확한 문서1건을 확보했다. 첫 조회0건을 즉시 전송 실패로 확정하거나, 이후 성공으로 첫 결과를 덮어쓰지 않는다.

| 최종04의 연결 | 실제 확인값 | 인수 범위 |
|---|---|---|
| 서비스→journal→Manager | PID952·동일 boot, HEAD200, Agent002, ID1795866536.63148, 규칙100130/level3, location journald | journal 문장과 Manager `full_log` 및 decoded URL/method/status 일치 |
| Indexer | `wazuh-alerts-4.x-2026.11.28` / `Hg78IaIB88Lf9FBiv_Z_` | CA·hostname·leaf 검증된 HTTPS200/정확 hit1. id/timestamp/agent/rule/decoder/location/full_log/data가 Manager와 일치 |
| 대시보드 API | 같은 기록1행, `RECENT`, `counts_as_accepted_alert=false` | 최근 수신 metadata이며 승인 경보/KPI·침해 판정으로 승격하지 않음 |
| 실제 화면 | 20:50:19 KST 수동 조회·경보 metadata filter, Agent001/002 Active,100130행·20:48:56·HEAD/200 표시 | 기존 수집 로그 화면의 해당 수신 기록 한 건 |

최종 Agent 설정/key SHA는 Sensor/Victim 각각 before/after가 같고, 이번 run 안의 boot ID와 Victim web unit SHA도 유지됐다. 네 VMX의 선택 NIC/network/hardware와 보호한 저장소 소스7개(승인 모델·gate·업무 원장 포함)는 변경되지 않았다. 소유 SSH 세션은 exit0으로 닫았으며 네 VM은 실행 상태로 남겼다.

Manager 운영 로그의 마지막65,536B 표본에는 `Too many fields for JSON decoder` 일치840행이 있었고 마지막 표시 시각은 `2026/11/28 11:51:47`이었다. 이는 해당 tail의 일치 행 수이며 전체 파일의 오류 수·발생률이 아니다. 이 운영 메시지의 원천은 특정하지 않았고 이번 작업에서 수정하지 않았다. 이를 이번 무해 웹 기록의 decoder 오류로 귀속하거나 전체 Manager 건강을 PASS로 표시하지 않는다. 운영 로그의 표시 시각은 별도 시간대 증거 없이 UTC로 전환하지 않는다.

## 근거와 보존

원본은 보호된 `runtime/guest-web-logs-2026-11-28/`에 보존한다. 자격·등록 key 원문·전체 journal·원 payload는 공개 문서에 복사하지 않는다.

- `before.private.json`, `boot-attempt-01.private.json`, `host-after-boot-01.private.json`: 기동 전후와 자원 관측. 초기 실패도 보존한다.
- `sensor-before-02.json`, `victim-before-02.json`, `victim-collection-inspect-01.json`: 실제 Agent/서비스·기존 수집 경로·connected 상태.
- `manager-before-01.private.json`, `before/`, `manager-deploy-01.private.json`: 변경 전 원본과 Manager 배포 경계.
- `native-config-bundle-01.private.json`부터 `07.private.json`: 구성 검사·derived fixture의 성공/실패와 각 조건.
- `manager-restart-01.private.json`부터 `04.private.json`: Manager 한정 네 번의 재시작 영수증.
- `web-request-01.json`부터 `03.json`, `web-journal-01.json`부터 `03.json`: 실제 HEAD 응답과 journal 연결.
- `manager-web-alert-01.private.json`부터 `03.private.json`: 당시 제한 Manager tail에서의 목표 웹 규칙 미발견과 별도 Sensor 정보성 경보.
- `web-request-04.json`, `web-journal-04.json`, `manager-web-alert-04.private.json`: 최종 실제 HEAD·journal과 동일 Manager ID의 연결.
- `indexer-web-read-04.private.json`: 첫 HTTPS200/hits0 조회. 후속 인수 결과로 대체하지 않는다.
- `indexer-web-read-04-02.private.json`, `web-trace-summary-04.private.json`: 정확한 Indexer 문서와 선택 필드 동일성·TLS·API 연결.
- `published-collection-04.private.json`, 실제 수집 로그 화면 관측: API의 일치1행과 실제 화면의 Agent Active·정보성 규칙 표시.
- `sensor-after-01.json`, `victim-after-01.json`, `manager-after-01.private.json`: 설정/key·서비스·Manager의 후속 선택 관측. 보존된 값과 원본은 private에 유지한다.
- `manager-json-error-observation-01.private.json`: 마지막65,536B의 JSON decoder 운영 오류 일치840행·마지막 표시 시각. 원천 귀속은 NOT VERIFIED다.

[EV-WAZUH-010](../../evidence/EV-WAZUH-010/metadata.md)의 최종 source manifest가 위 private 원본·SHA와 화면 근거를 연결한다. 동일 Manager/Indexer 식별자는 위04 결과로 기록했다. 파일 이름의 날짜나 수집 시각을 이벤트 발생 시각으로 대신하지 않는다. source message SHA는 `edbf9f528f7dd22e919a768ff4eb647c560f32a20c35caaa0a38586d3c7cdd46`이며 message와 journal cursor는 private 증거에 보존한다.

## Phase Result

Phase: 기존 VM/Agent 회복 및 실제 웹 서비스 한 경로의 Wazuh 연결  
Status: **PASS — ONE_BENIGN_LAB_HEAD_WEB_LOG_PATH에 한정**

### Completed

- 기존 네 VM 기동, Sensor/Victim Agent 자동 재연결과 기존 설정·등록 신원/CA 보존 관측.
- 실제 Victim Python HTTP 서비스·기존 journald 수집 경로·세 번의 무해 HEAD/journal 확인.
- decoder·좁은 informational 규칙 배포, 최초 오탐과 location 신원 가정의 실패 보존·수정.
- 최종07 derived fixture4건·구성 검사와 Manager 한정 재시작04까지의 영수증 확보.
- 실제04의 HEAD/journal→Manager ID1795866536.63148·규칙100130 연결. 첫 Indexer 조회200/hits0을 별도 보존.
- 두 번째 Indexer 조회의 같은 문서1건과 API/실제 화면의 해당 정보성 기록 연결.
- 기존 Agent 설정/key·VMX 선택 구성·보호 저장소 소스 보존과 소유 SSH 세션 종료 확인.

### Runtime Values

- Sensor boot ID: `c5747480-9d6a-4ff5-a7e0-293865a7b9e6`; Victim boot ID: `509f1f72-75ea-43f4-8e06-f69afdb5e762`.
- Victim 서비스 PID952, port80, cwd `/var/www/lab`; 기존 Agent4.14.7→`10.77.10.10:1514/TCP`.
- 적용 location `(soc-victim) any->journald`; 규칙100130/level3. Agent JSON 실제 IP와 구분한다.

### Tests

- 최초 비access fixture: **FAIL**. 이후 필수 method/status 조건으로 해당 오탐을 수정했다.
- 중간 원격 신원/주소 가정 fixture: **FAIL** 기록 보존.
- 최종07 derived fixture 양성1·음성3: 각 **PASS**. native 구성 검사 exit0.
- 실제01–03 선택 웹 규칙 전달: **FAIL — 해당 조회 범위에서100130 미발견**. 응답/journal 성공으로 대체하지 않는다.
- 실제04 journal→Manager 동일 ID·선별 필드 연결: **PASS — 해당 무해 웹 기록 한 건에 한정**.
- 실제04 Indexer/API/UI 동일 이벤트 추적: **PASS — 두 번째 조회의 같은 문서1건과 해당 수신 기록 화면에 한정**. 첫 조회200/hits0은 보존.
- 이 문서 작성 에이전트의 VM/Docker/게스트/API 실행·테스트:0. 위 실제 결과는 실행 주체가 수집한 원본을 읽은 범위다.

### Evidence

위 private 원본·새 XML 소스와 [EV-WAZUH-010](../../evidence/EV-WAZUH-010/metadata.md). 선택 Manager ID1795866536.63148, Indexer 문서 `wazuh-alerts-4.x-2026.11.28` / `Hg78IaIB88Lf9FBiv_Z_` 및 해당 API/화면 근거를 연결했다.

### Issues

derived fixture가 실제 wire 신원을 대변하지 못한 실패가 있었으며 이전 결과를 보존했다. 최종04의 좁은 실제 전달만 인수했다. 별도 Manager 로그 tail65,536B의 JSON decoder 오류840일치 행은 중요한 남은 이슈다. 원천/영향·전체 오류 수·발생률은 미확인이며 전체 수집 건강을 PASS로 표시하지 않는다. DB 엔진·SQL 실행·서비스 침해는 이번 로그 연결 시험의 결론이 아니다.

### Changes

기존 VM 전원 기동, Manager의 새 선택 decoder/rule 파일 추가, Manager 한정 재시작. 기존 규칙·Agent 설정/등록 key·VMX/주소/방화벽·고정 버전·모델은 변경하지 않았다. 원 판정·AI 검토/업무 이력·기존 evidence·과거 FAIL·정식 gate9 PASS/5 BLOCKED를 유지한다.

### Git

Branch: main. 기존 HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 실행 주체가 조회했으며 이번 stage/commit/push는 없다. 기존 미커밋 변경을 보존한다.

### Gate

Gate: 이 실제 웹 로그 한 경로의 동일 이벤트 추적  
Result: **PASS — 실제04의 정보성 웹 기록 한 경로에 한정**. 정식 gate9 PASS/5 BLOCKED, 전체 SIEM/E2E/Release는 변경하지 않는다.

### Next Phase

이번 한 경로를 운영 기준으로 삼아 실제 수집량·중복·보존 범위를 정리한다. 별도 JSON decoder 운영 메시지는 원천과 영향을 먼저 구분하며 현재 웹 기록 성공으로 덮지 않는다. 필요한 후속 연결만 기존 수집 경로에서 진행하고 새 포트·archives 전체 수집·모델 호출·원문 저장 인수를 선행 작업으로 추가하지 않는다.
