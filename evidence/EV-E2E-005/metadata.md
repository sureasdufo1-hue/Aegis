# EV-E2E-005 — 실제 전환·두 HEAD 사례의 제한된 사건 전달 관측

Evidence ID: EV-E2E-005  
Requirement: AGENTS1·8·14·17·18·19·28; 같은 사건 추적. Impl10/LLD08/HLD07의 불변 event.original 요구는 별도 **BLOCKED**.  
Design: ADR013 VMware/passive AF_PACKET/noL3 sensor, ADR014 출구정책, [DESIGN-ISSUE-005](../../docs/02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 KEEP_BASELINE.  
Implementation Phase: 승인2rule-path YAML 적용·정상 Suricata stop/start·같은 boot 측정2필드 갱신, 정상/무해 SQL marker 각 HEAD1 및 선택 사건의 두 검색 API 관측.  
Test / Scenario: web-normal-20261124-01 / web-sql-20261124-01; 20.20→30.20:80의 승인 Lab 테스트.  
Timestamp: 실제 UTC lifecycle의 첫 stop 제어기록 2026-11-24T23:05:22.309312+00:00–2026-11-24T23:06:28.309247+00:00; 정상 2026-11-24T23:17:28.753784+00:00; SQL 2026-11-24T23:20:13.865110+00:00; API 2026-11-24T23:40:54.111133+00:00. UTC+09의 문서 날짜와 원래 UTC 관측을 혼합하지 않는다.  
Component: Suricata8.0.6 PID25207/start3030481/UID110/ens38, configc5ec…; Agent001/soc-sensor → Wazuh Manager → Indexer·Dashboard 검색 API.  
Expected: 정확2path 적용/정상 lifecycle·fullguard, 두 원본 PCAP쌍·목표9010001r3 0/1, 원문 보존과 같은 사건/Manager 문자열의 두 API 대조.  
Actual: 제한 lifecycle·PCAP·target0/1·정확 숫자값의 같은 사건 식별 및 Manager 문자열의 두 API 보존은 PASS. **EVE→Manager 원문 UTF8 동일성 FAIL**이다.  
Result: **PASS — 위 제한 관측만. 원문 동일성 FAIL / event.original 인수 및 전체 SIEM·E2E·Release BLOCKED.**  
PCAP: [정상 Sensor](normal-sensor.pcap)/[Victim ingress](normal-victim-ingress.pcap), [SQL Sensor](sql-sensor.pcap)/[Victim ingress](sql-victim-ingress.pcap), 원본4개 총3576B. [각 SHA·방향·시각](web-cases-selected.json).  
Rule: runtime9010001rev3 / web7 sourceb538… / Wazuh100102 level10. [이전 native 구성검사](../EV-SURI-009/metadata.md)는 소급 수정하지 않음.  
Incident / ATT&CK: 승인된 무해 marker 시험으로 **BENIGN**. 저장된 T1190/Initial Access는 실제 저장 분류이며 성공적 SQL 실행·침해/기법 달성 판정이 아니다.  
Git Commit: 새 commit/stage/push 없음. 기존 main HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d.

## Phase Result

Phase: Actual normal lifecycle and two controlled HEAD observations; bounded identity trace  
Status: PASS — 선택 관측에 한정

### Completed / Runtime Values / Tests

[Lifecycle 선택값](lifecycle-selected.json)은 실제 단일 stop/start exit0, old1312의 graceful 종료, new25207/3030481/UID110·ens38/52601/failed0/skipped0, YAML의 두 경로만 변경, state의 MainPID와 ExecMainStartTimestampMonotonic 두 측정값만 갱신을 기록한다. 실제14개 receipt382748B는 native FD readback/base64와 private원문 전체SHA로 대조했다. state 본문은 별도 수집했다고 주장하지 않고 backup+실측2값 재구성SHA가 actual written-FD SHA와 같은 proof만 사용한다. 정상 재기동에 따른 SC/PID/EVE 변경은 별도 관측이며 cache 내용 불변/tree atomicity는 NOT VERIFIED다.

[두 사례](web-cases-selected.json)의 실제 Sensor10+10/Victim ingress5+5 record 전부 EOF·길이·IP/TCP checksum·원 timestamp header와 exact 원 bytes를 보존했다. Victim 모든 ingress5개는 Sensor request-direction5개와 literal Counter로 같고 reverse5개도 남겼다. 실제 request143/158B 및 response185B를 TCP stream과 probe원문에 대조했다. HTTP200·Content-Length27·HEAD body0이며 정적 응답이며 SQL 실행·DB 동작을 입증하지 않는다. 총 network packet loss·일반 workload의 100% 가시성은 검증하지 않았다.

[원 EVE1301B](sql-eve.ndjson)의9010001r3 1건은 exact66B ACK packet(Sensor8/Victim4, flags16/payload0)과 원 timestamp가 같다. 실제 요청은 Sensor4에 있고, 동일 flow의 HTTP marker/HEAD/200·flow start/4+4packet·430/457L2bytes가 직접 일치한다. ACK를 HTTP request 전체라고 부르지 않는다. 원래 collector의 완전 HEAD attachment 요구는 BLOCKED로 보존하고 새 read-only diagnostic와 로컬 결합으로 관측을 분리했다.

### 원문 동일성 FAIL과 별도 같은 사건 식별

[원 Manager3435B](sql-manager.ndjson)의 full_log는1304B이며 EVE LF제외1300B와 다르다. top-level flow_id의16B 정수토큰 `1632104176930560`이20B `1.63210417693056e+15`로 바뀌었고 그밖 UTF8 prefix/suffix는 정확히 같다. 중복 key·NaN/Infinity를 거절하는 Decimal 비교에서 같은 정수이나 **raw_utf8_equal=false / strict original criterion FAIL**을 유지한다. 어느 내부 함수/구간에서 재직렬화됐는지는 NOT VERIFIED다. [별도 결합](correlation-and-representation-selected.json)은 원문을 정규화·수리하지 않으며 두 SHA를 각각 보존한다. 기존 Manager R03 BLOCKED도 그대로다.

[실제 두 API 선택문서](sql-documents-selected.json)는 raw 응답2063/2058B를 각각 base64/전체SHA/unique-key JSON으로 검증한 뒤 같은 `_index=wazuh-alerts-4.x-2026.11.24`, `_id=UmLcD6IBdv-_rbnYJSdL`, Manager ID1795562413.2404187을 대조한 **선택 projection**이다. 두 응답 전체 bytes는 같다고 주장하지 않는다. Manager full_log1304B 문자열은 양 API에서 정확히 같으며 rule.mitre를 명시 요청한 T1190을 확인했다. CA/hostname/leafpin·비기본 credential의 실제 성공 관측이고 최소권한 RBAC 역할이나 browser 렌더링 인수는 아니다.

원본 EVE를 따로 공개·SHA 보존한 사실은 승인된 event.original 매핑·저장·재조회 의무를 면제하지 않는다. [설계 이슈](../../docs/02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)대로 event.original은 미인수다. UTF8 FAIL을 같은 값의 JSON/hash나 full_log 재명명으로 PASS로 바꾸지 않았다.

### Evidence / Issues / Changes

[구간 선택값](source-windows-selected.json)의 정상 target0은 해당9010001 EVE 구간 관측만이다. 각 EVE 창에서 다른 SID2034636=1도 보존했지만 foreign raw/flow가 반출되지 않아 해당 정상/SQL flow의 FP나 의미를 단정하지 않는다. 전체 IDS/SIEM0·전체 EVE/Manager append range의 독립 재해시는 주장하지 않는다. [출처 index](source-index.json)는 private 전체 wrapper/로그/credential/helper 코드를 공개하지 않고 source/output 역할과 원 SHA만 연결한다. 작은 PCAP·선택 EVE/Manager 행만 exact 원 bytes이고 그외 JSON은 명시된 재직렬화 projection이다.

[운영 복원](online-restoration-selected.json)은 G/S ONLINE generation13/finalized/unarmed·fresh fullguard, 네 역할 HTTPS200/TLS verify0 및 본인 relay PID33860/loopback22125·22126 부재만 인수한다. 무관한 process를 종료하거나 정책/설계를 완화하지 않았다. [Runtime 한계](runtime-reference-metadata.json)와 같이 새 인증 사례·실측 같은 PCAP Snort·전체7web 행동·일반 HTTP/분할·재전송 보편성·새 GUI·조사/튜닝/E2E·Release는 미인수다. 이 발행 자체의 guest/API/packet/native/service/model 실행0이다.

### Git / Gate / Next Phase

Branch: main. Commit/SHA: 새 commit 없음. 기존 sealed 증거/원본/원장 불변. 기존 canonical9 scoped minimum PASS/5 BLOCKED를 유지하며 collector global_gates BLOCKED를 전체14개 영구차단으로 재해석하지 않는다. 전체GATE-SIEM/E2E/Final Release는 여전히 BLOCKED다. 다음은 event.original 저장 경계와 미인수 사례·원문 정책을 해결하는 별도 검증이다. 실제 정상·공격 재시험과 commit 없는 tuning PASS를 만들지 않는다.
