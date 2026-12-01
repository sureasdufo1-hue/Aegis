# Snort 실제 웹 PCAP 대조 실행 — 2026-11-25

## Phase Result

Phase: Phase 14 — 보존된 실제 웹 normal/SQL 두 사례의 Snort offline 비교  
Status: PASS

Scope: [EV-SNORT-007](../../evidence/EV-SNORT-007/metadata.md)의 선택 두 사례와 URI 규칙 r4에 한정한다. 기존 r3의 SQL 미탐은 **FAIL**로 보존하며 전체 Snort·SIEM·E2E·Release 인수로 확대하지 않는다.

### Completed

같은 [정상 PCAP](../../evidence/EV-E2E-005/normal-sensor.pcap)과 [SQL PCAP](../../evidence/EV-E2E-005/sql-sensor.pcap)을 고정 Snort에서 각각 두 번 읽었다. 두 profile 모두 HTTP inspector/binder와 명시적 `detect_raw_tcp=false`를 사용했다. 기존 bare TCP content r3는 정상0/SQL0으로 FAIL이었다. 별도 HTTP URI r4는 정상0/SQL1로 선택 기대값을 충족했다. `detect_raw_tcp=true` 진단 profile을 정식 결과로 승격하지 않았다.

[저장소 규칙](../../snort/rules/9100-local.rules)의 13행만 검증된 r4로 반영했다. `alert http`, `ip_proto:6`, `http_uri`와 기존 두 content 조건을 사용하며 나머지 9개 규칙은 원 bytes를 유지했다. 파일은 2,455B, SHA-256 `007aa03e29258565a75119e4a90ba62a3908bbd066506a42b558900e5c488524`다.

### Runtime Values

VMware Workstation/passive 센서 구조와 Suricata 8.0.6·Snort 3.12.2.0·libDAQ 3.0.27·Wazuh 4.14.7 고정을 유지했다. 이번 native 실행은 Snort offline만이며 새 Suricata/Wazuh 버전 검증을 의미하지 않는다. baseline은 2026-11-25 02:47 UTC, URI 후보는 02:51 UTC에 실행됐다. 원 traffic은 2026-11-24 UTC의 `10.77.20.20 → 10.77.30.20:80` 무해 HEAD 시험이다.

각 실행은 별도 소유 transient unit과 새 출력 디렉터리를 사용했다. MemoryMax 1GiB·SwapMax0·TasksMax64·RuntimeMax180초·CPU120초·파일8MiB 제한, capless·PrivateNetwork·RO 생산 경로와 RUN 전용 쓰기를 검증했다. 부모의 생산 source/cache/socket/PID/exe 전후 full guard와 각 정리는 PASS였다. 두 unit의 최종 `not-found`/MainPID0을 확인했으며 생산 서비스 동작·원본 삭제는 0건이었다.

### Tests

| 검증 범위 | 실제 관측 | 결과 |
|---|---|---|
| 기존 r3 / proper HTTP / raw TCP false | native 6명령 exit0, `-T` 10규칙, normal/SQL 각10 record, 선택 경보0/0 | FAIL |
| URI r4 / 같은 HTTP 설정 / raw TCP false | native 6명령 exit0, `-T` 10규칙, normal/SQL 각10 record, 선택 경보0/1 | PASS |
| 실제 PCAP·원문·flow 결합 | 원본2개 2,391B, 20개 고유 record의 EOF·길이·IPv4/TCP checksum, 요청 URI와 동일 flow 대조 | PASS |
| 현재 저장소 규칙 정적 정책 | 12규칙, finding0; native `-T`의 10규칙 범위와 구분 | PASS |

각 native 6명령은 loader·version·DAQ·`-T`·normal readback·SQL readback이다. [baseline `-T` 원문](../../evidence/EV-SNORT-007/baseline/native-T.stdout)과 [URI `-T` 원문](../../evidence/EV-SNORT-007/uri/native-T.stdout)은 **private 검증 Lua**의 결과다. 현재 [저장소 snort.lua](../../snort/config/snort.lua)의 native 구성 검증으로 간주하지 않는다.

[결합 결과](../../evidence/EV-SNORT-007/actual-web-join-02.json)는 실제 [SQL 경보 원문 466B](../../evidence/EV-SNORT-007/uri/sql-alert.ndjson)의 parser 결과 `gid=1 / sid=9100010 / rev=4`, 시각 `2026-11-24T23:20:13.446346+00:00`, 오류0을 보존한다. parser provenance는 실제 출력값 `UNKNOWN`이며 임의로 RUNTIME으로 채우지 않았다. 외부 증거 메타데이터에서 역사 실측 PCAP와 이번 native 실행의 출처를 구분한다.

native `pkt_num=5`는 원 PCAP record5로 치환하지 않는다. record5는 반대 방향 ACK이고 timestamp도 다르다. source timestamp는 record3·4에 함께 있으며 실제 요청은 record4다. `b64_data`는 요청의 offset79에서 일치하는 HTTP header 일부75B로, URI·전체 TCP payload·전체 frame 첨부가 아니다. 같은 flow의 Suricata 9010001r3 첨부는 record8 ACK이며 Snort와 동일 packet·동일 timestamp·탐지 지연을 입증하지 않는다.

### Evidence

[EV-SNORT-007 metadata](../../evidence/EV-SNORT-007/metadata.md)는 원본 PCAP SHA, 두 profile·규칙·출력, 부모 guard·정리와 한계를 연결한다. [actual-web-join-02.json](../../evidence/EV-SNORT-007/actual-web-join-02.json)의 SHA-256은 `3fa133a067b2e678027326314b8d3b33e30dbae7a3f438366dcb48ba740c9fb6`다. PCAP 원본은 EV-E2E-005에 유지하며 재생성·보정하지 않았다.

### Issues

- 초기 native job01·02는 READY 이전 **BLOCKED / native0**였다. unbuffered proc 파일 단일 read가 mountinfo의 짧은 prefix만 반환했으며 이를 전체 표로 간주한 reader 결함을 수정했다. 실제 EOF까지 누적 제한 안에서 읽는 수정과 독립 short-read 프로브6개 PASS를 확인했다. `/run` 보호가 실제로 누락됐다는 초기 해석은 채택하지 않는다.
- 로컬 join01은 PCAP snaplen을 잘못 가정해 **BLOCKED**였다. 원본 header의 실제65,535를 확인한 join02가 PASS이며 원본 PCAP·native 출력은 변경하지 않았다.
- 두 사례의 결과는 전체 규칙·엔진 동등성, 분할/재전송/일반 HTTP 및 FP 튜닝 인수를 입증하지 않는다. 실제 SQL 실행·침해나 ATT&CK 기법 달성도 주장하지 않는다.
- [EVE→Manager 원문 UTF-8 FAIL](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md), 승인 `event.original` 인수와 전체 SIEM/E2E/Release BLOCKED는 유지한다. 새 GUI 검증은 수행하지 않았다.

### Changes

선택 Snort 규칙 r3→r4와 이 실행 기록을 반영했다. 실제 실행은 보존 PCAP offline 읽기이며 새 capture·전송은 0건이다. Suricata/Wazuh 생산 구성·서비스·네트워크·VM topology 및 기존 봉인 증거·정식 gate 원장은 변경하지 않았다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d` 유지.

### Gate

Gate: 선택 두 실제 웹 PCAP / Snort URI r4 offline 비교  
Result: PASS  
Gate: 보존된 기존 r3 SQL 탐지  
Result: FAIL  
Gate: 전체 Snort/SIEM/E2E/Release 인수  
Result: BLOCKED

정식 원장의 9개 최소조건 PASS/5개 BLOCKED를 승격하지 않았다. 이 결과만으로 `GATE-SNORT-01` 전체 완료나 `GATE-TUNE-01` PASS를 선언하지 않는다.

### Next Phase

현재 저장소 Lua와 고정 runtime의 정합성을 별도 구성 검증하고, 승인된 미인수 사례·일반 HTTP·분할/재전송 및 FP 비교 범위를 확장한다. 원문 저장 경계의 FAIL은 별도 해결·재검증한다. **IMPLEMENTATION IN PROGRESS**.
