# Snort 일반 구성·웹 추가 사례 실행 — 2026-11-25

## Phase Result

Phase: Phase 14 — 일반 Snort 구성의 native 검사와 동결 웹 27개 flow의 offline 비교  
Status: PASS

Scope: [EV-SNORT-008](../../evidence/EV-SNORT-008/metadata.md)의 최종 구성 검사·27개 flow·원문 대조·운영 보호/소유 unit 정리 범위다. 이전 실패는 보존한다. 전체 Snort·SIEM·E2E·Release 인수는 **BLOCKED**, 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

### Completed

기존 일반 구성의 실패를 실제 `-T`로 확인한 뒤 defaults/IPS 변수·classification/reference·wizard/binder·FTP 의존성과 JSON 필드를 교정했다. HTTP/HTTP2/DNS/SSL/SSH/FTP inspector, builtin 규칙 활성화, ICMP event_filter, 승인 주소와 `detect_raw_tcp=false`를 유지했다. 성능 통계는 전체 module 수집을 유지하면서 출력만 console로 바꿨다.

같은 일반 구성에서 기존 규칙의 동작을 먼저 측정하고, 기대값을 동결한 뒤 수정 후보를 비교했다. 실제 보존 웹 2개와 합성 25개를 구분하며 새 live traffic·공격·캡처는 실행하지 않았다. 최종 native 성공과 엄격한 flow별 검증 뒤 같은 후보 bytes를 [일반 구성](../../snort/config/snort.lua)·[규칙](../../snort/rules/9100-local.rules)에 반영했다.

### Runtime Values

VMware Workstation·세 zone·무L3 passive sensor·Primary Suricata 8.0.6 구조와 Snort 3.12.2.0/libDAQ 3.0.27 offline 역할을 유지했다. Wazuh 4.14.7 및 ATT&CK 19.2 고정은 변경하지 않았으며 이번 작업의 새 SIEM/ATT&CK 검증을 의미하지 않는다.

최종 native 실행은 2026-11-25 03:43:38–03:43:40 UTC였다. loader/version/DAQ/`-T`/PCAP readback 4개, 총 8명령이 exit0이다. [최종 `-T` 원문](../../evidence/EV-SNORT-008/final/native-T.stdout)은 **659 = custom text 12 + builtin 647**을 보고한다. 전체를 12규칙으로 줄여 보고하지 않는다.

최종 readback은 normal 10 + SQL 10 + 기존 합성 170 + 경계 합성 88 = **4입력·278record**다. 실제 PCAP 2개에는 원 traffic의 시각을 적용하며 이번 처리 시각으로 바꾸지 않는다. baseline/후보의 같은 입력 반복 읽기를 새로운 고유 traffic으로 합산하지 않는다.

MemoryMax 1GiB·SwapMax0·TasksMax64·RuntimeMax180초·CPU120초·파일/합계 출력 한도8MiB, capless·PrivateNetwork·생산 경로 RO/RUN 전용 쓰기를 적용했다. 부모의 source/cache/socket/PID/exe·Snort 설치본·web 상태 전후 full guard와 최종 소유 unit `not-found`/MainPID0을 확인했다. 생산 Suricata 서비스 변경과 관리·VM·네트워크 구성 변경은 수행하지 않았다.

### Tests

| 범위 | 실제 결과 | 판정 |
|---|---|---|
| 최초 일반 구성 probe | native `-T` 오류22, exit 비정상; PCAP read0 | FAIL |
| 최초 일반 후보·파일 통계 출력 | `-T` 657=10text+647builtin, 정상10record 읽기 뒤 CSV mode0666으로 `OUTPUT_FILE_BOUND`; 이후 PCAP 미실행 | BLOCKED |
| console 구성 + 기존 규칙 baseline | [구성 검사](../../evidence/EV-SNORT-008/baseline/native-T.stdout) 성공; 27flow 중20 PASS/7 FAIL, 선택 경보6/기대11 | FAIL |
| console 구성 + 수정 규칙 최종 | native8명령 exit0, 659규칙·278record; 27flow 모두 충족, 선택11/기대11·기타0 | PASS |
| 저장소 source guard | 13개 test PASS와 별도9개 subtest; 같은 검사 source 해시 유지 | PASS |

13 test와9 subtest를 독립22 test로 합산하지 않는다. 원문/bytes/flow/source 시각 검증의 결과는 [최종 검증 JSON](../../evidence/EV-SNORT-008/validation-04-candidate-r03.json)에 있다. native 명령 성공만으로 탐지 성공을 판정하지 않았다.

| 입력 출처 | flow | 선택 경보 | 최종 결과 |
|---|---:|---:|---|
| 역사 실측 normal/SQL | 2 | 정상0 / SQL1 | PASS |
| SYNTHETIC 기존17 + 경계8 | 25 | 기대10 / 실제10 | PASS |
| 합계 | 27 | 기대11 / 실제11 | PASS |

[기존 규칙 검증](../../evidence/EV-SNORT-008/validation-03-current-rules-r03.json)은 SQL5(정상 c11의 오탐1 포함), body JNDI1, XSS0/LFI0으로 총6경보다. 최종 결과는 SQL4/XSS2/LFI2/JNDI3이며 기존 SQL 양성4는 유지되고 c11은1→0이다. 이 고정 사례의 개선을 일반 FP 비율·전체 엔진 동등성으로 확대하지 않는다.

### Evidence

[EV-SNORT-008 metadata](../../evidence/EV-SNORT-008/metadata.md)는 동결 입력·각 실행의 원문·부모 guard·정리·저장소 반영을 연결한다. 선택 경보 원문은 [normal](../../evidence/EV-SNORT-008/final/pcap-normal-alert.ndjson), [SQL](../../evidence/EV-SNORT-008/final/pcap-sql-alert.ndjson), [기존 합성](../../evidence/EV-SNORT-008/final/pcap-synthetic-alert.ndjson), [경계 합성](../../evidence/EV-SNORT-008/final/pcap-boundary-alert.ndjson)에 보존한다. 정상 파일의0B도 관측값이다.

| 검증 artifact | SHA-256 |
|---|---|
| baseline `validation-03-current-rules-r03.json` | `8a6f9a4e986cf7f984c45c85be4cd2c62433d4af7dd7a1a37c6f92ce4d498d15` |
| 최종 `validation-04-candidate-r03.json` | `6e81563d78e99fa72767023adc0390cf441224e24c6dcedad72570f3c7e2f9bc` |

원본 alert의 packet epoch와 소수부를 같은 flow 시간 창과 대조했다. `pkt_num`을 PCAP ordinal로 치환하지 않으며 `b64_data`를 탐지 URI·전체 요청·원본 frame으로 간주하지 않는다. 같은 packet·같은 timestamp·엔진 간 탐지 지연은 주장하지 않는다.

### Issues

최초 일반 구성 오류22, CSV 출력 경계 BLOCKED와 기존 규칙20/27 FAIL을 후속 성공으로 덮어쓰지 않는다. CSV 파일의 보호 기준을 완화하지 않고 console 출력으로 고쳤다. Windows path/fd `ctime` 차이 때문에 처음 로컬 검증이 막힌 이력도 보존했다. 최종 verifier는 두 API 각각의 전후 안정성과 실제 공통 identity·같은 fd 해시를 확인하며, 서로 다른 `ctime` 표현을 같다고 만들지 않는다.

일반 구성의 **동일 bytes**를 검증했지만 `--lua`는 로드 후 `RULE_PATH`/`ips.include`/IPS path 변수만 private RUN으로 바꿨다. 기본 `/usr/local/etc/snort/rules` 설치 경로를 실제 배포·검증한 결과는 아니다. HTTP 외 모든 inspector의 기능 시험, TLS 해독, 모든 프로토콜/포트·인코딩·분할/재전송·장기 성능 및 전체 catalogue는 미인수다. 합성 fixture 성공을 실제 공격·침해 성공으로 해석하지 않는다.

기존 EVE→Manager 원문 UTF-8 동일성 **FAIL**과 [시간 권위 충돌](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)은 그대로다. 이번 offline 결과로 SIEM/E2E·전체 tuning·Release를 PASS로 올리지 않는다.

### Changes

- 일반 구성: pinned defaults·명시적 IPS 변수/분류/참조·일반 binder/wizard·`ftp_data` 의존성을 추가하고 logger의 미지원 `type`을 제거, source epoch `seconds`를 추가했다. 통계의 전체 module 수집은 유지하며 `output='console'`로 한정했다.
- SQL 9100010r5: 기존 URI/content 두 조건에 Suricata9010001r3와 같은 경계 PCRE를 추가했다. 정상 `UNIONIZED+SELECT` c11 제거는 명시적 정책 튜닝이다.
- XSS9100011r3/LFI9100012r3: full HTTP 헤더·TCP6·기존 pattern을 유지하며 URI buffer를 명시했다.
- JNDI: 원 논리 family의 header/URI/body 요구를 유지하면서9100013r3=`http_header`,9100014r1=`http_uri`,9100015r1=`http_client_body`로 분리했다. 새 SID 중복 확인 뒤 세 wire ID를 별도 집계했다. 이를 같은 SID의 OR 또는 의미상 완전 동등성으로 표현하지 않는다.
- 그 밖의6규칙 bytes, ICMP filter와 승인 구조·주소·고정 버전을 유지했다. 검증 전 preimage와 별도 후보를 보존했다.

| 반영된 source | 길이 | SHA-256 |
|---|---:|---|
| `snort/config/snort.lua` | 3,975B | `fe462391de116b99f74bc7a9426e1cef4a2113d56e19228602bba1880a95cbd8` |
| `snort/rules/9100-local.rules` | 3,140B | `d2eaee5d106c75cf78a47385104bb8404a9e22ea500971b1ae50cc6df1eb2117` |

### Git

Branch: `main`  
Commit: 기존 HEAD; 이 문서 작성 작업의 새 commit 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

현재 source 반영과 Git commit을 구분한다. 위 SHA가 새 규칙/config를 포함하는 commit이라는 뜻은 아니다.

### Gate

Gate: `GATE-SNORT-01`  
Result: PASS — [정식 원장](../05-testing/MASTER_GATE_STATUS_2026-11-25.md)의 기존 최소 수락 범위에 한정한 상태를 유지한다. 이번 일반 구성·27개 웹 flow의 추가 한정 결과도 PASS이며 원장을 변경하지 않았다. 전체 offline catalogue·필수 후속 검증의 인수는 BLOCKED다.

Gate: `GATE-TUNE-01` / `GATE-SIEM-01` / `GATE-E2E-01` / 전체 Release  
Result: BLOCKED — c11 한정 개선은 검증했지만 전체 필수 gate와 최종 릴리스 조건을 대체하지 않는다.

### Next Phase

기본 운영 경로 설치 여부와 아직 시험하지 않은 프로토콜/사례를 분리해 검증하고, 실제 GUI·조사·판정·원문 저장/시간 권위와 tuning 재시험을 이어간다. 새 작업 전에는 자원·source·운영 full guard를 다시 관측하며 미인수 gate를 건너뛰지 않는다.
