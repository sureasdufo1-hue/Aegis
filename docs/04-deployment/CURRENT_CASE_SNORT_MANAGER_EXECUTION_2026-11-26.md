# 새 실측 경보의 동일 PCAP Snort·Manager 원문 대조

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: 보존된 정상/표식 두 PCAP의 canonical Snort offline 비교와 새 경보1건의 native Manager 원문 대조.
Status: **PASS — 아래 기록한 입력·대조 범위만**.

### Completed

[E2E007](../../evidence/EV-E2E-007/metadata.md)의 `web-sql-20261126-01` 원본을 그대로 사용했다. 새 트래픽 없이 Snort3.12.2.0/libDAQ3.0.27의 기존 기본 구성으로 정상/SQL PCAP을 각각 한 번 읽었다. Manager는 기존 수정 없는 수집기의 bounded 읽기 전용 Docker4명령으로 exact native ID 한 행을 읽었다. 조사 사례·원 시각·원 수신 문맥·BENIGN 판정은 바꾸지 않았다.

### Runtime Values

| 항목 | 실제 결과 |
|---|---|
| Source | `2026-11-26T10:53:43.474708Z`, 원 수신 `10:53:51.570526Z` |
| Same document | `wazuh-alerts-4.x-2026.11.26 / lWJ9F6IBdv-_rbnYfkFy` |
| Manager ID | `1795690423.268366`, native 원행3,430B |
| Normal PCAP | 1,188B/10records, `.20.20:45120 → .30.20:80` |
| SQL PCAP | 1,203B/10records, `.20.20:45130 → .30.20:80` |
| Snort | 고정3.12.2.0/DAQ3.0.27, 기본 `/usr/local/etc/snort/snort.lua`, custom12+builtin647=659 |
| Native 명령 시각 | `2026-11-26T12:16:19.670124Z–12:16:20.573712Z` / KST21:16:19–20 |
| Manager 읽기 시각 | `2026-11-26T12:12:12.777777Z` / KST21:12:12 |
| 최종 Sensor | 기존 Suricata PID48708·ONLINE23/finalized/unarmed·ens38 무L3·원 full guard 유지 |

원 PCAP SHA는 normal `9375615bb451e1f24a4a772cece27fdfe97ab28194207313bacdcde0ab32435f`, SQL `95bda8fb3b74790e58fb78c3e36f02064e8ad68e286d378c0373c3088e9eb2ad`다. 이전11월25일 PCAP이나 새 합성 입력으로 대체하지 않았다.

### Tests

| 대조 | 실측 | 판정 범위 |
|---|---|---|
| Source 무결성 | E2E007 manifest·750개 참조 bytes/SHA 일치, 두 PCAP EOF·IPv4/TCP checksum·Victim forward5프레임 순서/bytes 일치 | 원본 입력 유지 PASS |
| Native 구성·버전 | loader/version/DAQ/`-T`/normal/SQL의6명령 exit0, 기본 경로 override0 | 이번 native 실행 PASS |
| 같은 PCAP 탐지 | normal10/SQL10 records 완전 readback, 정상 전체0/SQL `1:9100010:5`1건·기타/builtin0 | 두 흐름의 기대값 PASS |
| Manager 원문 | LF 정확1개 제외 EVE본문과 full_log UTF8 각1,300B, SHA 동일·Decimal 의미/flow ID 동일 | 새1건의 본문 동일성 PASS |
| 같은 문서 연결 | native Manager wrapper와 기존 보존된 exact 문서의23개 metadata 모두 동일 | 보존 metadata 대조 PASS; 새 Indexer raw 조회 아님 |
| 보호·정리 | canonical3파일·prefix·source/cache/socket/PID 보호, stage YAML 복구 사본, 단일GO·소유 unit not-found/MainPID0, SSH 종료 | 이번 소유 작업의 정리 PASS |

Snort strict verifier 결과 SHA는 `011ecf176d380c5242c217a6c8edd111e041729de017603d084f250b6a5a3dca`다. native exit0만으로 탐지를 판정하지 않고 입력 전체·flow·경보 원문·시각·SID/rev·전체 경보 수를 대조했다. child의 `behavior_result=BLOCKED`는 기존 host verifier 대기 계약 그대로 보존했고, 최종 탐지 PASS의 근거는 이 별도 엄격 대조다. 새 제품 코드 변경이 없어 전체 앱 회귀를 반복하지 않았다.

Snort 경보 시각 `10:53:43.472603Z`는 원 Sensor PCAP record4의 요청 시각과 같다. 해당 원 프레임은224B/payload158B다. Snort `pkt_gen=stream_tcp`, `pkt_len=75`, `b64_data`도75B의 일부 헤더이며 전체 Ethernet 프레임이 아니다. 내부 `pkt_num=5`를 capture ordinal로 바꾸지 않는다. Suricata 첨부는 별개의 record7·`10:53:43.474708Z`·66B ACK/payload0이다. 두 엔진의 동일 흐름 비교이며 동일 패킷·탐지 지연·전체 엔진 동등성을 주장하지 않는다.

Manager source는 `/var/ossec/logs/alerts/alerts.json`의 stable FD로532,230B 범위를 두 번 읽었다. 550개 complete 행 중 exact ID1행만 보존하고 나머지549행은 내보내지 않았다. 대상 offset은488910–492340이며 원행 SHA는 `be2c0f6ae55621420627b290bf4b0c18d8d7d556175b9c21c1a31006cc490a47`다. source inode/head/tail 읽기 경계와 container 전후 identity가 같았으며 서비스·guest 파일 쓰기·새 Indexer 조회·reader 권한 변경0이다.

EVE 원 record는 LF포함1,301B/SHA `89a6a2a66eeecf74aac97d44736d123f7b9b13209be861ec6a0619100f500d76`다. 정확히 마지막 LF1개를 제외한 본문과 Manager full_log의 SHA는 모두 `4025e28895ea6b4751c7fe7517efffea51aff3e197d1ee46b4a5b72065e4a3f2`다. framing과 본문, native wrapper와 원 EVE를 구분해 보존한다. JSON 재직렬화로 원문을 만들지 않았다.

### Evidence

[EV-E2E-008](../../evidence/EV-E2E-008/metadata.md)의 선택 관측·manifest와 [같은 조사 사례의 대조 보충](../07-investigation/WEB_CURRENT_CASE_COMPARISON_2026-11-26.md)을 연결했다. private `runtime/current-snort-case-2026-11-26`에 native6명령의 stdout/stderr·원 alert·source/plan/입력·stage/GO/수집/정리/최종 guard를 보존했다. Manager 원행·본문·명령 원문은 protected `runtime/current-manager-compare-2026-11-26`에 보존한다. 원 payload·credentials·PCAP은 새 공개 자료에 복사하지 않았다.

### Issues

과거 [E2E005 UTF8 FAIL](../../evidence/EV-E2E-005/metadata.md)과 [기존 Snort 실패](SNORT_GENERAL_WEB_EXECUTION_2026-11-25.md)는 원래 범위 그대로다. 새1건의 byte 일치는 모든 flow ID·장기 수집의 동일성 보장이 아니다. 새 native Wazuh GUI·Indexer full_log 전체 비교·ECS event.original 저장/재조회·ATT&CK 정식 매핑·대응/튜닝·전체 SIEM/E2E/Release는 이번에 인수하지 않았다. 이전 봉인 case facts와 원천 admission을 소급 수정하거나 현재 경보로 재승격하지 않았다.

초기 로컬 복제의 literal occurrence assertion 중단은 신규4파일 작성 후·원격 실행 전이었다. 기존 원본과 bytes를 대조한 뒤 나머지를 작성한 이력을 보존했다. cleanup의 소유 unit stop은 exit0, 이어진 reset-failed는 이미 not-loaded여서 exit1이었다. 실제 최종 LoadState=not-found/MainPID0/빈 cgroup과 원 production guard로 정리를 판정하며 이 exit1을 지우지 않았다.

### Changes

신규 private RUN `/var/lib/soc-lab-web-auth/20261126-snort-current-01`·소유 unit만 사용했다. 기존 도구의 source 변경은 새 namespace/PCAP2SHA/ONLINE23/새 parent pin에 한정하고 독립 diff 검토로 보호 조건 유지를 확인했다. 새로운 검증 체계를 만들지 않았다. 보호 자원은 MemoryMax1GiB/Swap0/Tasks64/Runtime180초/CPU120초·capless·PrivateNetwork·생산/canonical RO다. 변경 전 source 문서4개 사본과 stage YAML 사본을 확보했다.

VMware4VM/3zone·주소/NIC/monitor무L3·고정 버전·탐지 규칙·운영 설정/서비스 변경0, 새 트래픽·모델 호출·권한 변경0이다. 소유 unit 정리는 운영 IDS 서비스 변경과 구분한다. 기존8874 미리보기는 재시작하거나 수정하지 않았다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 기존 dirty worktree 보존.

### Gate

Gate: 같은 두 실측 PCAP의 Snort 비교 / 새1건 EVE본문→native Manager full_log.
Result: **PASS — 각각 기록한 입력 범위만**.

정식 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, **9 최소 PASS/5 BLOCKED** 유지. 전체 SIEM/ANALYSIS/TUNE/E2E/PORTFOLIO/Release는 BLOCKED다.

### Next Phase

이 source의 비교 결과는 보존 조사 보충 자료로 사용한다. 전체 원문 저장은 ADR018 결정과 실제 저장·재조회 인수가 필요하며 reader 범위·검토 기한은 별도 명시 검토 없이 확대하지 않는다. 같은 PCAP을 이유 없이 반복 실행하지 않는다.
