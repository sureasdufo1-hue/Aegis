# C2 문자열 방향 수정·두 엔진 대조·Snort 기본 경로 반영

2026-11-29 KST. [DESIGN-ISSUE-016](../02-architecture/DESIGN-ISSUE-016-C2-TCP-DIRECTION.md)의 실제 실행과 [EV-TUNE-003](../../evidence/EV-TUNE-003/metadata.md)의 판정 범위를 기록한다. VMware·세 zone·passive 센서·Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh/모델 pin을 유지한다. 전체 프로젝트는 **IMPLEMENTATION IN PROGRESS**다.

## 입력과 기대 범위

새 네트워크 송신 없이 byte로 만든 **SYNTHETIC PCAP4개**를 사용했다. 각853B/10records, 전체 고유40records다. 연결 시작자별 정상 `/bin/xx`·표식 `/bin/sh`는 길이가 같고 실제 셸·명령을 실행하지 않는다. synthetic MAC·2020 fixture 시각을 실제 VM 관측값이나 캡처 시각으로 표시하지 않는다. 기존 checker와 PCAP reader로 EOF·길이·IPv4/TCP 체크섬·SYN/SYNACK·SEQ/ACK·payload·FIN을 확인하고 SHA를 동결했다.

| 입력 | SYN 발신자 → 수신자 | Victim 문자열 위치 | 내부 시작자의 outbound 지표 기대 |
|---|---|---|---|
| outbound-normal | Victim:45001 → Attacker:8888 | record4, 정상 문자열 | 0 |
| outbound-marker | Victim:45002 → Attacker:8888 | record4, `/bin/sh` | 1 |
| inbound-normal | Attacker:5001 → Victim:8089 | record6, 정상 문자열 | 0 |
| inbound-marker | Attacker:5002 → Victim:8089 | record6, `/bin/sh` 응답 | 0 |

주소는 fixture의 승인 Lab CIDR 값이다. 현재 VM의 연결·자산 신원·악성 행위자를 증명하지 않는다. 처음 manifest의 r2 예측은 실행 전 예측으로 그대로 보존했으며 새 결과에 맞춰 입력·기대값을 바꾸지 않았다.

## 관측된 결함과 수정

기존9030010/r2·9100030/r2는 외부 고포트로 향하는 주소 조건에 `from_server`를 결합해 연결 역할이 반전돼 있었다. 같은 PCAP을 고정 실제 엔진으로 처리해 내부 시작 표식을 놓치고 내부 서버의 반대 방향 응답을 탐지한 사실을 확인한 뒤 두 행만 `to_server`/rev3으로 수정했다. 문구는 `Outbound TCP /bin/sh String Indicator (Execution Unconfirmed)`로 바꿨다. 다른 Suricata6행·Snort13행과 Snort config/defaults는 그대로다.

| 입력 | Suricata r2 → r3 | Snort r2 → r3 | Snort canonical r3 |
|---|---|---|---|
| outbound-normal | 0 → 0 | 0 → 0 | 0 |
| outbound-marker | 0 → 1 | 0 → 1 | 1 |
| inbound-normal | 0 → 0 | 0 → 0 | 0 |
| inbound-marker | 1 → 0 | 1 → 0 | 0 |

위 수는 대상 SID 경보 수다. 이20개 파일 readback에서는 다른 JSON 경보도0이었다. 입력은 고유4개이며 반복 readback을 새 실측 트래픽 수로 합산하지 않는다. 각 Suricata decoder 수10, 각 Snort received=analyzed=10을 확인했다.

Suricata는 임시 YAML·전체 C2 custom source7행만 사용하는 `-T`와 offline `-r --runmode single`이다. Snort 후보는 기존 canonical config·14개 custom/647개 builtin과 명시적인 임시 `ips.include`를 사용했다. `--daq pcap`·고정 DAQ prefix·기존 child-local library 경로를 유지했다. checksum 무시 옵션·live interface·설치·pull은 없다. baseline과 수정 후는 각각12개 명령 모두 exit0이었다. 원 r2의 **목표 동작 FAIL**과 두 초기 실행 준비 FAIL은 보존한다.

## 패킷과 경보 위치

outbound 표식 bytes는 record4에 있지만 Suricata r3 경보의 `pcap_cnt`는8(FIN·payload0B)이었다. r2 inbound 경보의 `pcap_cnt`도9이며 문자열은record6에 있다. Snort는 각각 `pkt_gen=raw`, `pkt_num`4/6을 기록했다. 같은 TCP 흐름의 문자열과 경보 발생/첨부 frame을 구분해야 하며, 경보의 timestamp/frame만 보고 문자열 포함 packet이라고 표시하지 않는다. [선택 native metadata](../../evidence/EV-TUNE-003/native-selected.json)와 [입력 record 관측](../../evidence/EV-TUNE-003/inputs.json)에 원 역할을 남겼다. 이는 범용 Snort packet 번호와 PCAP record 번호의 동등성 인수가 아니다.

## Snort 운영 기본 경로

후보가 통과한 뒤 `/usr/local/etc/snort/rules/9100-local.rules` 한 파일만 교체했다. 원3828B/SHA `5de51d0b79f1c8ff9cada2bff4cd3a91d01ce8c663c496473c482d7622ce683b`는 `/var/lib/soc-lab-ops/c2-snort-20261129-01/backup/9100-local.before.rules`와 host 사전 사본에 보존했다. 복구 파일과 backup/task/parent 디렉터리를 fsync한 후 원자 교체·parent fsync·readback을 수행했다.

현재3837B/SHA `1002abc7449571775d5c9281dec79c8741720c142c0cdbd70953a5cc74e7d076`, root:root0644다. candidate `-T` 후 교체, canonical `-T`와 동일4입력을 **rule override 없이** 확인했다. 이6개 명령도 exit0이고 구성검사는661=14text+647builtin이었다. 실행 시각은 UTC06:37:26.170115–06:37:27.139202다. config4156B·defaults55688B·두 실행 파일·원 Suricata 설정은 동일하다.

**Suricata의 이 C2 custom 파일은 live 반영하지 않았다.** 사전/사후 조회에서 `/etc/suricata/rules/9030-malware-c2.rules`는 부재였으며 이번에는 임시 offline source만 사용했다. 운영 Suricata가 SID9030010/r3을 탐지한다거나 새 C2 EVE→Agent→Manager→Indexer→대시보드가 연결됐다고 판정하지 않는다.

원복은 현재 canonical SHA가 위 새 SHA와 같은지 확인하고, 원 사본5de51…을 검토/구성검사한 뒤 원 root:root0644로 원자 복원하고 같은 고정 Snort 환경의 `-T`를 수행한다. 원복은 **NOT VERIFIED / 미실행**이며 다른 source·config/defaults·Suricata·STATE·서비스는 원복 대상이 아니다. 현재 SHA가 다르면 자동 덮어쓰기하지 않는다.

## 초기 실패·운영 보존

초기 최소 권한 실행은 Snort의 root 전용0700 설치 경로 때문에 `-V` exec에서 거절됐고, 두 번째는 Suricata classification 경로를 읽지 못해 `-T`에서 중단됐다. 둘 다 PCAP 처리0·canonical 변경0·서비스 동일이었다. 경로 권한을 열지 않고 기존 검증 작업과 같은 root offline 문맥을 사용했다. NNP·파일/CPU/FD/core 상한·명령45초·출력 상한은 유지했다. 수정 없는 자동 재시도는 없다.

사전/사후 frozen guard6개 모두 PASS, Sensor ONLINE23/finalized/unarmed·STATE SHA `3dd3e24b5b7c59f24d30c761f564c31d56d13d9d57738425a0ce2247f333491d`·Suricata PID1605/시작 identity·boot은 동일했다. 새 unit·서비스 restart/reload·VM/NIC/IP/NFT 변경0이다. native 자식은 각 종료를 회수했고 SSH 세션은 exit0/close error0으로 종료했다. 원본·실패·임시 산출물은 삭제하지 않았다.

기존 보호 파일11개와24행 journal·웹 종결 보고서 SHA `d7fe221a562e4ae23c0ed3d0cc9c992feec860d321e94594b8ca18b33ae68e2b`도 그대로다. 새 모델 요청·AI 검토·운영 조치·지식 승격은0이다.

## Phase Result

Phase: C2 문자열 방향 결함 수정·두 엔진 offline 대조·Snort canonical 반영.  
Status: **PASS — 고정4합성 입력의 방향 조건과 Snort 한 파일 반영 범위만.**

### Completed

두 SID rev3·중립 문구·다른 rule 행 보존, 실제 baseline/수정 대조, Snort 사본/배포/기본 경로 readback, 플레이북의 실제 SID·증거/조치 경계를 정합화했다.

### Runtime Values

Suricata8.0.6·Snort3.12.2.0/DAQ3.0.27, 각 PCAP853B/10records. 기준 실행 UTC06:31:35.708322–06:31:37.570666, 수정 후06:33:22.403298–06:33:24.283505. fixture의2020시각과 처리/배포 시각은 별개다.

### Tests

영향44 passed·별도9 subtests passed/0.49초, subtest를 별도 test 수로 합산하지 않는다. 기존 auth source 영향4 passed/0.23초도 확인했다. auth 전달 당시의 원12행 prefix는 봉인 snapshot에서 검증하고, 현재 source는 별도 C2 개정1행과 나머지13행 보존을 구분한다. 실제 성공 묶음은12+12+6 명령이고 앞선 준비 FAIL2개를 보존한다. 원본/수정 input SHA·source/권한·packet 수·대상/다른 경보를 각각 대조했다.

### Evidence

[EV-TUNE-003](../../evidence/EV-TUNE-003/metadata.md)의 입력·native 선택 결과·before/after·source/private hash, 실제 guest backup과 host 원 사본·XML/log. [입력 생성기 원본](../../evidence/EV-TUNE-003/source/c2_build_corpus.py)은 실행 당시 private layout을 전제한 증거 snapshot이며 새 운영 실행기가 아니다. 원 EV-SNORT-011 등 과거 증거는 덮어쓰지 않았다.

### Issues

실제 C2·셸 실행·호스트 침해·공식 ATT&CK 행위·전체 rule catalogue/두 엔진 동등성·Suricata live 배포/C2 Wazuh 전송·실제 rollback·전체 Release는 미인수다. 기존 FAIL과 gate를 그대로 유지한다.

### Changes

기존 source·시험·조사 문서와 Snort canonical rule 한 파일만 변경했다.

### Git

Branch: main. Commit/SHA: 이 기록을 포함한 실제 Git 이력 참조. Push 없음.

### Gate

공식 **10 PASS / 4 BLOCKED**, 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 불변이다.

### Next Phase

Suricata 운영 반영과 C2 전송은 별도 남은 작업이다. 기존 수신 경보의15분 상관→조사 접수 연결도 미완료다. 이번 네 합성 결과를 실제 관제 집계나 전체 TUNE/E2E PASS로 올리지 않는다.
