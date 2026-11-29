# 양쪽 PCAP 보존과 무결성 복구 — 한정 실행 결과

2026-11-29 KST. [EV-NET-013](../../evidence/EV-NET-013/metadata.md)은 승인 VMware·패시브 Sensor·고정 버전을 유지한 run03의 네트워크 증거만 기록한다. **이번 양쪽 PCAP·선택 EVE 결속은 한정 PASS이며 이전 두 FAIL과 공식 gate 10 PASS/4 BLOCKED는 유지한다.**

## 이전 실패와 이번 변경

| 실행 | 실제 결과 | 유지할 한계 |
|---|---|---|
| run01 / [EV-INTEL-036](../../evidence/EV-INTEL-036/metadata.md) | Sensor30records, Victim24B/0records로 paired FAIL | `-U` 사용·immediate mode 없음·빠른 종료만 관측했다. 입력 buffer 단독 원인은 미확인이다. |
| run02 | immediate mode와 기록 대기 후 양쪽30records·요청3개를 확보했으나 Victim 발신15개 TCP checksum 오류로 paired FAIL | 원본을 고치거나 parser를 완화하지 않았다. 두 보완의 개별 인과효과는 분리하지 않았다. |
| run03 / 이번 | Victim TX checksum을 소유 캡처 unit 안에서 임시 off/on하고 양쪽 최종 무결성·동일 traffic·원복 확인 | TSO가 자동 종속 변경됐으므로 TX 단독 인과관계나 일반적인 무손실을 확정하지 않는다. |

[tcpdump 공식 설명](https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/tcpdump.1.in)의 `-U`는 출력 buffering을 제어하며, captured와 received-by-filter 통계는 같은 의미가 아니다. [libpcap immediate mode](https://raw.githubusercontent.com/the-tcpdump-group/libpcap/master/pcap_set_immediate_mode.3pcap.in)는 입력 전달 buffering을 별도로 다룬다. run02에서 빈 PCAP 증상이 재현되지 않았다는 사실로 run01의 정확 원인을 확정하지 않았다.

## 실제 절차와 원복

- Sensor/Victim의 실제 tcpdump4.99.4·libpcap1.10.4(TPACKET_V3), `--immediate-mode` 지원을 조회했다. Victim systemd는255.4-1ubuntu8.18이었다.
- 새 transient oneshot에서 ExecStartPre·ExecStopPost·본체를 각각 `/usr/bin/true`로 실행해 exit0·unit not-found/MainPID0을 확인했다. [systemd255 서비스 계약](https://www.freedesktop.org/software/systemd/man/255/systemd.service.html)과 [v255 속성 처리 코드](https://raw.githubusercontent.com/systemd/systemd/v255/src/shared/bus-unit-util.c)는 이 훅과 시작 실패 후 정리를 지원한다. 무해 시험은 모든 실패 상황의 실증 시험을 뜻하지 않는다.
- 기존 pinned SSH/RejectPolicy·숨김 credential 입력을 재사용하고 새 run03·unit·파일만 create-only로 만들었다. Victim ens33의 IP/MAC/ifindex/boot와 전체 feature65개를 사전 결속했다. 원래 TX가 on일 때만 캡처 unit의 Pre에서 `tx off`, StopPost에서 `tx on`을 실행했다. Restart=no·RuntimeMaxSec180·SIGINT·양방향 port80 BPF·기존 자원 제한을 유지했다.
- off 상태에서 `tx-checksumming`, `tx-checksum-ip-generic`, `tcp-segmentation-offload`, `tx-tcp-segmentation`의 네 표시값이 변경됐다. 마지막 항목은 off [requested on]이었다. 별도 TSO/GSO/GRO 변경 명령은0이다. [Linux6.8 종속성 처리](https://raw.githubusercontent.com/torvalds/linux/v6.8/net/core/dev.c)는 checksum 기능이 없을 때 TSO를 제외할 수 있다. 이는 관측한 동반 변화를 설명하는 근거이며 해당 배포 커널의 모든 내부 경로를 추적한 증거는 아니다.
- 두 캡처 준비와 off 상태를 확인한 뒤 `10.77.20.20 → 10.77.30.20:80`, source ports45160/45161/45162에서 정상 HEAD2·무해 SQL 문자열 표식 HEAD1을 총3회만 보냈다. 새 nonce·application retry0·자격정보0·실행 요청0, 송출 구간0.013006초, 응답은 모두 HTTP200/body0이었다.
- live snapshot은1회/0.336556초로 양쪽 요청을 확인하는 종료 대기 조건에만 사용했다. PASS는 종료된 원본 PCAP에서만 판정했다. 두 캡처 종료 뒤와 최종 cleanup 뒤 전체65개 값·전체 feature text가 사전 값과 정확히 같았으며 NIC/boot도 동일했다. 전후 feature text SHA는 `1842bb1f9ec47edd7d82c34dd0f7268d2ef68dca6bf77abeebbde6e81517bfa2`다.

## 최종 원본 대조

| 항목 | Sensor | Victim |
|---|---|---|
| 종료 PCAP | 3531B / 30records | 3531B / 30records |
| SHA-256 | `f4b3e73144d7e5c3502839e433e48d88e1965e045dd48326a73e2d1c9ec183c5` | `35aa903eb2d4316760a684ca8d90c4a13211c298a5c511de9a9894df49a42c8f` |
| 전체 EOF·IPv4/TCP checksum | PASS | PASS |
| 실제 요청 records | 4 / 14 / 24 | 4 / 14 / 24 |
| 각 tuple·요청 SHA | 송출 영수증3개와 일치 | 송출 영수증3개와 일치 |

원본 IPv4 bytes의 멀티셋과 방향별 flow TCP sequence/ACK/flags/payload 순서가 정확히 같았다. **전역 record 순서는 달랐다.** 서로 다른 flow·양방향 비동기 캡처의 전체 index 순서는 독립 사실로 남기며 이번 동일 traffic 요구에 새 hard gate로 추가하지 않았다. 파일 순서·체크섬·packet bytes를 수정하거나 정상화한 PCAP을 만들지 않았다. 서로 다른 VM의 시각 차이를 전송 지연으로 해석하지 않는다.

선택 EVE9000005/r1의74B packet은 양쪽 record21, EVE9010001/r3의66B packet은 양쪽 record28과 원 bytes가 정확히 같다. 후자의 전체 HEAD 요청은 record24이고 첨부 packet28은 ACK/payload0이므로 구분한다. source 시각은 각각08:19:57.446197Z·08:19:57.449095Z다. packet·line SHA는 [선택 요약](../../evidence/EV-NET-013/summary.json)에 보존한다.

기존 reader는 CONNECTED·수신10개 중 이번 tuple의 두 관측을 반환했고 SID/rev/source 시각이 선택 EVE와 같았다. 구 프로세스의 후보1/HIGH는 단일 port SYN3을 정찰 단계로 취급한 기존 분류를 포함하므로 **정찰·상관 품질 PASS로 인수하지 않는다.** 9000005는 SYN 빈도 관측이고 SQL 문자열 표식은 실제 SQL 실행·침해 증거가 아니다. 원천 UNKNOWN/NOT_VERIFIED·accepted=false·침해 UNRESOLVED를 유지하며 해당 분류 수정의 성공은 이 문서 범위 밖이다.

## Phase Result

Phase: run03 양방향 paired PCAP·선택 EVE·전체 feature 원복  
Status: PASS  
범위: 위 단회 네트워크 증거만.

### Completed
- 양쪽30records·실제 요청3개·원본 IPv4 멀티셋/방향별 TCP 순서·EVE2건 결속과 전체 feature 원복.

### Runtime Values
- 기존 ONLINE23·6가드·Sensor runtime cohort10파일·PID1605/start_ticks20751·socket 동일, ens38 무L3·6rule-files/52609/failed0/skipped0 유지. 소유 캡처·무해 시험 unit not-found/MainPID0, 모든 SSH 종료.

### Tests
- 실제 단회 HEAD3·무해 systemd 훅 시험·기존 PCAP parser의 종료 원본 전체 EOF/checksum 및 bytes 대조. 새 unit 시험 suite·모델·Snort 실행0.

### Evidence
- EV-NET-013·최종 handoff·최종 PCAP metadata·전/off/최종 feature·필수 영수증 hash. 원문 PCAP/EVE/HTTP/credential 비공개.

### Issues
- 이전 run01/run02 FAIL 불변. 입력 buffer·TX 단독 인과 확정 없음. 전역 순서 차이 보존. ATT&CK 정찰·상관 품질·SQL 침해·전체 E2E 미인수.

### Changes
- 소유 임시 캡처 unit의 TX off/on과 자동 TSO 종속 변화만 일시 관측·정확 복귀. VMware/주소/방화벽/IDS·SIEM 설정/규칙/모델 변경0, 새 업무 작성0.

### Git
Branch: main  
Commit: 이 문서를 포함한 전달 commit; SHA는 Git 이력 참조. 문서 작성 단계 stage/commit0.

### Gate
Gate: 이번 종료 원본 paired 증거 한정. 공식10 PASS/4 BLOCKED 유지.  
Result: PASS  
범위: 단회 증거. 전체 IMPLEMENTATION IN PROGRESS.

### Next Phase
이 원본을 후속 조사에서 재사용한다. 분류 수정·Snort 비교·업무 종결 결과는 별도 실제 증거로 판단하며 자동 재송출·재시험하지 않는다.
