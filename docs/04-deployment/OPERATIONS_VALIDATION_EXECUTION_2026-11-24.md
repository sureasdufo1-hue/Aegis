# 복구·등록 TLS·재기동 지속성 운영 검증

기준일: 2026-11-24 (Asia/Seoul). **IMPLEMENTATION IN PROGRESS**. 이 문서는 `2026-11-24T13:20:02Z` 최종 정리 관측까지의 중간 실행 기록이다. 개별 증거의 전체 파일 manifest와 과거 실패 기록은 변경하지 않는다.

전체 queue cold archive와 전체 Manager 한정 native 복원을 실측했다. 1515 서버 인증서 적용과 CA·주소 검증, Gateway·Attacker의 정상 guest reboot 후 구성·웹 검증도 통과했다. 현재 Sensor·Victim은 자원 확보를 위한 정상 종료 후 재기동 확인이 막혀 있어, Agent trust 적용과 재부팅 후 패킷·EVE 검증은 인수하지 않았다. 아래의 한정된 PASS를 전체 복구·Wazuh 연동·Release PASS로 확대하지 않는다.

## 적용 기준과 변경 경계

[AGENTS.md](../../AGENTS.md)를 우선하며, 최신 승인 [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)·[ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)가 대체한 부분에 한해 이전 HLD/LLD·구현계획보다 우선한다. 역사 문서의 Hyper-V 작업을 재개하지 않는다. ADR 승인만으로 실제 네트워크·웹 출구·부팅을 PASS로 판정하지 않는다.

| 읽은 기준 파일 | 전체 SHA-256 |
|---|---|
| AGENTS.md | `87110a0dd1eeac8f08ea10b6aa48dd1e506a7cb60646d2acdaa64dae2c0a0118` |
| ADR-013 | `1c48e2bf9c02c585d67ffddba2a8e033f8a87ada053deb7aca8d66f731628149` |
| ADR-014 | `ab244633327149a6341754aa462f168295551542c0c559d93fe0776e71b7c9bc` |

VMware의 기존 네 역할과 세 zone·고정 주소, 단일 gateway 출구, Default Deny, 무L3 passive sensor를 유지한다. Suricata **8.0.6**, Snort **3.12.2.0**, libDAQ **3.0.27**, Wazuh **4.14.7**, ATT&CK **19.2**를 유지한다. 실제 네 VM의 메모리 설정은 각각 **4096MiB**이며 바꾸지 않았다. 추가로 존재하는 과거 SIEM VM은 이 승인 배치에 편입하거나 중지하지 않았다.

## 현재 인수 범위

| 작업 | 결과 | 인수 근거 / 남은 경계 |
|---|---|---|
| 1A. 전체 Wazuh cold archive | PASS | 14 archives·11,329,839,104B, 원래 컨테이너 복귀. [EV-HOST-016](../../evidence/EV-HOST-016/metadata.md) |
| 1B. 선택한 guest 설정 파일 복원 | PASS | 6 archives·111 records, Linux 내용·숫자 metadata·literal link readback. [EV-HOST-017](../../evidence/EV-HOST-017/metadata.md) |
| 1C. 전체 Manager tmpfs native 복원 | PASS | 11 trees·전체 queue·SQLite5·native 필수 상태·인증 API·정리. [EV-HOST-018](../../evidence/EV-HOST-018/metadata.md) |
| 2A. Manager 1515 서버 CA·주소 검증 | PASS | 승인 CA+IP 성공, 잘못된 CA·이름 거부, 모두 enrollment application bytes0. [EV-WAZUH-004](../../evidence/EV-WAZUH-004/metadata.md) |
| 2B. Sensor·Victim Agent trust 적용 | BLOCKED | 두 VM의 정상 종료 이후 실제 재기동·접속 미확인. native TLS case0·실제 Agent 적용0. 준비본·서버 TLS 성공을 Agent 적용으로 세지 않음 |
| 3A. Gateway·Attacker 정상 reboot | PASS | 두 boot ID 변경·구성/package/network 보존·각 실제 HTTPS200/TLS verify0. [EV-NET-012](../../evidence/EV-NET-012/metadata.md) |
| 3B. Sensor·Victim 재기동·새 탐지 경로 | BLOCKED | 두 VM의 변경된 boot ID·보존 구성·새 packet/EVE/동일 SIEM 이벤트는 NOT VERIFIED |
| 전체 Host / E2E / Release | BLOCKED | 독립 재해복구·전체 시나리오 및 아래 후속 인수가 남음 |

이전 [단일 정찰·진단 튜닝 기록](RECON_VALIDATION_EXECUTION_2026-11-24.md)은 당시 실제 사슬의 증거로 보존한다. 현재 정비 후의 재현성이나 새 음성 시험을 그 기록으로 대신하지 않는다.

## Phase Result

Phase: 운영 검증 1 — 저장소·복구 사본·선택 파일 및 전체 Manager 복원

Status: PASS

### Completed

- 원래 Wazuh 세 컨테이너의 일관된 정지 구간에서 14개 tree의 archive를 I:에 직접 기록하고 전체 SHA·member manifest를 검증했다. 전체 queue archive를 포함한다.
- 별도 일회용 Linux sandbox에서 실제 guest 설정 archive 6개를 복원하고 111개 record를 대조했다.
- 별도 일회용 tmpfs sandbox에서 Manager persistent tree 11개 전체를 복원하고 모든 파일 readback, SQLite5 integrity, native 검사·기동·필수 상태·종료 및 인증 API를 확인했다.
- 각 시험의 소유한 clone을 정리하고 원래 세 컨테이너의 동일 ID·이미지·mount·재시작 정책·승인 실행 포트로 복귀했다. 원래 volume·과거 archive·실패 기록은 유지했다.

### Runtime Values

| 항목 | 실제 값 |
|---|---|
| 전체 cold archive | 14개 / 11,329,839,104 bytes / 3,725 member records |
| queue archive | 11,284,705,792 bytes / 1,560 records / 일반 payload 11,283,529,033 bytes |
| guest 설정 파일 복원 | 6 archives / 100 regular files + 11 literal symlinks |
| 전체 Manager 복원 | 11 trees / 2,184 records / 일반 payload 11,319,431,530 bytes |
| Manager native 복원 | SQLite5 `ok`; config/start/stop exit0; JSON error0·필수 daemon10 running; 인증 API HTTPS200·복원 ID000/001/002 일치 |
| tmpfs 경계 | 실제 kernel memory14GiB / swap0 / queue tmpfs13GiB; network none·게시 포트 없음·운영 volume 없음 |
| guard 관측 | 156 samples; 최소 host available13,001,035,776B; C: 최대 drift2,576,384B; VHD 증가0B |

선택 파일 시험의 mtime 검증과 전체 Manager 시험의 metadata 범위를 구분한다. 전체 Manager 복원에서 nanosecond mtime·ACL/xattr·inode 동등성을 검증했다고 주장하지 않는다. 필수 daemon의 실제 JSON 상태를 확인했으며, 선택 비활성 daemon 때문에 exit1인 status CLI를 exit0으로 바꾸어 보고하지 않는다.

### Tests

실제 source hash/member join·전체 payload readback·숫자 UID/GID/mode·type/link·SQLite·native/API 결과로 인수했다. 작은 metadata fixture 입력과 로컬 boundary fixture는 SYNTHETIC이며 전체 실측 자료 복원을 대신하지 않는다. API의 복원 Agent 레코드 조회는 살아 있는 endpoint 재연결이나 새 등록의 증거가 아니다.

### Evidence

[EV-HOST-016](../../evidence/EV-HOST-016/metadata.md), [EV-HOST-017](../../evidence/EV-HOST-017/metadata.md), [EV-HOST-018](../../evidence/EV-HOST-018/metadata.md)의 공개 summary·전체 파일 manifest와 private 실제 source를 연결했다.

| 실제 최종 source | 전체 SHA-256 |
|---|---|
| cold04 `result.json` | `78735f917c4c7a221ed15b02f7f3c521acce5a998fefabdf69568b17a346e6f6` |
| config restore02 `result.json` | `ed0f799d7cb3ae5cb47965da5f2d15dff46eb44898261e44f4925de6124204fb` |
| Manager tmpfs02 `result.json` | `227382c64db5c82ee98733a4b77e14e7a0b614681e0ae48b5e2ffdf9cc650b9d` |

### Issues

- **C:와 I:는 같은 물리 Disk0**이다. 별도 partition에 사본을 확보한 것이며 독립 디스크 장애 복구는 아니다.
- 첫 tmpfs01의 실제 BLOCKED를 보존했다. C: free drift256MiB guard에 걸렸고 RAM 부족 판정은 아니었다. 세 작은 tree만 완료했으며 queue/native 검증으로 세지 않았다. [TRB-012](../09-troubleshooting/TRB-012-TMPFS-RESTORE-HOST-STORAGE-DRIFT.md)의 관측 한계를 유지한다.
- 새 run02는 명시한 한정 예산 아래에서 실제 통과했다. 예산 수정만을 성공의 유일한 원인으로 확정하지 않는다.
- 전체 SIEM·Indexer/Dashboard application 복원, 영속 OS/VM·독립 재해복구·RTO/RPO·이벤트 무손실성은 NOT VERIFIED다. tmpfs 결과는 삭제된 일회용 기능 복원 시험이며 영속 운영 복구 환경을 만든 것이 아니다.

### Changes

I:의 새 private archive와 선별 공개 증거, 새 소유 sandbox만 사용했다. 자원 확보를 위한 Sensor·Victim의 정상 종료와 원래 컨테이너의 한정된 정지/복귀를 수행했다. VM disk·원래 volume·과거 backup을 삭제·prune·compact하지 않았다.

### Git

Branch: `main`

Commit: 이번 운영 검증에서 새 commit을 생성하지 않았다.

SHA: 작업 기준 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이 SHA에 이번 미커밋 결과가 포함되었다고 주장하지 않는다.

### Gate

Gate: 위 1A/1B/1C 한정 복구 검증

Result: PASS

GATE-HOST-01 / GATE-E2E-01 / 전체 Release: BLOCKED.

### Next Phase

1515의 서버 측 변경을 실제 Agent 설정·native trust 동작과 연결하고, 정상 재기동 후의 주소·방화벽·monitor·packet/EVE 경로를 별도로 인수한다.

## Phase Result

Phase: 운영 검증 2 — 1515 서버 CA와 Agent 검증

Status: BLOCKED

### Completed

- 실제 full cold backup PASS를 선행 조건으로 Manager의 기존 1515 certificate/key 파일만 in-place 교체했다. 두 target의 inode·UID/GID·mode0644/0600을 유지했다.
- 실제 cryptographic pair·승인 CA·IP SAN·serverAuth 확인, native `wazuh-authd -t` parser 검사와 한 번의 owned restart exit0 이후 필수 daemon10 running을 확인했다.
- 호스트에서 실제 1515 TLS를 검증했다. 승인 CA와 IP `10.77.10.10` 조합 성공, 잘못된 CA(code20)와 잘못된 이름(code62) 거부를 확인했다. 세 경우 모두 enrollment application bytes를 보내지 않았다.

### Runtime Values

실제 TLS1.2 / ECDHE-RSA-AES256-GCM-SHA384. 서버 leaf DER SHA-256 `b6d9ae15587bf7ff319664ed050d8b7e4a7879693337739c3ebbb61fb22f5c75`.

등록 key bytes·UID0/GID999·mode0640은 유지했고, 완료된 owned restart 이후의 inode 교체만 별도 기록했다. Manager config·포트·등록 key에 대한 쓰기는0건이다.

### Tests

서버 측 certificate 적용과 실제 CA/IP TLS 양성·음성 시험: PASS. `authd -t`는 parser-only다. 일반 TLS 클라이언트의 성공을 Wazuh Agent native 인증이나 등록 성공으로 해석하지 않는다. 별도 일회용 native Agent fixture는 첫 시도의 private tmpfs noexec를 관측했고, 새 시도에서 native4.14.7 실행 후 양성 TLS 요청 전에 종료됐다. 완료된 native CA/identity case는0개로 **BLOCKED**다. 조기 종료 native 원문이 보존되지 않아 정확한 시작 실패 원인은 UNRESOLVED이며 인증서 거부로 단정하지 않는다. 실제 Agent 적용0건도 별도 최종 증거가 필요하다.

### Evidence

Private 실제 source: `runtime/ops-validation-2026-11-24/manager-ca-apply-20261124-01/report.json`, 전체 SHA-256 `cd469f5a11456ff7ac5d58c190d85ccf8a7374fd6fb42292dbf06d98e4a99ef7`. 내부 실제 guest 보고서 SHA-256 `5a5e7a2d353566262c440e962960b3685d35b5989a791b05ac111e74ea95262d`.

공개 [EV-WAZUH-004](../../evidence/EV-WAZUH-004/metadata.md)는 서버 TLS·보호된 key·한정 health와 실패 기록을 연결한 **중간 증거**다. native·실제 Agent가 미인수이므로 전체 단계와 final seal은 BLOCKED로 남겼다. private key·credential·registered key·token의 원문을 이 문서에 복사하지 않았다.

### Issues

Blocker: 정상 종료한 Sensor·Victim의 실제 재기동·접속을 아직 확인하지 못했다.

Verified Cause: 기존 관리자 VMware 창과 일반 자동화 권한의 경계에서 Sensor CLI 기동이 file-in-use로 실패했다. 정상 `vmware.exe -x` 요청과 기존 tab을 지정한 `-t -x` 후속 시도도 이 중간 보고서 시점에 실제 기동을 입증하지 못했다. 파일 잠금의 근본 원인은 확정하지 않았다.

Required Action: 기존 VMware에서 두 VM을 정상 기동하고 실제 running 목록·SSH·변경된 boot ID를 확인한 다음, 원래 구성·등록 key를 보존한 Agent trust 적용을 계속한다. lock 삭제·강제 VM reset·기존 VMware GUI/VMX 프로세스 종료로 우회하지 않는다.

Affected Gate: 실제 Agent 1515 trust / 재기동 후 Wazuh 연결. 새 실제 등록은 NOT VERIFIED이며 이번 작업에서 등록을 강행하지 않는다.

### Changes

서버 certificate/key target에 한정된 교체와 native owned restart. 원래 key·설정·권한·포트·방화벽 정책을 유지했다. 사용 중인 기존 Agent identity를 새 등록으로 교체하지 않았다.

### Git

Branch: `main`. Commit / SHA: 새 commit NOT CREATED; 작업 기준 HEAD는 운영 검증1과 같다.

### Gate

Gate: Manager 1515 서버 CA/IP TLS

Result: PASS

Gate: 실제 Sensor·Victim Agent trust / 전체 운영 검증2

Result: BLOCKED

### Next Phase

VM 실제 기동 후 고정된 native Agent 버전·설정·CA 경로·기존 identity와 보호한 key bytes를 확인한다. 정상 CA 검증과 음성 검증을 분리하고, 1514 재연결·1515 등록을 혼동하지 않는다.

## Phase Result

Phase: 운영 검증 3 — 정상 재기동 지속성·새 packet/EVE/SIEM 재현성

Status: BLOCKED

### Completed

임계 guest 설정·network supplement의 private I: 사본과 선택 파일 Linux 복원 시험을 확보했다. Gateway·Attacker를 정상 guest reboot한 뒤 실제 boot ID 변경·구성/package/holds/static service/network 비교를 인수했다. Gateway의 추가 network supplement 비교8항목과 제한된 service identity 측정값 갱신 후 full frozen guard도 통과했다. 두 VM에서 각각 새 source-bound HTTPS 요청의 HTTP200·TLS verify0을 측정했다. Sensor·Victim의 정상 종료 후 재기동은 아직 인수하지 않았다.

### Runtime Values

| 항목 | 재기동 후 실제 값 |
|---|---|
| Gateway boot ID | `30400a86-364a-41ab-b782-9a994e8c2127` — 이전 `56e7f5a9-26b1-47e3-ad24-e017df672673`와 다름 |
| Attacker boot ID | `5b3755aa-a613-4445-8419-ca691e3736d2` — 이전 `683cadca-000f-4c18-910d-a960c547daff`와 다름 |
| 두 VM 구성 비교 | file/network/static service drift0; package inventory·holds·선택 버전 일치, package audit 비어 있음 |
| Gateway 추가 network | persistent supplement·선택 sysctl·generated 설정 비교8/8 PASS |
| Gateway controller | 허용된 service identity field8개 범위 중 실제 변경5개만 갱신; full frozen guard PASS, 정책·package 변경0 |
| 재기동 후 HTTPS | Gateway 실제 NAT source와 Attacker10.77.20.20 각각 HTTP200 / TLS verify0 |
| Sensor·Victim | post-boot ID·주소·무L3 monitor·Agent 상태 NOT VERIFIED |

과거 PID·boot ID를 새 값으로 재사용하지 않는다. Gateway의 측정값 갱신은 새 PID/start 값에 한정하며 방화벽·route·구성 drift를 허용하는 예외가 아니다.

### Tests

Gateway·Attacker의 실제 boot·구성 비교와 두 HTTPS 양성: PASS. 그 결과는 재부팅 직후의 모든 패킷 경계·센서·Wazuh 재현성을 보증하지 않는다.

남은 필수 순서: Sensor·Victim 실제 boot ID 변경 → 원래 구성/package pin·persistent network/방화벽 비교 → 주소·route·Default Deny·무L3 monitor → 정비 후 실제 packet visibility → 제한된 새 정상/음성·양성 → EVE → 같은 Manager/Indexer/Dashboard 이벤트.

현재 새 live SYN 음성, 새 양성·진단, 정비 후 PCAP/SHA·EVE/SIEM join은 NOT VERIFIED다. 과거의 native Snort0/1/3 및 tuning 결과를 새로운 실측 수량으로 보고하지 않는다.

### Evidence

선행 사본·복원은 EV-HOST-016/017/018. 두 guest의 한정 재기동·구성·HTTPS는 [EV-NET-012](../../evidence/EV-NET-012/metadata.md)로 연결했다. 정비 이전 탐지 증거는 [EV-E2E-003](../../evidence/EV-E2E-003/metadata.md)과 [실행 기록](RECON_VALIDATION_EXECUTION_2026-11-24.md)이다. 다음 실제 private 보고서는 `runtime/ops-validation-2026-11-24/root-20261124-01/`에 보존했다. 재기동 후 packet/EVE 증거는 아직 없다.

| 실제 보고서 | 전체 SHA-256 |
|---|---|
| attacker-reboot-comparison-01.json | `66bbab6e95c53faee63d80957d37af59e6188a1c75b844ef988d22869c4ad14f` |
| gateway-reboot-comparison-01.json | `001257bd0295d53851e67a1ec81173b060759ad00bf849e7804c605ad1d6a891` |
| gateway-network-reboot-comparison-01.json | `57571e62ba9aaac97f0c717457208a8133b09116404e61abaa5c374bfed082c2` |
| gateway-web-reboot-refresh-01.json | `ff0fd3a56352993a1f19659a928afd0bef5d28bf6864de7a4327565af133bfdd` |
| attacker-online-https-after-reboot-01.json | `177d54485e0a48e5bba54b726bb6f6ebdbba754ffb36482c90afa3bcfad7c8f4` |
| gateway-online-https-after-reboot-01.json | `f0bc701f804bab6858e98c67da593c73d70ee38fe7b1a48048735374894d5815` |

### Issues

Blocker: Sensor·Victim의 실제 VM 재기동 확인과 그 뒤의 의존 순서 시험이 남았다.

Verified Cause: 위 VMware 기동 실패와 미완료 측정. 승인 아키텍처·방화벽을 변경해 해결하지 않는다.

Required Action: 정상 VM 기동/guest reboot의 실제 완료를 확인한 뒤 fresh read-only baseline부터 수행한다.

Affected Gate: 재기동 지속성 / 정비 후 NET·MIRROR·EVE·Wazuh 경로. 이전 성공의 증거는 보존하지만 새 정비 후 인수는 BLOCKED다.

### Changes

Gateway·Attacker의 정상 guest reboot와 Gateway controller의 제한된 identity 측정값 갱신을 수행했다. 추가 구성·방화벽·VM hardware 변경은 없다. 정확히 소유한 빈 CLI launcher 두 개만 identity·자식/창 부재·실행 VM 목록 불변을 확인한 뒤 정리했다. 기존 관리자 VMware GUI·VMX 프로세스를 종료하지 않았다. launcher 종료가 대기 요청 취소를 입증한다고 주장하지 않는다. 재기동 뒤 새로 개설한 소유 관리 터널은 종료하고 해당 PID 부재·로컬 listener3개 부재를 확인했다.

### Git

Branch: `main`. Commit / SHA: 새 commit NOT CREATED; 작업 기준 HEAD는 운영 검증1과 같다.

### Gate

Gate: Gateway·Attacker의 위 한정된 재기동·구성·HTTPS 검증

Result: PASS

Gate: Sensor·Victim 포함 정비 후 재기동 지속성·새 탐지 경로

Result: BLOCKED

### Next Phase

남은 운영 검증을 마친 뒤 다음 HTTP 정상/무해한 marker 사례로 범위를 늘린다. AI·허니팟·Gingerbread는 현재 필수 P0/P1 인수 이후의 후속 계획이며 이번 실행에서 추가하지 않았다.

## 최종 관측과 정리

`2026-11-24T13:19:59.645582Z`에 원래 Wazuh 세 컨테이너의 running·동일 ID/이미지·volume·승인 포트를 재확인했다. 선택한 네 VM의 hardware는 이전과 같고 각각4096MiB·2vCPU다. VMware 실제 running 목록은 Gateway·Attacker·과거 별도 SIEM의3대이며 **Sensor·Victim은 계속 OFF**다. 기본 `vmrun start` 실패 대상은 Sensor 한 대다. 첫 실패에서 중단했으므로 Victim도 같은 CLI로 거부됐다고 주장하지 않는다.

| 최종 host 관측 | 실제 값 |
|---|---|
| C: free | 38,041,636,864 bytes |
| I: free | 65,838,292,992 bytes |
| Docker VHD apparent / allocated | 각각133,753,208,832 bytes |
| host available RAM | 22,690,131,968 bytes |

이는 두 VM이 꺼진 정비 상태의 한 시점이다. 일상 부하·모든 VM 기동 후 용량 보장으로 쓰지 않는다. 실제 source `runtime/ops-validation-2026-11-24/root-20261124-01/final-host-stack-state-01.json`의 전체 SHA-256은 `e4cbfd91831bfac02dbb4b26c3e9195a2833d573d7e50b30ace0f069c2530e10`이다.

`13:20:02.7483307Z`에는 새 소유 SSH tunnel 프로세스가 종료됐고 로컬 listener3개가0개임을 확인했다. 이전 tunnel은 Gateway 정상 reboot 때 종료됐다. 실제 source `tunnel-final-close-after-01.json`의 전체 SHA-256은 `20a253200bb026ad7141be5242facd753b1d421513b157aa39fa870673b53526`이다. 관련 없는 프로세스 종료는0건이다. 정리 PASS를 Sensor·Victim 기동이나 새 탐지 검증 PASS로 확대하지 않는다.

## 저장소 운영 후속 조치

[저장소 지침](WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)의 I: 직접 archive·가용량 사전 측정·원본 보존 원칙을 유지한다. 전체 Manager run02의 실제 결과는 새 [EV-HOST-018](../../evidence/EV-HOST-018/metadata.md)로 추가 연결하며, 최초 실패 문서를 성공으로 덮어쓰지 않는다.

- 현재 I: 사본은 same-Disk0 한계가 있다. 독립 디스크/별도 장치 사본과 그 실제 복원 시험을 후속 복구 범위로 정한다. 해당 사본이 이미 존재한다고 주장하지 않는다.
- 큰 payload를 C:에 임시 복사하지 않는다. 현재 backup 규모만으로 고정 retention이나 미래 증가율을 보장하지 않으며, 새 작업마다 실제 C:/I:/VHD·host/WSL 자원을 측정한다.
- tmpfs run02의 한정 예산은 C: free29GiB 이상·작업 중 drift1GiB 이하·VHD growth128MiB 이하·I:20GiB reserve·host RAM8GiB reserve와 실제 전체 payload 산식이다. 과거256MiB 실패를 재분류하거나 프로젝트 공통 최소값을 낮춘 것이 아니다.
- VM 정상 종료로 얻은 여유는 일시적이다. 모두 재기동한 상태의 자원·archive 증가율과 운용 예산을 새로 확인해야 한다. 원래 VMDK/volume·과거 실패 partial을 삭제하거나 Docker prune/compaction을 실행하지 않았다.
