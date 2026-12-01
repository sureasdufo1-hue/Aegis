# EV-HOST-018 — 전체 Manager 데이터의 일회용 native 복원

- Evidence ID: EV-HOST-018
- Requirement: AGENTS.md §16–18·27의 원본·비밀 보존과 실측 검증. 전체 queue를 포함한 Manager 보존 자료의 내용·숫자 권한·native 기동 복원 가능성을 확인한다.
- Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), Wazuh `4.14.7` 고정 이미지와 기존 단일 노드·수동 센서 구조. 원본 운영 볼륨을 연결하지 않는 격리된 Linux tmpfs 시험이다.
- Implementation Phase: 운영 검증 1 — cold archive 후 전체 Manager 한정 복원.
- Test / Scenario: 실제 cold04의 Manager 11개 트리→소유한 tmpfs clone→모든 파일 readback→SQLite 5개→native config/start/status→CA/hostname 검증 API 인증·복원 Agent ID→정상 native stop·clone 제거→원래 컨테이너 복귀.
- Timestamp: guest 완료 `2026-11-24T13:00:41.072258Z`; 원래 컨테이너 복귀 포함 host 최종 보고 `13:00:52.321377Z`.
- Component: `Wazuh-Tmpfs-Restore-20261124-02`, 고정 Manager 이미지 `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9`.
- Expected: 원래 자료를 변경하지 않고 11개 트리 전체의 내용·UID/GID/mode/type/link가 일치하며, 복원한 데이터로 native 필수 프로세스와 인증 API가 동작한다.
- Actual: **11/11 트리, 2,184 member records, 일반 파일 payload 11,319,431,530 bytes** readback. 전체 queue를 포함한다. SQLite 5개 `ok`; native config/start/stop exit0; 필수 daemon 10개 running; full TLS API200·비기본 인증과 DB/API ID `000/001/002` 일치. 소유한 clone 제거와 원래 세 컨테이너 복귀 확인.
- Result: **PASS** — 위의 일회용 Manager 데이터·숫자 권한·native/API 복원 범위.
- PCAP / Rule / Incident / ATT&CK: 해당 없음. 이 운영 시험을 탐지·사건·ATT&CK 증거로 사용하지 않는다.
- Git Commit: 이번 작업에서 새 commit을 생성하지 않았다.

공개 값은 [restore-summary.json](restore-summary.json), 출처 fingerprint는 [source-references.json](source-references.json), 전체 파일 기준 manifest는 [artifact-manifest.json](artifact-manifest.json)에 있다. raw archive·설정·client key·credential·토큰을 공개본에 복사하지 않았다. 실제 host 최종 보고서 전체 SHA-256은 `227382c64db5c82ee98733a4b77e14e7a0b614681e0ae48b5e2ffdf9cc650b9d`, 실제 guest 보고서는 `15de5db6859f681ece183ad53c0cd8d872ea1bd3cc72437df1e1d741ed59b35b`다.

## 실제 검증 범위

| 검증 | 실제 결과 |
|---|---|
| cold source | [EV-HOST-016](../EV-HOST-016/metadata.md)의 실제 14개 archive 보고서 `78735f917c4c7a221ed15b02f7f3c521acce5a998fefabdf69568b17a346e6f6`와 11개 Manager tree를 exact join |
| 전체 queue | 1,560 records·일반 payload **11,283,529,033 bytes**의 SHA/size·숫자 UID/GID/mode·type/link readback |
| 나머지 10개 Manager tree | API/configuration·etc·logs·multigroups·integration·active-response·agentless·wodles·Filebeat 설정/registry 내용 readback |
| SQLite | queue의 `000.db`, `001.db`, `002.db`, `global.db`와 API `rbac.db`를 native 기동 전에 read-only integrity_check; 5/5 `ok` |
| native 검사 | `wazuh-analysisd -t` exit0; `wazuh-control start` exit0; JSON error0·필수 daemon 10개 running; 종료 exit0 |
| API | clone loopback의 실제 HTTPS200·CA/hostname 검증·비기본 자격 인증. 복원 DB와 API Agent ID 3개 일치 |
| 등록 키 | 복원 후 native 기동 전후 동일 bytes/hash·UID0/GID999·mode0640·168 bytes. 새 등록·키 발급을 하지 않음 |
| 정리·원본 복귀 | 소유한 clone 제거, 원래 세 컨테이너의 동일 ID/이미지/마운트·재시작 정책과 승인 실행 포트 복귀 |

이미지 `/init`을 실행하지 않고 복원한 데이터에 native Manager를 직접 기동했다. 계정 초기화·RBAC bootstrap을 운영 원본에 수행하지 않았다. network `none`, 게시 포트 없음, root read-only, 운영 volume 0, archive/helper read-only·새 private output만 writable인 실제 mount 계약을 확인했다.

작은 fixture는 임시 file 31 bytes로 UID/GID/mode·hard link·내부 symlink를 먼저 확인했다. 그 입력은 **SYNTHETIC**, 실제 Linux/kernel 실행은 **RUNTIME**이다. 독립 host가 CID·image·label·mount·resource 계약을 확인하고 원자적으로 GO를 발급하기 전에는 전체 자료를 복원하지 않았다. 전체 Manager PASS는 이 작은 fixture가 아니라 별도 11개 실제 tree readback와 native/API 결과에 근거한다.

## 실제 자원 경계

| 항목 | 실제 값 / 한계 |
|---|---|
| member 기반 시작 산식 | 11,325,120,512 bytes + native slack 1GiB + host reserve 8GiB = **20,988,796,928 bytes** |
| kernel 경계 | memory **14GiB**, swap **0**, queue tmpfs **13GiB**를 실제 READY에서 확인 |
| guard 관측 | 156 samples; 최소 host available **13,001,035,776 bytes**, 8GiB 조건 이상 |
| C: guard 관측 최소 free | **38,077,091,840 bytes**, 이번 작업의 절대 29GiB 조건 이상 |
| C: guard 관측 최대 background drift | **2,576,384 bytes**, 이번 작업의 1GiB 상한 이내 |
| Docker VHD guard 관측 증가 | **0 bytes**, 128MiB 상한 이내 |
| I: guard 관측 최소 free | **65,838,338,048 bytes**, 20GiB 조건 이상 |

기준 disk/memory/limits와 min/max/latest 관측은 예외를 올리기 전에 기록했다. 표의 min/high-water는 **guarded interval의 표본값**이며 최종 host 값은 JSON에 별도로 남겼다. 특정 C: 파일/프로세스가 만든 증가로 원인을 귀속하지 않는다. VM 정상 종료로 확보한 공간은 일시적이며 VM 재기동 뒤 계속 유지된다고 가정하지 않는다. 현재 네 승인 VM의 4096MiB 설정을 변경하지 않았다.

## 실패 보존·해석 경계

최초 실제 tmpfs01은 **BLOCKED**로 유지한다. [TRB-012](../../docs/09-troubleshooting/TRB-012-TMPFS-RESTORE-HOST-STORAGE-DRIFT.md)에 따라 당시 C: drift 256MiB guard가 동작했고 세 작은 트리만 완료했다. 그 보고서 SHA `829b491e06d7e9ff6caabc19f2074738f17de780ae00027c912034d95c5e9d0f`와 원본 source를 바꾸지 않았다. 새 R06의 명시적 한정 예산과 실제 관측 아래에서 새 run02가 통과한 결과다. 예산 변경만을 성공의 단일 원인으로 입증하거나 과거 실패를 재분류하지 않는다.

이 시험은 **tmpfs의 일회용 데이터·숫자 권한·Manager native/API 복원**이다. nanosecond mtime·ACL/xattr·inode 동등성·일시 Unix socket 복원, 비활성 vulnerability feed의 실제 처리, Filebeat→Indexer·Dashboard·전체 SIEM 복원은 NOT VERIFIED다. 복원한 Agent 레코드 조회는 살아 있는 endpoint 재연결·새 등록·fresh EVE 전달의 증거가 아니다. API TLS 검증은 별도 1515 native enrollment 검증을 대신하지 않는다.

I:와 C:는 같은 Disk0이므로 독립 물리 디스크 장애 복구는 아니며, 영속 OS/VM 복원·RTO/RPO·이벤트 무손실성도 검증하지 않았다. 구체 운영 예산은 [저장소 지침](../../docs/04-deployment/WAZUH_RECOVERY_STORAGE_GUIDANCE_2026-11-24.md)을 따른다.

## Phase Result

Phase: 운영 검증 1 — 전체 Manager 한정 native tmpfs restore

Status: PASS

### Completed

- 실제 Manager 11개 tree 전체 readback와 숫자 권한·link 검증.
- SQLite 5개·native config/start/필수 상태/stop·인증 API/복원 ID 검증.
- 실제 resource admission·baseline/min/max 기록, owned clone 제거·원래 컨테이너 복귀.

### Runtime Values

11 trees / 2,184 records / 일반 payload 11,319,431,530B. 실제 kernel14GiB/swap0/queue13GiB. 정확한 source·시각·수치는 선별 JSON 참조.

### Tests

실제 source hash/member join, 전체 내용/숫자 metadata readback, SQLite와 native/API 실행 PASS. 작은 fixture·로컬 경계 테스트는 합성 입력으로 별도 구분했다.

### Evidence

[restore-summary.json](restore-summary.json), [source-references.json](source-references.json), [artifact-manifest.json](artifact-manifest.json), private 실제 native stdout/stderr·최종 보고서.

### Issues

full SIEM/영속 재해복구·VM boot·fresh packet/EVE·1515 native 등록·RTO/RPO·무손실성은 이 증거의 범위 밖이며 각각 실제 후속 증거가 필요하다.

### Changes

새 일회용 clone과 결과·공개 선별 증거. 원래 queue/volume·archive와 승인 아키텍처·고정 버전을 유지했다.

### Git

Commit / SHA: NOT CREATED. 이 증거에서 새 commit을 만들지 않았다.

### Gate

전체 Manager 한정 native tmpfs 복원: PASS. GATE-HOST-01 / GATE-E2E-01 / 전체 release: BLOCKED.

### Next Phase

원래 VM의 실제 기동·주소/방화벽/무L3 monitor·패킷 가시성과, 1515 Agent trust·fresh Suricata/EVE/Wazuh 전달을 별도 검증한다.
