# EV-HOST-016 — Wazuh 전체 큐를 포함한 정지 상태 보존

- Evidence ID: EV-HOST-016
- Requirement: AGENTS.md §16–18·21·27의 원본/비밀 보존, 변경 전 복구 자료, 실측 증거. 구현계획의 Backup & Recovery 범위 중 현재 승인 Wazuh 단일 노드의 데이터 보존 단위다.
- Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), 승인 VMware 네 역할·수동 센서·고정 주소·Wazuh `4.14.7` 및 기존 Docker 단일 노드 구성.
- Implementation Phase: 후속 운영 검증 1 — 저장소 확인·Wazuh 복구 자료 확보.
- Test / Scenario: 정확한 기존 컨테이너/이미지/14개 볼륨 대응, 승인 주소의 포트 설정, 소유한 정상 종료, I: 직접 binary TAR, stream/disk SHA-256, 전체 TAR EOF, 모든 일반 파일 내용 해시와 UID/GID/mode/link metadata, 원래 컨테이너 복귀.
- Timestamp: cold point `2026-11-24T12:05:30.591268Z`; 보존 검증 완료 `12:20:58.456010Z`; 원래 컨테이너 복귀 관측 포함 최종 보고 `12:21:06.752269Z`.
- Component: 기존 `soc-wazuh-manager`, `soc-wazuh-indexer`, `soc-wazuh-dashboard`; I:의 새 private `Wazuh-Cold-20261124-04` 디렉터리.
- Expected: 전체 Manager 큐와 나머지 13개 영속 트리를 보존하고, 기존 객체·원문·사본을 유지한 채 원래 세 컨테이너를 승인 포트로 재기동한다.
- Actual: **14/14 TAR, 11,329,839,104 bytes, 3,725 member records**의 검증 성공. 23개 host 입력 사본과 private container environment 사본도 새 보호 디렉터리에 저장했다. 원래 세 컨테이너의 동일 ID/이미지/마운트/재시작 정책과 실행 상태·승인 포트 설정을 확인했다.
- Result: **PASS** — 위의 정지 상태 보존·무결성·원래 컨테이너 실행/설정 복귀 범위.
- PCAP / Rule / Incident / ATT&CK: 해당 없음. 복구 자료 확보를 공격 탐지나 ATT&CK 증거로 사용하지 않는다.
- Git Commit: 이 작업에서 commit을 생성하지 않았다.

공개 자료는 [recovery-summary.json](recovery-summary.json)의 선별 메타데이터다. 실제 TAR, 환경 변수, 인증/키 자료와 파일별 상세 원장은 접근 제한된 I:에 보관하며 Git에 복제하지 않았다. 실제 최종 private 보고서의 전체 파일 SHA-256은 `78735f917c4c7a221ed15b02f7f3c521acce5a998fefabdf69568b17a346e6f6`이고 길이는 91,663 bytes다. 실측 실행 소스는 `recovery-cold-backup-r06.py`, SHA-256 `b382f0dfbb3d060db507d797e6c8029775f461d63269239a7026db887c2d9692`다.

## 보존 범위와 주요 무결성 값

| 범위 | 실제 TAR bytes | 내용 검증 |
|---|---:|---|
| Manager `/var/ossec/queue` 전체 | 11,284,705,792 | 1,560 member records; 일반 파일 payload 11,283,529,033 bytes |
| 나머지 Manager 10개 트리 | 36,413,952 | API/configuration, etc, logs, multigroups, integrations, active-response, agentless, wodles, Filebeat 설정·registry |
| Indexer `/var/lib/wazuh-indexer` | 8,710,144 | 1,538 member records; 일반 파일 payload 7,587,169 bytes |
| Dashboard 2개 트리 | 9,216 | Wazuh 설정과 custom assets |
| 전체 14개 | **11,329,839,104** | 모든 copy exit0·stderr0·stream/disk SHA 일치·전체 EOF·member 검증 |

Manager 큐 TAR의 SHA-256은 `c3badee5b81132baa7152033eeab34fac4cd28e0be98f1cfcfa6d3f3aeac4574`이고, 파일별 내용/소유권/권한 원장의 SHA-256은 `9ed379ab17caaf252191a659fbdedd6675ad25aa071f431216c35603e8937084`다. 모든 TAR의 정확한 파일명·길이·해시·member 수·원장 해시는 공개 JSON에 있다. Unix daemon socket은 프로세스가 다시 만드는 일시 객체이며 일반 파일 복원 payload와 구분한다.

## 실제 저장소 예산

| 실측 | 시작 | 최종 |
|---|---:|---:|
| C: free | 29,520,953,344 bytes / 27.494GiB | 33,808,269,312 bytes / 31.486GiB |
| I: free | 77,169,856,512 bytes / 71.870GiB | 65,838,530,560 bytes / 61.317GiB |
| Docker data VHD apparent / allocated | 133,719,654,400 bytes | 133,719,654,400 bytes |

새 작업은 archive를 C:에 staging하지 않고 I:로 직접 저장했다. 한정 예산은 큐 16GiB, 전체 TAR 18GiB, I: reserve 20GiB, C: free 감소 256MiB·Docker VHD 할당 증가 128MiB였다. 실제 I: free 감소는 11,331,325,952 bytes이며 TAR 합계 외 차이는 1,486,848 bytes다. 동시 호스트 활동까지 원인별로 분리한 측정은 아니므로 C: free 증가를 이 backup의 공간 회수 효과로 설명하지 않는다. 예전 6GiB/29GiB helper·실패 결과를 수정하거나 합격선을 소급 변경하지 않았다.

추가 읽기 전용 partition 확인에서 **C:는 Disk0/partition3, I:는 같은 Disk0/partition5**였다. 별도 파티션에 자료를 확보한 것이며 **Disk0 고장을 견디는 독립 재해복구 백업은 아니다.** 새 물리 디스크·VHD·WSL 배포판을 만들거나 기존 volume·archive를 삭제/prune/compact하지 않았다.

## 실패 이력과 정상 종료의 소유권

| 보존한 실행 | 실제 결과 | 원인 / 후속 처리 |
|---|---|---|
| `Wazuh-Cold-20261124-01` | BLOCKED, archive 0개 | Dashboard Bash PID1이 SIGTERM을 자식 Node에 전달하지 않아 stop 완료를 확인하지 못했다. 정확한 실제 Node/PID/start identity를 재확인한 SIGTERM과 동일 원본 재기동은 별도 소유권 확인 기록에 보존했다. |
| `Wazuh-Cold-20261124-02` | BLOCKED, archive 0개 | 정상 종료 후 Docker의 stopped port representation이 실행 중 표현과 달라 strict metadata 비교에서 중단했다. |
| `Wazuh-Cold-20261124-03` | BLOCKED, archive 0개 | Manager의 관리망 게시 행만 localhost/빈 포트로 바뀌고 localhost API 행은 그대로인 mixed representation을 처음 조건이 수용하지 못했다. |
| `Wazuh-Cold-20261124-04` | PASS, archive 14개 | 정확한 failed03 원문 해시·완료된 owned stop client0·현재 exited0/noOOM·동일 ID/이미지/마운트/정책을 검증한 뒤 Dashboard/Manager 정지 상태만 인계했다. Indexer에만 새 종료 요청을 보냈다. |

인계한 역사적 all-running preimage와 실행04 시작 시 실제 stopped 상태를 JSON에서 별도로 기록했다. Dashboard/Manager에 종료 요청을 다시 보내거나 failed03을 PASS로 바꾸지 않았다. Indexer는 소유한 `docker stop --signal SIGTERM --timeout -1`에서 exit143/OOM false로 종료했고 강제 SIGKILL을 사용하지 않았다.

정지 시 허용한 포트 표현은 원래 `10.77.10.10` 게시 행의 **정확한 원래 값 또는 `127.0.0.1`/빈 HostPort**뿐이다. 원래 localhost 고정 행은 그대로여야 한다. 실행 중에는 언제나 원래 승인 값과 완전히 같아야 한다. 복귀 후 `1514/1515/443→10.77.10.10`, `55000/9200→127.0.0.1` 설정을 확인했다. 이는 설정 메타데이터 검증이며 실제 socket·TLS·인증·Agent 전달 상태는 후속 읽기 검증 대상이다.

예전 `manager-queue-run01.partial.tar` 2,105,540,608 bytes와 `manager-queue-run02.tar.partial` 6,408,896,512 bytes도 그대로 존재한다. 이번 증거에서는 길이·존재를 확인했으며 그 대용량 파일의 전체 해시를 다시 계산하지 않았다. 둘 모두 불완전 사본이며 복원 입력이나 새 성공 사본으로 취급하지 않는다.

## Phase Result

Phase: 운영 검증 1 — Wazuh cold archive preservation

Status: PASS

### Completed

- 전체 큐를 포함한 14개 정지 트리의 binary TAR와 내용·소유권·권한·EOF 검증.
- 기존 원본 ID/이미지/마운트/재시작 정책·승인 포트로 세 Docker 컨테이너 복귀.
- 앞선 실패와 기존 불완전 자료 보존, 실제 출처와 synthetic 로컬 안전성 검사 구분.

### Runtime Values

정확한 ID/이미지·포트·시각·저장소·TAR 값은 선별 JSON 참조. 실제 데이터는 RUNTIME이며 합성 fixture의 통과로 archive PASS를 대신하지 않았다.

### Tests

실제 14개 copy exit0, stream/disk SHA, 전체 TAR EOF, 모든 member 내용/metadata 원장 및 원본 복귀 검증. 로컬 40개 R06 adoption/port 안전성 fixture와 17개 Node identity/신호 fixture는 별도 **SYNTHETIC** 검사이며 런타임 증거와 구분했다.

### Evidence

[recovery-summary.json](recovery-summary.json), [artifact-manifest.json](artifact-manifest.json), 접근 제한된 cold04 최종 보고서와 각 TAR/member 원장. 공개 파일에는 credential·private key·원문 로그·raw archive가 없다.

### Issues

실제 native Manager 애플리케이션 복원, full SIEM/guest OS/VM 복원, 전체 사건 전달의 무손실성, RTO/RPO와 독립 디스크 재해복구는 **NOT VERIFIED**다. 메모리 기반 복원 시험은 별도의 실제 자원 admission·소유한 clone·검증 결과가 필요하다. 센서 VM의 정지/재기동과 패킷 가시성 재검증도 이 archive PASS에 포함하지 않는다.

### Changes

새 private I: archive/입력 사본·원장과 해당 실행의 정상 종료/복귀. 승인 아키텍처와 버전을 유지했다.

### Git

Branch / HEAD: 이번 증거에서는 별도 관측하지 않았다. Commit / SHA: NOT CREATED.

### Gate

본 한정 cold archive 보존: PASS. GATE-HOST-01 / GATE-E2E-01 / 전체 release: BLOCKED.

### Next Phase

원래 서비스의 새 TLS/API/Agent health를 확인하고, 실측 메모리 예산을 만족하는 소유한 tmpfs clone에서 전체 Manager 내용·숫자 metadata·SQLite·native config/start/API 검증을 수행한다. 실제 검증 결과를 별도 증거로 남긴다.
