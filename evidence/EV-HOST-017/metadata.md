# EV-HOST-017 — 선택 설정 파일의 Linux tmpfs 복원 정합성

- Evidence ID: EV-HOST-017
- Requirement: AGENTS.md §16–18·27의 변경 전 자료 보존·비밀 보호·객관적 검증. 선택 설정 사본의 파일 수준 rollback 자료를 확인한다.
- Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 VMware 네 역할·주소·패시브 센서·고정 버전 유지. [증거 검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md)에 따라 실제 실행과 fixture를 구분한다.
- Implementation Phase: 후속 운영 검증 1 — selected config-file restore fidelity.
- Test / Scenario: 실제 I: 사본 6개를 고정 Manager 이미지의 일회용 Linux tmpfs에 복원하고 모든 파일 SHA·숫자 UID/GID·mode·mtime_ns·literal link text를 readback한다.
- Timestamp: 실제 guest 완료 `2026-11-24T12:35:35.729652+00:00`.
- Component: 4역할 critical archive와 Gateway/Sensor network supplement; `config-restore-20261124-02` clone.
- Expected: 111개 member record 일치, 원본 입력 불변, 운영 volume 사용 없음, symlink target을 따라가지 않음.
- Actual: 실제 **100개 일반 파일 + 11개 literal symlink = 111개 record, 6/6 archive** 일치. 모든 입력 해시 재확인과 소유한 clone 제거 성공.
- Result: **PASS — 선택 파일 bytes·숫자 metadata·literal link의 일회용 tmpfs 복원 정합성만.**
- PCAP / Rule / Incident / ATT&CK: 해당 없음. 공격 탐지나 실제 사건 증거가 아니다.
- Git Commit: 관측 branch `main`, HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`. 이번 작업의 새 commit은 생성하지 않았다.

실측 값은 [restore-summary.json](restore-summary.json)에 선별했다. private 최종 보고서 SHA는 `ed0f799d7cb3ae5cb47965da5f2d15dff46eb44898261e44f4925de6124204fb`다. archive·credential·private key·원문 설정은 공개 증거에 복사하지 않았다. [EV-HOST-016](../EV-HOST-016/metadata.md)의 Wazuh 14개 cold tree 보존과 별개 시험이다.

## 실제 범위

| 사본 | 일반 파일 | literal link | 합계 |
|---|---:|---:|---:|
| Gateway critical | 14 | 1 | 15 |
| Sensor critical | 26 | 0 | 26 |
| Victim critical | 9 | 0 | 9 |
| Attacker critical | 4 | 1 | 5 |
| Gateway network supplement | 20 | 4 | 24 |
| Sensor network supplement | 27 | 5 | 32 |
| 전체 | **100** | **11** | **111** |

기존 Manager `4.14.7`의 immutable 이미지 `sha256:8665c9807a5765253c79e4b072a1b7462c997bd69be949118a8d82ce44dd33e9`를 Linux 파일 metadata 환경으로만 사용했다. 이 clone에서 Manager 애플리케이션이나 원래 서비스를 기동하지 않았다. 실제 network는 `none`, 게시 포트 없음, root filesystem은 read-only다. 운영 volume은 mount하지 않았다. 여섯 archive·plan·helper는 read-only bind이고 새 private control 폴더만 writable bind다.

커널 memory limit `134,217,728` bytes, swap limit `0`, tmpfs `100,663,296` bytes를 확인했다. 실제 cgroup memory peak는 `58,920,960` bytes, OOM/oom_kill은 0이다. 전체 Manager 큐의 복원 메모리 예산으로 확대하지 않는다. 측정된 파일 UID가 모두 0이므로 `cap-drop ALL`과 단일 `CAP_CHOWN`만으로 숫자 GID를 재현했다.

전체 일반 파일 쓰기를 완료한 다음 symlink를 생성했다. 파일 또는 symlink가 다른 member의 조상이면 거절하고 directory FD와 `O_NOFOLLOW`로 경로를 순회했다. 절대 `/etc/resolv.conf`·SSH 설정 link도 literal text/lstat으로만 확인했으며 target을 따라가지 않았다.

## 실패 보존과 출처

첫 실제 `config-restore-20261124-01`은 `Full owned container ID required`로 **BLOCKED**였다. CID 경로는 존재했지만 0 bytes였고 GO가 발급되지 않았다. 별도 실제 조회로 정확한 clone의 `created / running=false`를 확인했다. root의 명시적 승인 후 같은 ID의 label·mount·capability·resource 계약을 재검증하고 `docker rm`으로 정리했다. `-f`·`-v` 없이 실패 보고서와 빈 CID 등 host 자료는 보존했다.

새 helper는 같은 64자리 CID를 두 번 확인하고 실제 소유권 계약과 running 상태를 통과해야 GO를 발급한다. 실제 성공 실행에서도 빈 CID 15회가 관측됐고 완료까지 기다렸다. 단일 `CAP_CHOWN`과 `CHOWN`은 같은 capability로 정규화하며 추가 capability는 허용하지 않는다.

13개 TAR 경계 fixture와 32개 CID/시작/소유권 fixture는 **LOCAL_FIXTURE**다. 이 합성 검사로 복원 PASS를 대체하지 않았다. PASS는 별도 실제 Linux 복원·readback·커널 자원·입력 불변·clone 제거에 한정한다.

원본 archive에는 부모 디렉터리 metadata가 없다. UID0/mode0700 staging 부모를 새로 만들었을 뿐 원래 부모를 복원했다고 주장하지 않는다. literal link text 보존은 복원 OS에서 그 link의 동작 검증이 아니다.

**전체 guest·OS·VM disk·boot·실행 중 서비스·전체 Manager queue·전체 SIEM 복원, RTO/RPO와 이벤트 무손실성은 NOT VERIFIED다.** I:와 C:는 같은 Disk0의 다른 partition이므로 독립 디스크 장애 재해복구도 아니다. VM 기동·패킷 가시성·Suricata/EVE/Wazuh의 새 검증은 별도 gate다.

## Phase Result

Phase: 운영 검증 1 — selected config-file restore fidelity

Status: PASS

### Completed

- 실제 6개 사본·111개 member의 내용·숫자 metadata·literal link 복원/readback.
- 입력 해시 불변과 실제 소유권·자원 admission, clone 제거 확인.
- 초기 실패·정리 자료 보존, fixture와 실제 실행 분리.

### Runtime Values

100 regular files / 11 literal links; kernel128MiB / swap0 / tmpfs96MiB / peak58,920,960B. 정확한 archive SHA는 선별 JSON 참조.

### Tests

실제 Linux 복원/readback PASS. TAR13개·entry protocol32개는 별도 로컬 fixture PASS다.

### Evidence

[restore-summary.json](restore-summary.json), [artifact-manifest.json](artifact-manifest.json), private 실제 보고서·입력 plan·사본.

### Issues

부모 디렉터리·전체 시스템·native Manager queue·RTO/RPO·무손실성은 NOT VERIFIED다.

### Changes

새 일회용 clone·private control 자료·공개 선별 증거를 추가했다. 이 시험에서 기존 VM·네트워크·CIDR·고정 버전·운영 volume은 변경하지 않았다.

### Git

Branch: main. HEAD: `3db8b8af434e824f664f72f4a31957a8afa9f00d`. Commit: NOT CREATED.

### Gate

선택 파일 tmpfs 복원 정합성: PASS. GATE-HOST-01 / GATE-E2E-01 / 전체 release: BLOCKED.

### Next Phase

별도 실측 자원 admission을 만족한 전체 Manager queue native 복원과, 정상 VM 기동 후 실제 패킷/SIEM 재검증.
