# Snort 기본 운영 경로 배포·동일 PCAP 재검증 — 2026-11-25

## Phase Result

Phase: Phase 13–14 — 승인된 기본 구성·규칙 경로의 최초 배포와 동일 4개 PCAP offline 재검증  
Status: PASS

Scope: [EV-SNORT-009](../../evidence/EV-SNORT-009/metadata.md)의 기본 경로 배포·구성 검사·동결 27개 flow·이전 출력 대조·소유 검증 unit 정리에 한정한다. 정식 원장의 기존 **9개 최소조건 PASS / 5개 BLOCKED**를 변경하지 않으며 전체 Snort catalogue·SIEM·E2E·Release는 미인수다. 프로젝트 상태는 **IMPLEMENTATION IN PROGRESS**다.

### Completed

[EV-SNORT-008](../../evidence/EV-SNORT-008/metadata.md)은 일반 구성의 같은 bytes를 검증했지만 private RUN으로 규칙 경로를 바꾸는 `--lua`와 pinned prefix의 `--include-path`를 사용했다. 이번 실행은 그 제한을 분리해 해소했다. `/usr/local/etc/snort/snort.lua`, 인접 `snort_defaults.lua`, `/usr/local/etc/snort/rules/9100-local.rules`를 실제 기본 경로에 처음 배포하고 경로 override 없이 같은 입력을 다시 읽었다.

변경 전 `/usr/local/etc`는 존재했고 `/usr/local/etc/snort` 및 `rules` 디렉터리와 대상 3개 파일은 없었다. 따라서 기존 운영 설정을 덮어쓰지 않았다. 사전 부재 기록과 배포할 3개 source의 bytes를 보존한 뒤, guest의 서로 다른 inode를 가진 복구 검사 사본과 Windows host 사본에서 각각 해시·전체 bytes를 확인했다. [백업 기록](../../evidence/EV-SNORT-009/backup-selected.json)과 [host 수신 확인](../../evidence/EV-SNORT-009/host-backup-receipt.json)은 3개 source, 합계 **62,803B**를 연결한다.

private recovery 디렉터리 안에서 전체 2개 디렉터리·3개 파일 트리를 구성하고 소유 inode·hash 목록을 먼저 보존했다. 파일과 디렉터리의 동기화 뒤 Linux `renameat2(RENAME_NOREPLACE)`로 부재한 canonical 경로에 전체 트리를 원자적으로 게시했다. [배포 기록](../../evidence/EV-SNORT-009/deployment-selected.json)은 실제 backup report SHA에 배포를 결속한다. 별도 helper launcher·새 binary·추가 Lua helper는 설치하지 않았다.

### Runtime Values

VMware Workstation·세 zone·무L3 monitor·Primary Suricata **8.0.6** 구조와 Snort **3.12.2.0** / libDAQ **3.0.27**의 offline 보조 검증 역할을 유지했다. Wazuh **4.14.7**와 ATT&CK **19.2** 기준을 변경하지 않았다.

| 배포 경로 | bytes | 소유자·mode | 새 inode | SHA-256 |
|---|---:|---|---:|---|
| `/usr/local/etc/snort/snort.lua` | 3,975 | root:root / 0644 | 333054 | `fe462391de116b99f74bc7a9426e1cef4a2113d56e19228602bba1880a95cbd8` |
| `/usr/local/etc/snort/snort_defaults.lua` | 55,688 | root:root / 0644 | 333056 | `080c0ee5d9fdbe55ad0beec9cd406dc719aa87af193bbf768b229be6bd482eba` |
| `/usr/local/etc/snort/rules/9100-local.rules` | 3,140 | root:root / 0644 | 333055 | `d2eaee5d106c75cf78a47385104bb8404a9e22ea500971b1ae50cc6df1eb2117` |

기본 구성과 규칙은 저장소 source bytes와 같고, defaults는 기존 pinned prefix `/opt/soc-lab/snort-3.12.2.0/etc/snort/snort_defaults.lua`와 같다. 새 디렉터리 mode는 0755이며 파일은 각각 단일 link다. defaults의 고정 source는 Snort commit `14aeb09f5a0856812dbe08ead3c21f99e8860aa0`이다.

native 명령 8개는 **2026-11-25 13:19:09.317557–13:19:10.615135 +09:00**에 실행됐다. 같은 범위의 UTC는 **04:19:09.317557–04:19:10.615135 UTC**다. 처리 시각을 실제 PCAP 원 traffic 시각으로 대신하지 않았다.

실제 `-T` 명령은 당시 새로 만든 전용 log 디렉터리를 사용했다. 검증한 실행 source의 `Popen(cwd=...)`는 canonical 디렉터리 밖의 `/var/lib/soc-lab-web-auth/20261125-snort-default-01/logs/work`를 지정한다. 이 CWD는 해시로 결속된 실행 코드의 설정이며, 별도 `/proc` CWD 추적으로 독립 관측한 결과는 아니다.

```bash
/opt/soc-lab/snort-3.12.2.0/bin/snort \
  --daq pcap \
  --daq-dir /opt/soc-lab/snort-3.12.2.0/lib/daq \
  -c /usr/local/etc/snort/snort.lua \
  -T \
  -l /var/lib/soc-lab-web-auth/20261125-snort-default-01/logs/T
```

측정된 명령은 `--lua`, `--include-path`, live `-i`를 사용하지 않았고 규칙의 기본 절대 경로를 그대로 로드했다. pinned Snort source의 include 탐색 순서는 canonical 구성 디렉터리의 인접 defaults를 CWD보다 먼저 선택한다. native 원문은 `Loading snort_defaults.lua`를 보고하고 배포된 3개 파일의 hash·metadata도 일치한다. defaults lookup의 설명은 이 코드·입력·native 결과에 근거하며, 개별 helper file-open 경로를 `strace`로 독립 측정한 것은 아니다.

### Tests

| 범위 | 실제 결과 | 판정 |
|---|---|---|
| 배포 전 보존·복구 파일 검사 | 3개 source 62,803B; guest 독립 inode 사본의 전체 bytes와 host 수신 bytes·hash 일치, canonical 사전 부재 보존 | PASS |
| 최초 기본 경로 배포 | 기존 대상 덮어쓰기 없이 전체 트리 원자 게시; 3개 root:root 0644 파일의 bytes·inode·metadata 일치 | PASS |
| loader / version / DAQ / `-T` | 4명령 exit0; pinned 버전·PCAP readback, **659 = custom text 12 + builtin 647**, canonical 규칙 Loading/Finished 각 1회 | PASS |
| 같은 4개 PCAP readback | 4명령 exit0; 10 + 10 + 170 + 88 = **278 record** 읽기 | PASS |
| 동결 flow별 검증 | **27/27**, 기대 선택 경보11 / 실제11 / builtin·기타0 | PASS |
| 이전 private 경로 profile과 JSON 원문 대조 | 4개 출력 전체 bytes·SHA 동일; 정상0B 포함 | PASS |
| 운영 보호·소유 작업 정리 | 부모 full guard·child RO/자원 경계와 canonical identity 유지; 소유 unit `not-found`, MainPID0 | PASS |

278은 이번 4입력 readback의 record 합계다. 이전 profile에서 같은 PCAP를 읽은 횟수를 새로운 고유 traffic으로 더하지 않았다. 실제·합성 출처와 탐지 family별 결과는 다음과 같다.

| 입력 출처 | flow | 선택 경보 | 결과 |
|---|---:|---:|---|
| 역사 실측 normal / SQL | 2 | 정상0 / SQL1 | PASS |
| 기존17 + 경계8 SYNTHETIC offline fixture | 25 | 기대10 / 실제10 | PASS |
| 합계 | 27 | 기대11 / 실제11 | PASS |

전체 경보11은 SQL4 / XSS2 / LFI2 / JNDI3이다. JNDI는 header `9100013`·URI `9100014`·body `9100015`의 서로 다른 wire SID를 구분했다. native exit0만으로 탐지 성공을 판정하지 않았으며 [엄격한 검증 결과](../../evidence/EV-SNORT-009/validation-01-canonical.json)에서 PCAP bytes·flow·원문 event·시각·기대값을 대조했다.

MemoryMax1GiB·SwapMax0·TasksMax64·RuntimeMax180초·CPU120초·파일/합계 출력 한도8MiB, capless·PrivateNetwork·생산 경로 및 canonical 경로 RO·소유 RUN 전용 쓰기를 적용했다. 부모는 fresh source/cache/socket/PID/exe와 pinned prefix/web 상태, canonical 3개 파일의 FD 전체 hash·metadata를 대조했다. child는 canonical 파일을 각 명령 전후에 재확인했다. [정리 기록](../../evidence/EV-SNORT-009/native/parent-cleanup-selected.json)의 `not-found` 상태는 종료된 소유 임시 unit에 관한 것이며 검사 중의 적용 속성은 별도 실행 기록으로 보존한다.

정리 뒤 최종 read-only 조회에서도 canonical 3개 파일의 hash·전체 metadata와 host 백업·guest 독립 복구 사본을 다시 확인했다. 최종 상태 receipt SHA-256은 `476baf2729f9a71e32cf7343d538fae823955c2010883f83b338b30646856eb2`다.

### Evidence

- [EV-SNORT-009 metadata](../../evidence/EV-SNORT-009/metadata.md): 요구·설계·phase·시나리오와 원문 증거 연결.
- [백업 선택 기록](../../evidence/EV-SNORT-009/backup-selected.json), [host 백업 수신 확인](../../evidence/EV-SNORT-009/host-backup-receipt.json): 사전 부재와 3개 source의 보존·독립 파일 복구 검사.
- [배포 선택 기록](../../evidence/EV-SNORT-009/deployment-selected.json): backup SHA에 결속된 원자 배포와 설치 파일 identity.
- [native `-T` 원문](../../evidence/EV-SNORT-009/native/native-T.stdout): 기본 경로 로드와 12 text + 647 builtin 카운터.
- [최종 flow 검증](../../evidence/EV-SNORT-009/validation-01-canonical.json), [이전 출력 bytes 대조](../../evidence/EV-SNORT-009/previous-profile-byte-comparison-01.json): 27flow/11경보와 4개 JSON 전체 bytes 일치.
- [소유 unit 정리](../../evidence/EV-SNORT-009/native/parent-cleanup-selected.json): canonical 보존·full guard·unit `not-found`/MainPID0.

| 검증 artifact | SHA-256 |
|---|---|
| guest backup report | `64d887857341446ae4221f23b472264b14835379a437a24d30e5d9628070b15b` |
| deployment report | `9e8af849c50d565d2d6185fe26479898b52891ecce896d35058e1395a21ea722` |
| `validation-01-canonical.json` | `3cf028476c1d5a187cca59665e6787a3a360473988341fcbee9963b0e361b9db` |
| `previous-profile-byte-comparison-01.json` | `f8744a2de3a6c0c994727199d0fb0680130cee0a2c3772f7c3cecf3e08f6e466` |

두 report SHA는 각 guest report bytes의 commitment다. 선택·포장된 JSON 파일 자체의 SHA와 혼동하지 않는다.

### Issues

복구 경로는 `/var/lib/soc-lab-web-auth/20261125-snort-default-recovery-01`이다. 준비된 rollback은 사전 intent의 전체 구성원·inode·hash와 현재 트리가 일치할 때 canonical 트리를 새로운 private `rolled-back-installation-tree`로 원자 이동해 **원래의 부재 상태**를 복원한다. 파일을 삭제하지 않고 백업을 보존한다. 이 운영 rollback은 **PREPARED / NOT EXECUTED**이며 실행 복원 시험은 **NOT VERIFIED**다. 실제 수행한 독립 복구 사본의 파일 roundtrip 검사와 운영 경로 rollback을 구분한다. guest·host 사본으로 물리적으로 독립된 DR을 검증했다고 주장하지 않는다.

배포 source 01의 디렉터리 기록·hardlink 중간 상태 복구 문제와 parent 초기 source의 canonical reader 미호출은 정적 검토에서 **BLOCKED**로 보존했다. 수정 source와 pin은 실제 배포/parent 실행 **전에** 적용했다. 이 두 정적 이력을 native 명령 실패로 기록하지 않는다. 이전 [EV-SNORT-008의 native 실패·규칙 baseline 실패](SNORT_GENERAL_WEB_EXECUTION_2026-11-25.md)는 원래 범위의 역사로 유지한다.

이번 검증은 기본 경로 설치와 같은 웹 사례의 재현에 한정한다. 4개 JSON 파일의 전체 bytes 일치는 이 고정 입력·설정·버전의 결과다. 모든 프로토콜·인코딩·분할·재전송·장기 부하·TLS 해독 또는 전체 엔진 동등성으로 확대하지 않는다. 기존 EVE→Manager 원문 UTF-8 동일성 **FAIL**과 [DESIGN-ISSUE-007 시간 권위 충돌](../02-architecture/DESIGN-ISSUE-007-TIMESTAMP-AUTHORITY.md)은 미해결이다.

### Changes

- 최초 배포로 canonical 2개 디렉터리와 3개 파일을 추가했다. 저장소의 일반 Snort 구성·12개 custom 규칙 bytes와 rev는 바꾸지 않았다.
- 기존 pinned binary/libDAQ 및 설치 prefix를 교체·업그레이드하지 않았다. Snort 운영 서비스를 기동하지 않았고 live 인터페이스·VM·네트워크·생산 Suricata 설정/서비스를 변경하지 않았다.
- 소유 transient 검증 unit으로 offline 명령만 실행하고 정리했다. 전체 gate 원장·주소 기준·아키텍처는 변경하지 않았다.

### Git

Branch: `main`  
Commit: 기존 HEAD; 이번 작업의 새 commit 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

위 SHA가 이번 기본 경로 배포나 새 문서·증거를 포함하는 새 commit이라는 뜻은 아니다.

### Gate

Gate: `GATE-SNORT-01`  
Result: PASS — [정식 gate 원장](../05-testing/MASTER_GATE_STATUS_2026-11-25.md)의 기존 최소 수락 상태를 유지한다. 이번 추가 인수는 **기본 운영 경로 최초 배포·같은 27개 웹 flow의 offline 재현**에 한정하며 전체 Snort catalogue 인수를 뜻하지 않는다.

Gate: `GATE-TUNE-01` / `GATE-SIEM-01` / `GATE-E2E-01` / 전체 Release  
Result: BLOCKED — 기존 미인수 항목을 이 결과로 변경하지 않는다.

### Next Phase

[다음 실행 계획](NEXT_EXECUTION_PLAN_2026-11-25.md)에 따라 남은 시나리오·실제 조사/판정·원문 저장·시간 권위·tuning 재시험을 진행한다. 새 운영 변경 전에는 자원·source/cache/socket/PID/exe·web·무L3 monitor·설치된 canonical 파일의 상태를 다시 관측하고 관련 게이트를 충족해야 한다.
