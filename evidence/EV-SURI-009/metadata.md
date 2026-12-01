# EV-SURI-009 — 실제 unloaded2파일 stage와 새 native 구성 검사

Evidence ID: EV-SURI-009
Requirement: AGENTS12·17·18·24·28; 변경 전 사본/배타적 rule 생성과 native 구성·원문·전후 보호 근거.
Design: ADR013 VMware, Suricata8.0.6 Primary/passive/AF_PACKET, 기존 sensor 무L3·역할·고정 버전 유지.
Implementation Phase: 새 웹7/auth1의 unloaded2파일 stage 및 private 격리 native-V/T. 운영 YAML 적용·재시작 단계 아님.
Test: Source-pinned actual stage/receipts→새 single-GO job의 `-V`/`-T --init-errors-fatal -v`→원문/전후/정리 대조.
Scenario: 현재 runtime config/rule source와 실제 새2파일,5file/52601 native 구성 검사. 공격/합성 traffic 재생 없음.
Timestamp: stage 2026-11-24T21:29:01.380701+00:00; native 2026-11-24T21:33:59.209308+00:00–2026-11-24T21:35:08.043246+00:00; terminal 2026-11-24T21:36:35.784222+00:00; cleanup 2026-11-24T21:38:19.665655+00:00; postcleanup 2026-11-24T21:38:41.920876+00:00; 발행 2026-11-24T21:44:21.071360+00:00.
Component: Sensor boota736428e-4bc6-4b38-9529-8f357b86fb79, 기존 primaryPID1312/start1872. 별도 jobPID21818, native-T21835/invocationf1476d34697541eb967379ff2a3f0940.
Expected: 정확2룰 O_EXCL/사본/receipt, native-V/T0/0·5file/52601loaded/failed0/skipped0, 보호7source/primary/fullweb/선택SC·PID·cache와 actual stage 전후 동등, owned정리.
Actual: 위 구성 범위 PASS. Runtime stage2998B/b538…+374B/43a…는 root0:110/0644/nlink1, 기존 production YAML5cad/11361B·서비스1312는 그대로다.
Result: **PASS — unloaded2파일 stage와 private native 구성 검사만.** 새 production load/restart·liveSID/PCAP/EVE/SIEM/global acceptance는 BLOCKED다.
PCAP: 없음. 패킷 capture/replay/transmission0. 입력 RUNTIME은 실제 config/rule source를 뜻하며 traffic 실측/합성 입력 판정을 만들지 않음.
Rule: [웹7 source](web-seven.rules), [auth1 source](auth-selected.rules); root runtime2개와 정확 SHA를 연결. 개별 liveSID/rev 인수는 아님.
Incident / ATT&CK: 새 사건·행동·기법 판정 없음. Rule metadata는 runtime ATT&CK 성공 근거가 아님.
Git Commit: 없음; 기존 main/HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d. stage/commit/push0.

## Phase Result

Phase: Actual unloaded two-rule staging and private native configuration validation

Status: PASS

### Completed / Runtime Values / Tests

[정확 native stdout](native-suri-T.stdout), [빈 stderr](native-suri-T.stderr), [version39B](native-suri-version.stdout), [READY3004B](ready.json)는4개4586B의 실제 반출 원문이다. 각각 offset0/EOF/base64/chunkSHA/wholeSHA와 원래 output/READY metadata를 대조했다. [반출 proof](exact-raw-collection-proof.json)와 [선택 native 결과](native-config-result-selected.json)가 source/plan/명령/PID·시간·exit를 연결한다. Native-V/T는0/0, 실제5rulefile/52601loaded/failed0/skipped0이며 별도52606 signatures processed는 다른 counter다.

Duplicate http_uri(SID9010001rev3)와 기존 SID9000005 SYN 방향 warning2개를 원문 그대로 보존했다. Exit0을 warning-free 또는 개별 새 SID의 live탐지로 해석하지 않는다. 기존 Primary가 읽는 YAML은5cad…/3rulefile 그대로며 새2개는 이 stage/검사 시점에 production-configured가 아니다.

[실제 stage serialization proof](stage-serialization-proof.json)는 원래 child report의 마지막 stage-complete write만 제외하고 원래 sorted/ASCII/indent2/LF 규칙으로26583B/d7faee…를 **정확 재구성**했다. 두 runtime receipt도 실제 FD metadata에서 각각347B/19890…·2fb7…로 재구성해 실제 descriptor와 후속 native의 실제 stage 읽기에 대조했다. 이는 별도 raw guest 반출을 새로 했다는 주장이 아니다. [stage-complete bytes](stage-complete.exact-serialization.json), [receipt1](runtime-receipt-1.exact-serialization.json), [receipt2](runtime-receipt-2.exact-serialization.json), [Root readback](exact-root-stage-readback.json)을 보존한다.

Private old YAML11361B/5cad…, candidate11458B/c5ec…·원본 metadata·before snapshot과 receipt는0:0/0600, 새 runtime2개는0:110/0644로 실제 stable-FD/fsync readback을 통과했다. 기존 target/부분 RUN을 채택하거나 덮어쓰거나 삭제하지 않았다. 이 mode 관측은 실제 service110의 새파일 load 성공을 대신하지 않는다.

### Limits / Filesystem Difference

[한도·VFS projection](limits-and-filesystem-selected.json)은 실제1GiB/Swap0/Tasks64/runtime180s·RLIMIT 전후와66표본/OOM0을 보존한다. 표본 최소 MemAvailable1,809,272,832B와 관측된 cgroup memory.peak 최대580,243,456B는 sampling 결과이며 전체 per-process RSS·표본 사이 overshoot 부재를 보장하지 않는다.

**filesystem_before/after의 mountinfo_sha256은 실제로 다르다.** Before1f46e44d… / after861ed48d…이고 원인은 NOT VERIFIED다. 같은 namespace·PID1 namespace,7개 RO 대상/RUN RW의 실제 경로·flags·symlink-free row 및 mountinfo 길이5776B는 같지만 **whole VFS fingerprint가 같았다고 쓰지 않는다**. 두 원래 object와 차이 key를 그대로 보존했다. Mountinfo 전체 원문은 이 결과에 수집되지 않았고 hash로만 원인/변경 line을 추정하지 않는다. Visible-path VFS 관측이며 production write probe나 OS escape 시험도 아니다.

Source reader의 regular-read 선언 budget160MiB와 private stage reader1MiB cap을 구분한다. mountinfo는 별도 per-read cap 없이 read_bytes를 사용했고 실제5776B였다. Native cgroup limit은 임의 모든 reader/전체시스템의 메모리 상한과 다르다. 대형 기존 파일 내용은 공개 복제하지 않고 원본 refs/FD metadata/SHA로 연결한다.

### Evidence / Changes

[운영·정리 projection](continuity-and-cleanup-selected.json)은 기존 source5+새2 총7개, primary1312/start1872·full frozen ONLINE generation11/finalized/unarmed, socket/PID/cache457항목129153512B의 관측 동등성을 기록한다. 정확 `/run` ancestor mtime_ns/ctime_ns 두 필드만 cross-window 비교에서 제외하고 원래 값은 남겼으며 각 관측창 내부는 raw 전체 동등이다. Cache 상세457행은 private 원본에 보존하고 공개에는 실제 요약·canonical digest를 구분했다. 과거 공유 cache의 실제 영향 NOT VERIFIED는 해소하지 않는다.

종료된 own unit MainPID0/ExecMainStatus0만 정리해 not-found/inactive/dead를 확인했으며 artifact 삭제0·운영서비스action0이다. 부재 unit의 default infinite 속성은 실제 job 실행 당시 한도 해제를 뜻하지 않는다.21:38:41.920876UTC 신선 postcleanup도 source/fullguard/선택 보호대상과 actual stage receipt 동일이다. [Root closure](exact-root-native-closure.json)와 [source index](source-index.json)는 source/collector 코드와 command output을 분리한다. 선택 JSON은 재직렬화 projection이며 whole guest 원문 bytes로 부르지 않는다. 정확 frozen [private T YAML](exact-private-native-T.yaml)은 로그·cache/socket 격리 경로를 가진 파생11661B/1b23…이며, 아직 적용하지 않은 [production proposal](exact-production-proposal.yaml)11458B/c5ec…와 구분한다.

### Issues / Git / Gate / Next Phase

Branch: 기존 main. Commit/SHA: 새 commit 없음. 기존 source·증거·게이트·계획·VM·주소·버전은 변경하지 않았다. 이 발행의 추가 guest/native/서비스/망/state/모델 실행0이다.

Gate: unloaded2파일 stage와 native configuration만 PASS. 정상 production YAML 적용/stop-start·sameboot 실제 PID/start2정합·readiness/ens38/noL3·같은 패킷 가시성/새SID·동일 PCAP Snort/EVE/SIEM·GUI/조사/튜닝/E2E/최종 Release는 미인수다. 기존 정식 gate의 상태를 승격하지 않는다. 다음 변경은 별도 원복·fresh 자원·native 결과를 인수한 뒤 수행해야 한다.

Child는 발행 전 실제 Wazuh8값과 encoded 변형/private-key/JWT를 검사한다. 부모 Lab 포함9값 최종 검토는 별도다.
