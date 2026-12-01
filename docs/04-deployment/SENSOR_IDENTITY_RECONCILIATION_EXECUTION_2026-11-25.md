# Sensor 서비스 측정 기록 정합화 실행

Date: 2026-11-25, Asia/Seoul. [변경 검토서](SENSOR_IDENTITY_RECONCILIATION_REVIEW_2026-11-25.md)에 따라 실제 실행 파일·unit·설정·journal을 확인한 뒤 **state의 정확한4개 동적 측정값과 측정 이력1개만** 갱신했다. Gateway/Sensor의 별도 읽기 전용 fullguard가 모두 PASS다. 새 Lab traffic·capture·EVE/문서 인수는 이번에 수행하지 않았다.

## 실행 결과

| 항목 | 실제 결과 |
|---|---|
| 실제 기동 | networkd06:12:19 UTC, Suricata06:15:00 UTC. Journal의 관리된 start와 Suricata 정상 stop/start·현재 invocation engine-start 확인 |
| 현재 process | Suricata48708/UID110, networkd39564/UID998. kernel exe와 설치 파일의 SHA·inode·metadata 일치, unit/cgroup/argv/start 일치 |
| native Suricata |8.0.6 RELEASE·AF_PACKET_DEV·workers·ens38 하나/무L3·52601 loaded/0 failed/0 skipped·빈 failed 목록 |
| source | YAML·active5 rule source·unit/netplan 등14개 file descriptor의 길이/SHA 대조. 비활성 local.rules와 generated network3개는 구분 |
| prepare03 |20:10:40 KST, 쓰기0, 정확한4개 변경 후보에 원래 fullguard PASS. Root·독립 검토자가 original/proof/candidate를 재계산 |
| 적용 |20:13:04 KST 완료. fresh proof를 갱신하지 않고300초 안에 검토한 같은 후보를 한 번 적용 |
| 복구 사본 | guest의 배타적0600 사본16515B와 로컬 ACL-private 동일 bytes 사본. SHA는 원 state와 같음 |
| 적용 후 | 원래 inputs/fullguard·source/process·owner/group/mode 대조 PASS, 조건부 원복 미사용 |
| 별도 재조회 | Gateway/Sensor 각각6checks true·fullguard PASS, ONLINE generation13/finalized/unarmed |

시작 요청자는 **NOT VERIFIED**다. Journal과 source의 일치로 관리된 서비스 재기동 이후 기록된 PID/start가 낡았음을 확인한 것이며, 누가 승인 유지보수나 APT로 실행했는지 증명했다고 주장하지 않는다. networkd binary는 현재 kernel/설치 파일 일치를 확인했으며 과거 binary SHA와 같다는 주장은 하지 않는다.

## 실제 변경과 무결성

대상은 Sensor `/var/lib/soc-lab-web/20261124-01/state.json` 하나다. Suricata MainPID25207→48708/start monotonic30304822135→56080935307, networkd MainPID825→39564/start13227266→55919616902만 현재 network 측정값에 반영했다. 기존 state·network·정책·측정 이력은 그대로이며 신규 측정 이력에는 source/proof hash와 요청자 미확인을 기록했다.

- 원 state SHA: `b0d0d05d164aeb63526228e4e64f00ecbd04254aaf1ee4a061fe67c8ef1bf94d`
- prepare proof SHA: `b3258bbd268648faeac32a88322debafa1a5f1c27730e8c4ea2a959ff8c3d84b`
- 검토 후보와 실제 적용 state SHA: `ec6280614bbf6c3ac00ec291eb1639197ac910de96606807786093caf3572175`

기존 소유 lock 안에서 hash/identity를 확인한 atomic replace를 사용했다. lock을 무시하는 모든 외부 writer를 막는 완전한 filesystem CAS나 독립 물리DR을 주장하지 않는다. 복구 사본의 실제 readback SHA와 조건부 원복의 로컬 음성 시험을 구분하며, 실제 운영 원복은 실행하지 않았다.

기존 frozen controller SHA `359f4893a0c316b9c6f3dbd2a17050da8ef97dcd5c6040247651930da28cddcd`는 유지했다. 서비스 restart·방화벽 적용/모드 전환·route/sysctl/NIC·VM·패키지/고정 버전 변경은0이다. 새 helper는 명시적으로 메모리에서 실행했으며 새 service/daemon을 설치하지 않았다. SSH/sudo audit 기록과 읽기의 atime 가능성은 설정 변경0과 구분한다.

## 적용 전 실패와 후행 시험

최초 prepare 두 건은 **실제 state 쓰기0·replace시도0**으로 중단됐다. 첫 원인은 wrapper의 포괄 root-owner 가정과 기존 비활성 local.rules UID/GID110·0644의 충돌이다. 정확한 경로·2620B·SHA·metadata와 YAML/argv의 비활성 근거만 pin했으며 chmod/chown을 하지 않았다. 역사 nlink는 미기록이고 current nlink1을 새로 확인했다.

두 번째는 `/run`만 검사한 가정과 실제 kernel bind 이름 `/var/run`의 차이다. root-owned `/var/run -> /run`·동일 filesystem socket·단일 STREAM listener·현재PID FD 소유와 IPC 전후 identity를 확인했다. 실제 socket/config 경로를 바꾸거나 일반 symlink를 허용하지 않았다. 두 중단과 읽기 전용 진단 원본은 그대로 보존한다.

최종 로컬 묶음은 **124 passed/0 failures/0 errors/0 skipped/0 warnings**, console1.17초다. 모의 파일/프로세스 시험이며 실제 guest 적용의 증거는 별도 [EV-HOST-023](../../evidence/EV-HOST-023/metadata.md)다. [EV-REPO-022](../../evidence/EV-REPO-022/metadata.md)는 초기76/79/96 및 child67 등을 최종124에 합산하지 않는다. socket fixture 첫 시험의4 NameError/61 pass는 test 배치 오류를 교정한 이력으로 보존했고 운영 검증 조건을 완화하지 않았다.

모의 시험은 stale/future proof, source/proc/state 추가 차이, 잘못된 owner/mode/link/socket 별칭/다중 listener, postfailure 원복, unknown third-state 보존, 불확실한 replace 결과를 포함한다. 원래 bytes와 같은 후보라도 본인의 write 시도·lock·알려진 metadata가 없으면 원복하지 않는다. pure 후보 receipt의 write=false는 후보 생성 단계의 값이며 실제 적용 여부는 별도 apply receipt에 true로 기록했다.

## Phase Result

Phase: 현재 Sensor process/source 확인과 정확한4개 측정 기록 정합화

Status: PASS — 이 한정 범위. IMPLEMENTATION IN PROGRESS; 전체 SIEM/E2E/Release BLOCKED.

### Completed

- 현재 kernel process·source와 실제 journal/IPC를 확인했다.
- 복구 사본·fresh proof·검토 후보 결속·원래 guard 검사를 거쳐 단일 state만 정합화했다.
- 별도 Gateway/Sensor 읽기 경로에서6checks true와 fullguard PASS를 재확인했다.

### Runtime Values

- Sensor boot `a736428e-4bc6-4b38-9529-8f357b86fb79`, Suricata48708, networkd39564, ens38 무L3.
- 두 역할 ONLINE generation13/finalized/unarmed. VMware 구조와 고정 버전 유지.

### Tests

- 로컬124개. 실제 prepare03·적용01·source/process/원래 fullguard 후검사·별도 최종 G/S guard.

### Evidence

- [EV-HOST-023](../../evidence/EV-HOST-023/metadata.md), [EV-REPO-022](../../evidence/EV-REPO-022/metadata.md). private 원본과 공개 선별 metadata·source/test hash.

### Issues

- 기동 요청자·현재 모든 룰의 memory bytes·새 탐지/PCAP/EVE/문서·ECS 원문 저장은 NOT VERIFIED/BLOCKED.
- 기존 Hyperscan cache 생성 경고를 보존하며 이번에 수정하거나 cache 성능을 인수하지 않았다.
- 실제 운영 원복/물리DR·전체 SIEM/E2E/Release는 미인수다.

### Changes

- 정확한4개 서비스 측정값과 audit receipt, 복구 사본·검토/시험/실행 문서. 기존 frozen controller·service/firewall/VM/runtime 수집과 정식 gate 원장 변경 없음.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: current G/S frozen guard 측정 정합화  
Result: PASS. 역사 원장9 PASS/5 BLOCKED와 전체 SIEM/E2E/Release BLOCKED는 유지한다.

### Next Phase

이 보호 조건을 다시 확인한 뒤 승인 VALIDATION·쌍방 capture READY·무해한 Lab HEAD·원 EVE·같은 Wazuh 문서를 순서대로 확보한다. source timestamp·정확한 original/PCAP/문서 commitment가 검증된 새 자료만 ONLINE으로 인수한다. 이번 guard PASS를 새 traffic/탐지나 전체 인수로 승계하지 않는다.
