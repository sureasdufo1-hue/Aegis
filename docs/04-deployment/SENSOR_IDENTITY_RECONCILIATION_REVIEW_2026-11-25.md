# Sensor 서비스 측정 기록 정합화 검토

Date: 2026-11-25, Asia/Seoul. 사용자 후속 진행 지시에 따라 [TRB-020](../09-troubleshooting/TRB-020-SENSOR-SERVICE-IDENTITY-DRIFT.md)의 실제 실행 파일·설정·journal을 먼저 확인했다. 이 검토는 새 firewall/VM/서비스 설정 승인이 아니라 기존 보호 검사의 **정확한4개 동적 측정값**을 현재 실측에 결속하는 범위다.

> **후속 실측:** [실행 기록](SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md)에서 prepare03·실제 단일 적용·후검사·별도 G/S fullguard PASS를 확인했다. 아래 BLOCKED는 검토 당시의 적용 전 상태와 초기 중단 이력이다. 요청자는 계속 NOT VERIFIED이며 새 traffic/탐지·전체 SIEM/E2E/Release는 미인수다.

## 실제 확인한 범위

Sensor current boot는 `a736428e-4bc6-4b38-9529-8f357b86fb79`다. Suricata48708과 networkd39564의 `/proc/PID/exe`와 설치 파일의 inode·metadata·SHA가 각각 같고, cgroup과 unit PID/start가 일치한다. Suricata native binary는8.0.6·AF_PACKET이며 argv SHA `73eb5155ed7ddf4ff406f4f9e40dece2f5349abb0f831edb10d1b16297d6a087`, UID110과 ens38 관측이 이전 기준과 같다. 두 unit의 drop-in은 없고 NeedDaemonReload=no다.

Suricata binary/YAML·managed+custom4개 rule source·netplan·Suricata/networkd unit은 기존 봉인 증거의 원본 pin과 대조했다. networkd 실행 binary는 현재 설치 파일과의 일치를 확인한 것이며 과거 binary와 같다는 별도 주장은 하지 않는다. generated network3개와 tmpfiles의 기준값은 prepare에서 새로 검증해야 한다.

Journal은 networkd의06:12:19 UTC 기동, Suricata의06:14:58–06:15:00 UTC 정상 stop/start와 현재 invocation의 engine-start를 보여 준다. 서비스가 새로 기동된 뒤 보호 기록에는 옛 PID/start가 남아 있는 것이 직접 차단 원인이다. **시작 요청자·요청 의도는 NOT VERIFIED**이며 승인 유지보수/재부팅 때문이라고 쓰지 않는다. 주변 APT 이력의 시간적 인접성만으로 재시작 원인을 확정하지 않는다.

현재 Suricata startup journal의 Hyperscan cache 생성 경고도 보존한다. 이번 작업에서 cache·권한을 고치거나 configuration test/restart를 수행하지 않는다. runtime IPC의 native version/capture/loaded/failed/skip/iface 확인과 source 결속을 별도로 요구한다. 이 절차는 모든 룰의 loaded-memory bytes나 탐지 성공·cache 성능 인수가 아니다.

## 정확한 변경 후보

대상은 `/var/lib/soc-lab-web/20261124-01/state.json` 하나다. 원본 hash는 `b0d0d05d164aeb63526228e4e64f00ecbd04254aaf1ee4a061fe67c8ef1bf94d`이며 prepare/apply 직전에 다시 확인한다.

| 필드 | 원래 기록 | 검토한 현재 값 |
|---|---|---|
| Suricata MainPID | 25207 | 48708 |
| Suricata ExecMainStartTimestampMonotonic | 30304822135 | 56080935307 |
| networkd MainPID | 825 | 39564 |
| networkd ExecMainStartTimestampMonotonic | 13227266 | 55919616902 |

측정 이력에는 이번 source/proof hash와 `EVIDENCED_CURRENT_SERVICE_IDENTITY_RECONCILIATION`, requestor=NOT VERIFIED를 추가한다. generation13/ONLINE/finalized/unarmed와 그 밖 state/network/NFT/source 값은 유지한다. SSH PID·nftables·qdisc·주소·route 등 추가 차이가 생기면 거부한다. 기존 helper의 허용6필드나 reboot 예외를 가져오지 않는다.

## prepare·검증·적용·복구

1. 새 pinned wrapper의 prepare는 쓰기 없이 current boot/proc/unit/source14개·monitor 무L3·runtime IPC를 다시 관측한다. 새 proof와 원 state/candidate hash를 반환한다. 외부 source pin과 journal attestation은 운영자 검토 입력이며 self-authentication이 아니다.
2. 로컬 순수 검증기의 exact4field·mode/gen/armed·staleproof·boot/proc/source·입력 불변성 음성 시험을 통과한다. Root와 독립 검토자가 prepare 실제 결과를 대조한 뒤에만 apply한다.
3. apply는 기존 `.lock`의 소유/regular/nlink1·O_NOFOLLOW와 nonblocking exclusive lock을 확인한다. 원본 SHA·boot/proc/source와5분 이내의 검토 proof를 재검증한다. 원 controller SHA `359f4893a0c316b9c6f3dbd2a17050da8ef97dcd5c6040247651930da28cddcd`를 바꾸지 않는다.
4. 복사본의 정확한4개 필드와 측정 이력만 만들고 **원래 inputs/fullguard**로 후보를 먼저 검증한다. 새0600 원 state 복구 사본을 배타 생성하고 readback 전체 SHA를 확인한다. 적용 직전에 state/process/source를 다시 대조한다.
5. 소유 lock 안에서 직전 hash·identity를 확인한 atomic replace 후 원래 fullguard와 proc/source를 재검증한다. 이를 lock을 무시하는 외부 writer까지 막는 완전한 filesystem CAS라고 주장하지 않는다.
6. 후검사 실패 시 현재 state가 정확히 후보 hash일 때에만 원 bytes를 복원한다. 불명확한 다른 state는 덮어쓰지 않고 원본·후보·실패·backup을 보존한다. 소유 lock·실패 기록은 삭제하지 않는다.

이 작업의 firewall 적용·모드 전환·서비스 restart·route/sysctl/VM/버전 변경·새 공격/HEAD/capture는0이다. 성공 판정은 current guard 측정 정합화만이며 canonical 역사 원장9/5나 전체 SIEM/E2E/Release를 승격하지 않는다.

Status: BLOCKED — 검토서 작성 시점에는 prepare/적용 전. 실제 결과는 별도 실행 기록에 연결한다.

## 적용 전 조건 교정 이력

첫 prepare는 쓰기0·replace시도0으로 `SOURCE_OWNER_OR_PERMISSIONS_DIFFERS`에서 중단됐다. 모든 rule artifact를 root 소유로 요구한 wrapper의 가정이 비활성 `/etc/suricata/rules/local.rules`의 기존 metadata와 충돌했다. 현재 수집과 두 역사 private receipt에서 같은 path/2620B/SHA `bc6bf9c37423c27b07210c85999dc78f771df58c41751f0f660bb6158dfd19e7`·UID110/GID110/0644를 확인했다. 역사 nlink는 미기록이며 current nlink1을 별도로 요구한다.

파일을 chmod/chown하거나 다른 nonroot source를 포괄 허용하지 않는다. 정확한 이 비활성 경로의 bytes/hash/metadata만 pin하고, 승인 YAML hash와 현재 argv hash가 그대로여서 이 파일이 active rule 목록에 들어 있지 않다는 조건을 함께 검사한다. 다른 모든 source의 root 소유·group/other 비쓰기 조건은 유지한다. 첫 실패와 후속 fixture/코드·시험은 별도 보존하며 새 prepare가 통과하기 전 적용하지 않는다.

두 번째 prepare도 쓰기0·replace시도0으로 `UNIQUE_SURICATA_SOCKET_REQUIRED`에서 중단됐다. 읽기 전용 kernel/FD 수집에서 실제 bind 이름은 `/var/run/suricata/suricata-command.socket`이고, root 소유 `/var/run -> /run` 별칭을 통해 같은 filesystem socket(dev25/inode8821, UID/GID110/0660)을 가리킴을 확인했다. 단일 STREAM listener의 kernel socket ID775332는 PID48708의 FD에 있다. filesystem inode와 kernel socket ID를 같은 숫자로 비교하지 않는다. YAML에는 filename이 명시되지 않아 이것은 runtime 발견값이다.

실제 bind 이름·root 별칭 target·directory/socket metadata와 단일 listener의 type/flags/state·정확한 PID FD 소유를 검증하고 IPC 전후 identity를 대조한다. 일반 symlink나 다른 소켓을 포괄 허용하지 않으며 실제 socket/config를 바꾸지 않는다. 후속 readonly IPC에서8.0.6 RELEASE/AF_PACKET_DEV/workers/ens38 하나/52601 loaded·0 failed·0 skipped·빈 failed 목록도 확인했다. 이는 전체 룰 탐지·cache 성능 인수가 아니다.
