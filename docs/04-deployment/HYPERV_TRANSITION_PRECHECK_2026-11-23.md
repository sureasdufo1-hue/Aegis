# Hyper-V 전환 전 보존·용량·의존성 확인

작성일: 2026-11-23 (Asia/Seoul). 범위: WP-03 후속 실사 / WP-04 준비. 승인 아키텍처·주소·버전은 유지한다. 단위A의 파일 사본은 후속 실행 절을 참조한다. 주소·네트워크 전환 단위B/C는 아직 적용하지 않았다.

> 최신 준비 결과: [EV-HOST-006](../../evidence/EV-HOST-006/metadata.md). 사용자가 VMnet10의 Lab 전용·일시 재연결 가능 범위를 확인했다. 이 조건은 해소됐으며 다시 소유자 미확인으로 보류하지 않는다. [복구 절차](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md), [정확한 VMnet10 변경/원복 단위](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md), [한정 P0 예산](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)을 다음 실행 기준으로 사용한다. 원본4VM은 계속 Saved이며 실제 주소·스위치 변경은 미실행이다.

> 후속 실행: [EV-HOST-005](../../evidence/EV-HOST-005/metadata.md)에서 단위A의 파일 사본을 실제 확보했다. I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516 아래32개 파일의 원본/사본 전후 해시와 사본 VHD 부모 해석·사용 가능성을 검증했다. 실제 복원/부팅과 단위B/C의 주소·네트워크 변경은 미실행이다. 최신 영향 범위와 공간 대안은 [VMnet10 영향표](VMNET10_CHANGE_IMPACT_2026-11-23.md), [저장소 해결안](STORAGE_REMEDIATION_2026-11-23.md)을 사용한다. 아래20:38 관측과 계획은 당시 근거로 구분한다.

## 1. 이번에 해소한 항목

[EV-HOST-004](../../evidence/EV-HOST-004/metadata.md)의 관리자 읽기 전용 조회50건이 성공했다. VM4대는 조회 전후 같은 ID / Saved 상태이며, 각 VM에 Standard 체크포인트1개가 있다. 현재 AVHDX는 각 부모 Dynamic VHDX로 이어진다. 현재 연결4개와 체크포인트 연결4개의 총8개 시작점에서 `Test-VHD=True`를 관측했다.

이는 Microsoft가 정의한 [VHD 체인 사용 가능성 검사](https://learn.microsoft.com/en-us/powershell/module/hyper-v/test-vhd?view=windowsserver2025-ps)의 결과다. 게스트 파일시스템·부팅·Saved 상태 재개·백업 복구 시험은 아니다. [Get-VMSnapshot](https://learn.microsoft.com/en-us/powershell/module/hyper-v/get-vmsnapshot?view=windowsserver2025-ps)으로 얻은 체크포인트의 ID/종류/시각/연결 디스크를 근거로 사용하고, 표시 이름으로 생성 원인을 추론하지 않는다.

승인 VM 경로의 보존 대상32개 파일 길이 합계는146,914,036bytes다. 그중 VHDX/AVHDX8개는32MiB, 구성/저장 상태24개는113,359,604bytes다. 현재 파일 길이는 VM의 최대 가상 용량166GiB와 구분한다. 원본 내용 복사·복구 시험은 수행하지 않았다. 메타데이터 목록이 백업을 대신하지 않는다.

4대 모두 `AutomaticCheckpointsEnabled=True`다. 재개 과정에서 새 차등 디스크가 생길 수 있으므로 기존 한 세대 체인만으로 장래 증가량을 확정하지 않는다. 자동 체크포인트 설정은 변경하지 않았다.

## 2. 현재 남은 조건

| 항목 | 결과 | 남은 작업 |
|---|---|---|
| 조회된 VHD 체인의 사용 가능성 | PASS | 검사한8개 시작점에 한정. 복구/부팅으로 승격하지 않음 |
| 파일 복구 사본 | PASS | 후속 EV-HOST-005의32파일 해시·8개 사본 체인 검증. 원본 경로/VM ID 기준 파일 보존 범위 |
| Saved 상태/백업 복구 | BLOCKED | 실제 import·경로 재배치·Saved 상태 재개·게스트 부팅/복구 시험 미수행 |
| 저장소 운영 예산 | BLOCKED | 최신 여유/할당량·구체적인 처리 후보는 EV-HOST-005 저장소 해결안 참조. 운영 증가/보존 공간과 실제 수집량은 미확정 |
| VMnet10 전환 준비 | BLOCKED | 후속 EV-HOST-006의 Lab 전용·재연결 허용 확인과 EV-HOST-007의 native GUI 현재값 확인은 확보. 남은 조건은 한 항목 Apply 영향 범위와 실제 전환 검증 |
| 승인 스위치/미러 | FAIL | 승인 스위치3개 없음, Lab NIC7개 SwitchName=null |
| 같은 흐름 패킷 가시성 | BLOCKED | 게스트 NIC/L3·라우팅·Default Deny·tcpdump 미시험 |

EV-HOST-004의 저장소 수치는20:38 KST의 스냅샷이다. 당시 [예산안](STORAGE_PRESERVATION_BUDGET_2026-11-23.md)은 실측과 가정·정책 충돌을 구분한다. 문서상의 용량 예시는 이미 승인된 운영 최소 용량 또는 정리/이전 지시가 아니다. C:/I: 여유를 합산하지 않는다. 수집량·보존기간 매핑을 확인하기 전 PCAP/로그 보존을 임의로 줄이지 않는다.

## 3. 보존 단위 A — 현재 상태와 복구 지점

대상은 EV-HOST-004의 `vm_summary` 및 각 PRESERVATION-FILES 목록에 있는 정확한 VM4대·체크포인트4개·부모/자식 디스크·구성/저장 상태 파일이다. 신규 VM을 생성하거나 기존 VM을 제거하는 rollback을 사용하지 않는다.

1. 사본 대상 볼륨·디렉터리·필요 용량을 확정한다. 같은 물리 Disk0의 C:/I: 파티션 간 사본은 디스크 장치 장애에 대한 독립 백업이 아님을 구분한다.
2. 원본의 VM ID/상태·체크포인트 ID·연결 디스크 경로·길이·시각이 이번 목록과 같은지 재조회한다. 차이가 있으면 사본 범위를 다시 계산한다.
3. 사본을 만들 때 원본/사본 해시와 파일 목록을 대조하고, 원본 길이/시각·VM 상태의 전후 변화를 확인한다. VM 메모리/디스크 내용이 포함될 수 있으므로 Git ignored 로컬 보존 영역에 두고 저장소에는 manifest/해시만 남긴다.
4. 복구는 사본과 ID/체크포인트 체인의 일관성을 확인하는 별도 절차로 검증한다. 사본 존재·Test-VHD 결과만으로 restore PASS를 주지 않는다.

후속 EV-HOST-005에서 사본 위치를 확정하고32개 파일146,914,036bytes를 실제 복사했다. 새 대상 폴더는 현재 사용자/SYSTEM/Administrators로 접근을 제한했고, 원본·사본의 전후 SHA-256이 모두 같았다. 원본 VM 상태·ID·체크포인트·NIC·디스크 연결·파일 목록/길이/시각도 전후 같았다. 사본의8개 VHD 시작점은 사본 내부 부모를 해석하고 Test-VHD=True였다.

사본은 원래 C:\SOC-Lab\vm 경로와 VM ID에 근거한 파일 보존용이다. VMCX import·경로 재배치·Saved 재개·부팅 복구는 미시험이다. C:/I:는 같은 물리 Disk0이므로 독립 장애 영역 백업은 아니다. Saved State 제거, 체크포인트 삭제/병합, 디스크 마운트/복구/확장/이전은 실행하지 않았다.

## 4. 전환 단위 B — VMnet10의 주소 점유 해소

현재 VMnet10의 정확한 adapter·MAC·10.77.10.1/24·route/interface metric·서비스/설정 참조는 [VMnet10 후속 증거](../../evidence/EV-HOST-004/vmnet10-followup.json)에 둔다. 인코딩을 수정해 조회된 사용자 inventory 결과와 다른 사용자/미등록 VM의 미확인 범위를 구분한다.

후속 EV-HOST-005에서 알려진 VMware root의 VMX20개를 읽었고 명시적 VMnet10 설정은 없었다. 그러나10.77.10.1에 System TCP139 및 UDP, Windows 서비스/앱 UDP 엔드포인트가 실제 바인딩되어 있었다. IPv6·8개 route·16개 binding도 관측했으므로 어댑터 비활성화와 IPv4 점유 해소를 같은 작업으로 취급하지 않는다. 관리자 방화벽 필터 조회도 보완했지만 전체 규칙 조건/실제 트래픽 허용 여부를 검증한 것은 아니다. 정확한 범위·시각은 최신 영향표와 JSON을 따른다.

주소/어댑터 변경 전에 영향 workload·소유 범위·현재 관리 재접속 경로를 확정하고, 영향을 받는 설정 사본과 정확한 이전 값을 준비한다. 현재 조회 결과만으로 VMnet10 삭제·비활성화가 안전하다고 선언하지 않는다. 기존 NAT/DHCP 서비스는 다른 세그먼트에 영향을 줄 수 있으므로 통째로 중단하는 방법을 전환 단위로 삼지 않는다.

변경이 필요하다면 정확한 대상 adapter의 변경 전후 값과 복구 방법을 한 단위로 작성한다. 승인 Lab의 CIDR/고정 주소를 충돌 회피용으로 바꾸지 않는다. 현재 이 단위는 미실행이다.

후속 사용자 확인으로 VMnet10 Lab 전용·일시 재연결 허용 범위는 확보됐고, [EV-HOST-007](../../evidence/EV-HOST-007/metadata.md)에서 관리자 GUI 현재값도 확인했다. 이 문서의 앞선 의존성 미확인 기록을 소유자 승인 재요청 사유로 반복하지 않는다. [정확한 전환 단위](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)의 host 연결 한 항목 Apply 영향은 아직 미검증이며, 실제 주소 전환은 실행하지 않았다.

## 5. 전환 단위 C — 승인 스위치와 기존 NIC 연결

보존·용량·주소 의존성이 해소된 뒤 승인된 스위치3개를 구성하고 **기존 VM의 정확한 NIC**를 연결한다. 현재 관측한 다른 스위치2개는 보존한다. 다음 표는 적용 대상이며 적용 결과가 아니다. 실제 MAC은 EV-HOST-004의 NICS 관측과 대조한다.

| VM / NIC | 현재 SwitchName | 대상 Switch / Type | Mirror |
|---|---|---|---|
| soc-attacker / nic-attack | null | soc-vsw-attack / Private | None |
| soc-gateway / nic-mgmt | null | soc-vsw-mgmt / Internal | None |
| soc-gateway / nic-attack | null | soc-vsw-attack / Private | None |
| soc-gateway / nic-victim | null | soc-vsw-victim / Private | None |
| soc-victim / nic-victim | null | soc-vsw-victim / Private | Source |
| soc-sensor / nic-mgmt | null | soc-vsw-mgmt / Internal | None |
| soc-sensor / nic-monitor | null | soc-vsw-victim / Private | Destination |

Host MGMT는10.77.10.10/24, gateway는MGMT10.77.10.1 / ATTACK10.77.20.1 / VICTIM10.77.30.1이다. attacker10.77.20.20, victim10.77.30.20, sensor MGMT10.77.10.20, monitor는NO L3다. 게스트 인터페이스 이름은 실제 MAC으로 식별하며 eth0/eth1 같은 이름을 추정하지 않는다.

복구는 이 전환 단위에서 만든 스위치·host 설정과 연결한 정확한7개 NIC의 이전 값에 한정한다. 기존 VM 제거·디스크 삭제·비Lab 스위치 변경을 복구로 사용하지 않는다. 연결 복구가 필요하면 원래 SwitchName=null 및 관측한 mirror 값을 사용한다. 디스크/Saved 상태 복구는 단위A의 별도 검증 절차를 따른다.

## 6. 적용 후 검증 순서

HOST 보존/용량/의존성 → Connectivity → Routing → Firewall → Mirroring → Sensor tcpdump 순서다. Firewall은 Default Deny, Attack→MGMT 금지, 승인된 Wazuh 관리 경로만 허용하며 `nft -c -f` 검증과 기존 정책 복구 사본을 선행한다. monitor에는 IP를 부여하지 않는다.

`10.77.20.20→10.77.30.20`의 같은 시험 흐름을 victim과 sensor에서 식별하고 tcpdump 원문/PCAP/해시를 연결한 뒤 GATE-NET-01을 판단한다. 보이지 않으면 FAIL, 미시험이면 BLOCKED다. 그전에는 Suricata·Snort·Wazuh 의존 배포를 진행하지 않는다.

미해결 소스 충돌은 [DESIGN-ISSUE-002](../02-architecture/DESIGN-ISSUE-002-APPROVED-PROFILE-RECONCILIATION.md)에 유지한다. 이 문서는 ADR 승인을 대체하거나 기존 기준선을 변경하지 않는다. 이번 구간의 Phase Result는 EV-HOST-004에 기록한다.
