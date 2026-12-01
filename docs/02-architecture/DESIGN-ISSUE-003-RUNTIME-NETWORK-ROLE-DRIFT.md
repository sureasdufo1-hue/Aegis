# DESIGN-ISSUE-003 — SSH 실측 환경과 승인 네트워크 역할 불일치

작성일: 2026-11-24 (Asia/Seoul)  
Status: BLOCKED — SOURCE-OF-TRUTH CONFLICT  
Decision: KEEP_APPROVED_BASELINE. 이 문서는 신규 ADR 또는 전환 실행 승인이 아니다.  
Evidence: [EV-NET-002](../../evidence/EV-NET-002/metadata.md)

최신 후속(2026-11-24 12:16 KST): [EV-NET-009](../../evidence/EV-NET-009/metadata.md)에서 gateway/sensor의 owned input/forward/output 6개 chain을 Default Deny로 강화하고 현재 주소의 12개 허용·거부 시험과 named drop counter, 영구 파일 저장·owned timer/service/job 정리를 검증했다. D의 현재 프로파일 단위만 PASS다. 최초 DNS/probe 실패와 수동 원복은 [TRB-009](../09-troubleshooting/TRB-009-VMWARE-FIREWALL-TRIAL.md)에 보존했다. 고정 주소 차이·승인 `.10.10` 관리/SIEM 경로, 제거 조건을 둔 NAT 관리/기존 Agent 예외가 남아 최종 GATE-FW-01은 BLOCKED다. NET/MIRROR 및 IDS 의존 gate도 BLOCKED로 유지한다. 아래 ACCEPT·FW FAIL은 이전 시점 기록이다.

최신 후속(2026-11-24 11:11 KST): [EV-NET-008](../../evidence/EV-NET-008/metadata.md)에서 gateway로 `.20.1/.30.1` 라우팅을 이전하고 sensor의 무L3 monitor·forwarding0, 관리 재접속과 현 주소 ping3/3을 실측했다. 역할 이전 C 단위만 PASS다. 전환 중 NAT DHCP 재취득·검증 중단과 owned unit stop 오류는 보존했고, 원래 가드 재검증·unit/job 부재를 확인했다. 주소 차이·Default Deny·패시브 동일 흐름·관리/SIEM 경로는 남아 있어 이 전체 issue를 해소하지 않는다. 아래 과거 역할 불일치는 당시 상태다.

최신 후속(2026-11-24 10:08 KST): [ADR-013](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)으로 하이퍼바이저 선택은 VMware로 해결했다. 아래 Hyper-V 복원안·switch 단절 설명은 당시 기록이며 추가 실행하지 않는다. [EV-NET-006](../../evidence/EV-NET-006/metadata.md)에서 4대 게스트·gateway/sensor ACCEPT 정책·sensor 라우터 역할을 재조회하고 `.50→.100` ping 3회와 양단 PCAP 6패킷을 대조했다. AS-IS 라우터 경로 smoke만 PASS이며 firewall FAIL, 패시브 NET/MIRROR BLOCKED다. 주소·라우팅 역할·무L3 monitor 문제는 남아 있다. 다음 변경 단위는 [VMware 역할 복원 실행서](../04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)를 따른다.

최신 후속(2026-11-24 09:13): [EV-NET-004](../../evidence/EV-NET-004/metadata.md)의 승인3switch/host 관리 주소와 [EV-NET-005](../../evidence/EV-NET-005/metadata.md)의 기존7NIC 연결을 복원·재검증했다. 기존 VM ID/Saved·보호 메타데이터는 유지했다. 아래 표의0switch/7미연결은 최초 시각의 관측으로 보존한다. VMware guest 역할·주소·ACCEPT 정책, Hyper-V guest OS/부팅·무L3·패킷 가시성은 아직 해결/검증하지 않았다. 기준선 변경 ADR을 발행하거나 이 전체 issue를 해소한 것으로 표시하지 않는다.

후속: 07:01 KST에 사용자 예외 허용 후 호스트 `.10.1` 자기주소를 두 저장소에서 정리하고 보조 SSH 경로를 검증했다([EV-NET-003](../../evidence/EV-NET-003/metadata.md)). 아래 표는 변경 전 최초 실측이다. HOST 여섯 항목의 후속 검토는 [EV-HOST-011](../../evidence/EV-HOST-011/metadata.md)에 있으며 Storage는 BLOCKED다. 아래의 switch/NIC/게스트 역할·방화벽 문제는 아직 복원하지 않았다.

## Original Design

AGENTS.md 4~8/11절: Hyper-V의 4 VM과 3 vSwitch, gateway의 3개 존 라우팅, attacker `10.77.20.20`, victim `10.77.30.20`, sensor `10.77.10.20`과 무L3 monitor NIC, passive capture, Default Deny. Suricata/Snort/Wazuh와 고정 버전은 유지한다.

## Observed Problem

2026-11-24 SSH와 관리자 읽기 전용 수집을 완료했다. 사용자가 알려준 계정·주소는 관측 대상 지정으로 사용했으며 기준선 변경 승인으로 해석하지 않았다.

| 항목 | 승인 기준 | 이번 실측 |
|---|---|---|
| 실행 환경 | Hyper-V 4 VM | SSH 게스트 4대 모두 `systemd-detect-virt=vmware`; 별도 Hyper-V 4대는 같은 기존 ID / Gen2 / Saved |
| 가상 네트워크 | 승인 vSwitch 3개와 NIC 7개 연결 | Hyper-V 승인 vSwitch 0개, NIC 7개 모두 SwitchName=null |
| 관리 호스트 | 승인 관리 인터페이스의 `10.77.10.10/24` | 해당 Hyper-V 주소·피해망 경로 없음; Windows는 gateway 주소 `10.77.10.1`을 자체 보유 |
| gateway | MGMT/ATTACK/VICTIM 각 `.1` | `ens33=192.168.111.140`, `ens37=10.77.10.1`; 두 내부망은 sensor `.10.20` 경유 |
| sensor | MGMT + 무IP monitor, passive | `ens33=.10.20`, `ens37=.20.1`, `ens38=.30.1`, IPv4 forwarding=1; 3 NIC 모두 IPv4/IPv6 link-local 보유 |
| attacker/victim | `.20.20` / `.30.20` | `.20.50` / `.30.100`; 각 다음 홉은 sensor의 `.1` |
| 방화벽 | Default Deny + 명시 허용 | gateway와 sensor filter input/forward/output 모두 ACCEPT, filter rule 0개 |

Gateway의 추가 3 rule은 세 Lab 대역의 `ens33` 출구 MASQUERADE다. NAT 규칙은 접근제어 규칙이 아니다. 이 정책 관측은 실제 외부 도달성·Attack→MGMT 접속 성공을 시험했다는 뜻은 아니다.

## Root Cause

실행 중인 VMware 환경은 sensor가 내부 라우터인 별도 프로파일이다. 승인 Hyper-V 구성에는 스위치·NIC 연결이 없다. 따라서 단순히 SSH가 열리거나 sensor에서 패킷이 보이는 것으로 승인 패시브 미러링을 입증할 수 없다. 이러한 구성을 만든 경위·승인 여부는 추정하지 않는다.

## Proposed Change — 다음 변경 단위

1. **현재 상태 보존:** 이번 네트워크·방화벽 원문은 ignored runtime에 보존했다. 기존 Hyper-V 복구 사본의 원본/사본 32쌍을 재해시해 모두 일치했다. 이는 실제 복구·OS 설치·부팅 성공의 증명은 아니다. VMware VM과 Hyper-V Saved 상태는 변경하지 않았다.
2. **전환 진입 조건:** 관리 주소의 호스트 자기소유 충돌과 겹치는 대역의 선택 경로, 현재 VMware workload·관리 접속 영향, 콘솔 복구 경로, 실제 용량/메모리를 확인한다. 사용자의 VMnet 재설정 제외 지시를 유지하며 해당 충돌을 임의 변경으로 해소하지 않는다. 기존 [복구 절차](../04-deployment/RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)와 [한정 예산](../04-deployment/BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)을 따른다.
3. **승인 Hyper-V 네트워크 복원:** 진입 조건 해소 후 Internal `soc-vsw-mgmt`, Private `soc-vsw-attack`/`soc-vsw-victim`을 정확히 생성·검증하고 기존 7 NIC를 아래 표대로 연결한다. 동일 이름/다른 종류나 다른 설정을 자동 삭제·교체하지 않는다. 기존 VM ID·디스크·Saved 상태를 임의 재등록/삭제하지 않는다.
4. **게스트 역할 복원:** 별도로 검증 가능한 부팅/관리 경로를 확보한 후 실제 Linux 인터페이스를 관측한다. Gateway에 세 `.1`, attacker/victim에 승인 `.20`, sensor에는 MGMT와 무L3 monitor만 사용한다. 현재 VMware sensor의 주소/forwarding부터 제거하면 관리 접속을 끊으므로 현 환경에 먼저 적용하지 않는다.
5. **순서대로 실측:** Connectivity→Routing→Default Deny firewall(`nft -c -f` 후 적용·재시험)→Hyper-V mirroring→monitor 무L3·같은 `.20→.20` tcpdump/PCAP·SHA. 이 선행 gate 전에는 IDS/SIEM을 배포·재시작하거나 PASS로 올리지 않는다.

| 기존 Hyper-V NIC | 승인 연결 | Mirror |
|---|---|---|
| soc-attacker / nic-attack | soc-vsw-attack | None |
| soc-gateway / nic-mgmt | soc-vsw-mgmt | None |
| soc-gateway / nic-attack | soc-vsw-attack | None |
| soc-gateway / nic-victim | soc-vsw-victim | None |
| soc-victim / nic-victim | soc-vsw-victim | Source |
| soc-sensor / nic-mgmt | soc-vsw-mgmt | None |
| soc-sensor / nic-monitor | soc-vsw-victim | Destination |

## Requirement Impact

요구·이름·주소·역할·버전 변경 없음. 기준선 복원에는 새로운 아키텍처 ADR이 필요하지 않다. VMware·현재 `.50/.100`·라우팅 sensor를 최종 기준으로 채택하려면 명시적인 승인 ADR이 필요하며, 현재는 그 결정을 내리지 않았다.

## Security Impact

현재 Default Deny 미충족은 FAIL이다. 이를 진단 목적으로 새로 허용하거나 완화한 것이 아니다. 패시브 센서에서 라우터 역할을 제거하는 작업은 현 접속 의존성 때문에 단독 실행하지 않는다. 관리 주소 충돌·방화벽 검증 실패·복구 경로 미확보 중 하나라도 있으면 적용을 중단한다.

## Test Impact

SSH 인증 4대, gateway/sensor의 root 읽기 조회, Hyper-V 관리자 조회는 실제 출력·해시로 기록했다. 실제 패킷 왕복·미러링 수신·Suricata/Snort/Wazuh 시험은 아직 수행하지 않았다. 원본 수집 성공 PASS와 구성 FAIL/전체 BLOCKED를 구분한다.

## Migration Impact / Rollback

이번 작업은 게스트·VM·vSwitch·호스트 주소/경로·방화벽을 변경하지 않았다. 임시 SSH 포워딩은 loopback에만 바인딩하고 수집 후 종료했다. 후속 변경은 각 단위의 변경 전 값을 보존하고, 그 단위에서 새로 만든 대상만 원복한다. 기존 VM 삭제·Saved 상태 제거·체크포인트 병합·전체 IPv4 삭제·기존 switch 교체를 원복 방법으로 사용하지 않는다.

Gate: 현재 VMware firewall 구성 FAIL; 승인 Hyper-V mirror 구성 FAIL; GATE-NET-01 및 이후 의존 작업 BLOCKED. source 정합화·계획·복구 파일 해시만으로 runtime gate를 승격하지 않는다.
