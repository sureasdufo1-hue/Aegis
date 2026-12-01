# EV-NET-008 — gateway 라우팅 이전과 sensor 무L3 역할 전환

Evidence ID: EV-NET-008  
Requirement: AGENTS §4/5/7/11의 gateway 라우팅 경계·sensor 관리/monitor 분리와 객관적 검증  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [역할 복원 실행서](../../docs/04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)  
Implementation Phase: A 새 NIC 대응 확인 / C 역할 이전. D 방화벽·E 패시브 전달은 미실행  
Test: MAC/interface 대응, 격리 Netplan generate, 단일 주소 소유권 이전, 새 SSH 인증, 경로·ARP·ICMP 검증, 최종 설정 해시·timer/job 확인  
Scenario: VMWARE-ROLE-HANDOVER-20261124 / AS-IS-ROUTING-ICMP-48124  
Timestamp: NIC VMX 조회 2026-11-24 10:35:33 KST, 주소 이전 10:57 KST, 새 경로 ping 11:03 KST, 최종 읽기 검증 11:11:08–11:11:25 KST  
Component: soc-gateway / soc-sensor / soc-attacker / soc-victim  
Expected: `.20.1/.30.1`을 gateway가 소유·라우팅, sensor monitor 무L3·forwarding0, 관리 경로 유지  
Actual: 아래 실측과 일치. 현 `.50→.100` ping 3/3, 양 끝점 next-hop MAC이 새 gateway MAC과 일치  
Result: **PASS — 이번 역할 이전·재접속·현 주소 라우팅 단위에 한정**. 전체 후속 단계는 **BLOCKED**  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 이번에는 새 PCAP·IDS 탐지 시험을 하지 않음  
Git Commit: 미커밋. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 실제 변경

사용자가 gateway NIC 두 개 추가를 완료했다고 알렸다. VMX와 게스트에서 새 MAC을 확인했으며 기존 LAN segment ID를 그대로 사용했다. RED_NET은 gateway `ens38 / 00:0c:29:1f:df:50`, BLUE_NET은 `ens39 / 00:0c:29:1f:df:5a`다. agent가 VMX·VMnet·VM 전원을 변경한 작업은 없다.

| 대상 | 적용 후 실측 | 범위 |
|---|---|---|
| gateway ens33 | NAT `192.168.111.140/24` | DHCP/default 유지. 전환 중 재취득이 있어 무중단으로 표기하지 않음 |
| gateway ens37 | MGMT `10.77.10.1/24` | 관리 주소 유지 |
| gateway ens38 | ATTACK `10.77.20.1/24`, UP | sensor에서 소유권 이전 |
| gateway ens39 | VICTIM `10.77.30.1/24`, UP | sensor에서 소유권 이전 |
| gateway 경로 | `.20/24 → ens38`, `.30/24 → ens39` | 기존 `via 10.77.10.20` 경로 2개 제거. IPv4 forwarding=1 |
| sensor ens33 | MGMT `10.77.10.20/24`와 기존 IPv6 link-local | default `.10.1`·관리 경로 유지 |
| sensor ens37 | DOWN, IPv4·IPv6 주소 없음 | 기존 ATTACK NIC는 보존하고 사용 해제 |
| sensor ens38 | UP, IPv4·IPv6/link-local 주소 없음 | DHCP4/6·RA·link-local 비활성인 monitor |
| sensor forwarding | IPv4=0, IPv6=0 | runtime·영구 sysctl 설정 반영 |
| attacker / victim | `.20.50` / `.30.100` | 끝점 주소와 default `.1` 유지 |

gateway의 NAT NIC는 전환 관리용으로 남아 있고 sensor의 미사용 NIC도 물리적으로 존재한다. 완성된 최종 NIC 개수·관리 배치로 소급 승인하지 않는다. 기존 SIEM·OS·버전 기준 차이도 이 작업으로 변경하지 않았다.

## 보존·구문검증·적용 순서

기존 [게스트 설정 사본40개](../EV-NET-007/metadata.md)에 더해 새 NIC 이후 gateway/sensor 설정26개와 gateway VMX 사본을 별도 ignored runtime에 보존했다. root 보호 작업 경로는 각 guest의 `/var/lib/soc-lab-transition/20261124-role-01/`이다. 원본·후보 YAML, 생성 unit, sysctl 값·link 상태·해시를 보존했다. 이는 설정 사본이며 전체 VM 디스크 백업·실제 전체 복구 시험을 의미하지 않는다.

1. frozen helper SHA `ac5ac552ba5e93c72855beddcd5ceb652d47be9b95d9a22b28cec38d22029e00`를 검토·고정했다. 두 게스트 후보 모두 **격리 root에서 `netplan generate` exit0**이었다.
2. sensor에서 두 `.1` 주소와 monitor의 모든 L3 주소를 제거했다. IPv4/IPv6 forwarding을 끄고 관리 NIC는 보존했다.
3. 별도 post-command 주소 조회에서 sensor의 모든 NIC에 두 `.1`이 없고 ens37/ens38에 주소가 전혀 없음을 확인했다. 이 관측의 해시를 coordinator confirmation에 연결한 뒤에만 gateway claim을 시작했다.
4. gateway 단독600초 safe-rollback timer를 등록하고 새 NIC에 두 `.1`을 부여했다. sensor의 자동 주소 재추가 timer는 만들지 않았다. 원복이 필요하면 gateway 주소 부재 확인→sensor 복구→gateway의 과거 경로 복구 순서를 사용하도록 준비했다.
5. gateway claim 첫 검사는 NAT 주소 일시 소실로 **BLOCKED**였다. 원래 가드를 유지한 검증-only 재확인에서 역할·NAT 주소·경로·source/unit 해시가 일치한 뒤 로컬 상태를 정합화했다. 네트워크 설정을 다시 적용하거나 가드를 완화하지 않았다.
6. 새 SSH transport로 gateway NAT와 sensor MGMT에 인증했다. gateway의 두 단일 대상 ping으로 새 zone 경로를 확인하고 끝점의 새 next-hop MAC을 관측했다.
7. 역할·라우팅 검증 후 timer를 중지했다. 첫 stop은 이미 unloaded인 transient service 때문에 BLOCKED로 기록됐다. 별도 원래 가드 재검증과 unit/job 조회로 두 unit의 `not-found/inactive/dead`, service PID0·실행 시각0, job0을 확인해 정합화했다. timer를 재등록·연장하지 않았다.
8. 원래600초 만료 시각 이후인 **11:11 KST**에 두 guest를 다시 읽었다. gateway 소유권·sensor 무L3/forwarding0·최종 파일 해시가 유지됐다. 임시 SSH 포워딩은 종료했다.

최초 BLOCKED 두 건은 삭제하거나 PASS로 덮어쓰지 않았다. 원문·재검증 결과는 별개로 [machine-readable review](role-transition-review.json)에 연결했다. **실제 자동 원복은 실행하지 않았고** owned service의 실행 시각도0이다. timer 등록·정지 확인을 실제 원복 성공으로 확대하지 않는다.

## 라우팅·서비스 검증

attacker의 다음 명령은 한 번 실행되어 요청3/응답3·손실0%·exit0을 반환했다.

```text
ping -n -c 3 -W 2 -w 8 -e 48124 -p 534f432d524f4c452d4d4f5645 10.77.30.100
```

- attacker `.20.1` next-hop MAC: `00:0c:29:1f:df:50` — 새 gateway RED_NET MAC.
- victim `.30.1` next-hop MAC: `00:0c:29:1f:df:5a` — 새 gateway BLUE_NET MAC.
- sensor Suricata: 변경 전·최종 **PID50025 / active / running**. IDS 설정·재시작 명령은 실행하지 않았다.
- victim Agent: 최종 active, `10.77.10.30:1514/TCP` established. 이전 관측과 TCP source port가 달라 연결 재수립이 관측되며 무중단을 주장하지 않는다. Manager→Indexer→Dashboard 추적은 미실행이다.

이는 **attacker→gateway→victim의 현재 주소 라우팅** 증거다. sensor에서 제3자 유니캐스트를 실제 캡처한 증거가 아니며 이전 EV-NET-006의 router PCAP을 새 패시브 증거로 바꾸지 않는다.

## 구성 사본과 영향

아래 파일은 실제 staged bytes와 최종 guest SHA가 일치하는 비밀 없는 구성 사본이다. 저장소의 범용 `eth0/1/2` 예제를 덮어쓰지 않았다.

| 파일 | 실제 guest SHA-256 |
|---|---|
| [gateway-netplan.yaml](gateway-netplan.yaml) | `e92024260fa87b12ea217aca1904c9dcbc313955617cabad4c6a29bdc6e6a1a1` |
| [sensor-netplan.yaml](sensor-netplan.yaml) | `a13abb8d634584def6d68ae4ed06aaee168e8ebe7f59032b004064b91bfd9a2d` |
| [sensor-sysctl.conf](sensor-sysctl.conf) | `3f1ef58d84a2ae1271327e7c84454aa038d05c97f6a54c8a3965a837c3d3fbd0` |

gateway NAT·sensor MGMT의 생성 unit bytes/mode/mtime는 전후 일치했다. 그러나 networkd 재구성 중 gateway NAT에서는 **01:57:43 UTC lease lost → 01:57:44 UTC 같은 주소 재취득**이 실제 journal에 있다. unit 보존만으로 무재구성·무중단을 보장할 수 없다. [TRB-008](../../docs/09-troubleshooting/TRB-008-VMWARE-ROLE-SETTLEMENT.md)에 조치·한계를 기록했다.

재부팅 후 동작·완전 원복은 NOT VERIFIED다. `.20.20/.30.20`과 현 `.20.50/.30.100` 차이, Windows `.10.10` 관리 경로와 기존 Agent `.10.30` 대상도 미결이다. 현재 firewall은 기존 ACCEPT 정책이며 새 정책을 적용하지 않았다.

## Phase Result

Phase: VMware gateway/sensor 역할 이전 C  
Status: **PASS — 현재 주소 역할·재접속·라우팅 단위만**. 전체 후속 단계 **BLOCKED**

### Completed

- gateway로 두 `.1`과 라우팅을 이전하고 sensor를 관리+무L3 monitor 역할로 전환.
- 후보 구문검사, source/생성 unit 해시, 새 SSH, route/ARP·ping 검증 및 owned timer 정지 확인.

### Runtime Values

- gateway: ens38 `.20.1`, ens39 `.30.1`, forwarding4=1.
- sensor: ens33 `.10.20`, ens37 DOWN/무주소, ens38 UP/무주소, forwarding4/6=0.

### Tests

- 두 후보 Netplan 격리 generate exit0.
- 전체 원래 invariant 재확인 및 최종 source/보호 unit 검증 PASS.
- 실제 current-endpoint ping3/3·next-hop MAC 교체 확인 PASS.
- 최초 claim·stop BLOCKED는 보존; 후속 검증-only 정합화 PASS.

### Evidence

- EV-NET-008 review, 구성 사본3개, 해시 원문28개, [TRB-008](../../docs/09-troubleshooting/TRB-008-VMWARE-ROLE-SETTLEMENT.md).

### Issues

- Default Deny, canonical 주소, 실제 패시브 가시성, host 관리/SIEM 경로는 남아 있다.

### Changes

- 두 guest Netplan, sensor sysctl 및 대상 runtime link/address/route 변경.
- VM 전원·VMnet·VMX·끝점 주소·방화벽·IDS/SIEM 구성 변경0건.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

| Gate | Result | 근거 |
|---|---|---|
| GATE-FW-01 | FAIL | 기존 ACCEPT 정책 |
| GATE-NET-01 / GATE-MIRROR-01 | BLOCKED | canonical 끝점·패시브 동일 흐름 PCAP 미시험 |
| GATE-SURI-01 및 후속 IDS/SIEM | BLOCKED | 패시브 가시성 선행 조건 미충족 |

### Next Phase

관리 bootstrap 경로와 기존 Agent 대상의 영향을 구분한 Default Deny 후보·구문/원복/신규 연결 검증. 그 뒤 sensor monitor의 실제 제3자 유니캐스트 수신을 PCAP·SHA로 검증한다.
