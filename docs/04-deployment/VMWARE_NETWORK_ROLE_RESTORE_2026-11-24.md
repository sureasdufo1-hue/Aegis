# VMware gateway·패시브 sensor 역할 복원 실행서

Date: 2026-11-24 (Asia/Seoul)  
Latest evidence: [EV-NET-009 — current-profile Default Deny 검증](../../evidence/EV-NET-009/metadata.md), [EV-NET-008 — C 역할 이전](../../evidence/EV-NET-008/metadata.md)  
Completed units: **C PASS — 역할 이전·현 주소 라우팅 / D PASS — current-profile 강화·새 연결·영구 include 저장**  
Overall status: **BLOCKED — canonical 주소·host 관리/SIEM 경로·패시브 가시성 미검증**  
Decision: **KEEP_APPROVED_BASELINE / ADR-013 적용**  
Gates: **GATE-FW-01 BLOCKED / GATE-NET-01 BLOCKED / GATE-MIRROR-01 BLOCKED**

[ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)에 따라 기존 VMware 4VM을 재사용한다. C에서 gateway 라우팅·sensor 무L3 monitor를 복원했고 이후 D에서 현재 프로파일의 Default Deny를 적용·검증했다. C 당시 방화벽 변경이 없었다는 기록은 해당 시점의 이력으로 유지한다. 승인 끝점 주소 복원·패시브 유니캐스트 capture는 아직 수행하지 않았으며 프로젝트 완료를 선언하지 않는다.

## 1. 최신 상태와 검증 범위

사용자가 gateway NIC 두 개 추가를 완료했다고 알렸고 10:35의 VMX 재조회, 이후 guest MAC/interface 조회로 실제 대응을 확인했다. 기존 NAT/MGMT와 다른 VMX는 보존했다. 이전의 “추가 보류”는 당시 사용자 질문에 대한 이력이며 현재 완료된 A/C 상태를 뜻하지 않는다. 기존 연결의 고장을 복구한 것이 아니라, 원래 sensor가 맡던 라우팅을 gateway로 이전했다.

| 역할 | 최신 실측 | 현재 상태 |
|---|---|---|
| Gateway NAT | ens33 / 00:0c:29:1f:df:3c / 192.168.111.140/24 | 최종 DHCP 주소 동일; default·DNS 192.168.111.2, DHCP server는 별도 192.168.111.254 |
| Gateway MGMT | ens37 / 00:0c:29:1f:df:46 / 10.77.10.1/24 | 기존 관리 주소 유지 |
| Gateway ATTACK | ens38 / 00:0c:29:1f:df:50 / 10.77.20.1/24 | 새 zone NIC, UP |
| Gateway VICTIM | ens39 / 00:0c:29:1f:df:5a / 10.77.30.1/24 | 새 zone NIC, UP |
| Gateway 경로 | .20/24→ens38, .30/24→ens39 | 두 directly connected route; 기존 via 10.77.10.20 route 두 개 제거; IPv4 forwarding=1 |
| Sensor MGMT | ens33 / 00:0c:29:20:2a:a3 / 10.77.10.20/24 | 관리/default 10.77.10.1 유지; 관리 IPv6 유지 |
| Sensor 기존 ATTACK | ens37 / 00:0c:29:20:2a:ad | DOWN, IPv4/IPv6 주소0; NIC 자체는 삭제하지 않음 |
| Sensor monitor | ens38 / 00:0c:29:20:2a:b7 | UP, IPv4/IPv6/link-local 주소0, DHCP4/6·RA 비활성 |
| Sensor forwarding | IPv4=0 / IPv6=0 | runtime·영구 설정 반영; IPv6 stack 비활성은 ens37/ens38만 적용 |
| Attacker / Victim | eth0 .20.50 / ens33 .30.100 | 끝점 주소·default .1 유지 |
| Firewall | gateway/sensor owned inet table 각각 input/forward/output drop | D current-profile PASS; 기존 ip filter/NAT·다른 table은 보존, 최종 승인 gate BLOCKED |

LAN Segment 표시 이름은 preferences.ini의 pref.namedPVNs(50~56행)를 직접 읽어 확인했다. 아래는 **PVN/LAN Segment**이며 Custom VMnet이나 VMnet10이 아니다. 원본 ID를 바꾸거나 표시 이름을 추정하지 않았다.

| 역할 | 실제 표시 이름 | 기존 PVN ID | 최신 구성원 |
|---|---|---|---|
| MGMT | TRANSIT_NET | 52 b9 88 de 20 08 a5 4b-37 3e bd 29 a3 2f d2 a4 | gateway ethernet1 / sensor ethernet0 |
| ATTACK | RED_NET | 52 14 c8 d9 26 4b 1c 51-b2 f3 42 12 c0 e5 fd 3b | attacker ethernet0 / gateway ethernet2 / sensor의 미사용 ethernet1 |
| VICTIM | BLUE_NET | 52 b7 76 80 de 94 c5 26-73 0f 81 6b 90 49 12 3f | victim ethernet0 / gateway ethernet3 / sensor monitor ethernet2 |
| bootstrap 관리 | 기존 NAT | gateway ethernet0의 nat | 기존 관리 경로 보존 |

다음 C 원본은 ignored runtime/vmware-role-restore-2026-11-24/에 보존한다. D의 최신 원본은 §4·EV-NET-009로 구분한다. 전체 명령·시각·출력은 원문을 참조하며 한정 PASS를 전체 gate로 승격하지 않는다.

| 최신 원본 | SHA-256 | 범위 |
|---|---|---|
| gateway-disarm-verified-transport.json | e9aa50e4f0174f008a5afb09a375310e20e8ee4a328a41bc109d1052a00dba4e | 새 SSH 실행·최종 gateway 주소/경로·disarmed 원장 |
| gateway-disarm-verified-report.json | cf094a482515d9d93c0c53376e365b96f91b7bb22d911bd3e91efe4d9c7e869b | 동일 가드 재확인·owned timer/service/job 부재 |
| sensor-finalized-report.json | ec4a1f96e02657a5d5656e326a57d8752e634f2289e04ae00087b9cefb490add | sensor 무L3·linkstate·forwarding·영구 설정 검증 |
| attacker-post-role-check.json | 7859b0b592434826bf9e2cf7820823602db90fe2837f1b417ab26dc647ab20f2 | 11:03:23 KST, ping3/3·새 gateway MAC·경로 |
| victim-post-role-check.json | 2a3365e5d522e935d97d82239e6fb46c585a48383ff551049be902bc78070074 | 11:03:25 KST, 반환 경로·새 gateway MAC·기존 Agent 연결 |

## 2. 보존 사본과 이전 관측

[EV-NET-007](../../evidence/EV-NET-007/metadata.md)의 10:23 NIC 재확인은 당시 기존 NAT/PVN 연결이 정상이었음을 보존한다. 사용자 질문을 주소·역할 기준 변경이나 신규 실행 승인으로 기록하지 않았다. 이후 사용자 NIC 추가 완료 보고는 새 실측으로 별도 대조했다.

10:07:01 KST의 VMX 설정 사본은4개·합계16,338bytes이며 원본/사본 SHA4쌍이 일치했다. 이는 **설정 사본만**이고 실행 디스크·전체 VM 복구 백업은 아니다. 10:19:27~10:20:10 KST의 guest 설정 사본40파일·합계26,051bytes도 별도 보호 경로에 보존했다.

| 기존 원장 — runtime/vmware-role-restore-2026-11-24/ | 파일 수 | bytes |
|---|---:|---:|
| gateway-recovery-summary.json | 13 | 8,709 |
| sensor-recovery-summary.json | 13 | 8,544 |
| attacker-recovery-summary.json | 2 | 496 |
| victim-recovery-summary.json | 12 | 8,302 |

10:27 gateway/sensor 원본 Netplan은 격리 root에서 generate, 원본 nft 파일은 -c 검사로 모두 exit0이었다. 실제 설정 적용 없이 networkd unit2/3개를 임시 생성한 뒤 정리했고 원본 SHA·live 상태는 불변이었다. 이는 당시 원본 구문·사본 확인만 PASS이며 Default Deny·실제 원복·전체 VM 복구 PASS가 아니다. C 적용 직전에는 새 NIC 이후 gateway/sensor 상태를 다시 읽고 설정26파일을 별도 post-nic-config-backups에 보존했다.

[EV-NET-006](../../evidence/EV-NET-006/metadata.md)의 이전 AS-IS-ICMP-3-20261124 PCAP은 당시 sensor 라우터 경로의 진단이다. [sensor 원본](../../evidence/EV-NET-006/sensor-asis-icmp.pcap) SHA는 9acea757e903b4f21e6e4743bc24ab3b436f6368aab75af5e776fc1695ed04ed, [victim 원본](../../evidence/EV-NET-006/victim-asis-icmp.pcap) SHA는 a4232124da9b5d103316d456674d2002772f9efd3099579bc2b3e484add911fb다. 각708bytes/6records를 원본 해시 그대로 보존했으며 합성 자료와 구분한다. **이전 sensor MAC의 자기 송수신 PCAP을 최신 패시브 수신 증거로 사용하지 않는다.**

## 3. C — 실제 적용·정합화·수용 결과

검토한 execute-role-step.py의 stage는 양쪽에서 원본 SHA·고정 MAC→실제 interface·기존 .1 소유권·관리 주소·forwarding을 확인하고 원본/후보·생성 unit·sysctl/linkstate를 보호 디렉터리에 보존했다. 후보는 격리 Netplan generate로 검사했다. NAT unit과 sensor MGMT unit은 bytes·mode·mtime를 보호하고 변경 대상 unit만 설치한 뒤 networkctl reload/reconfigure를 수행했다.

1. sensor에서 .20.1/.30.1을 영구·runtime에서 제거하고 양 NIC의 무L3와 forwarding0을 독립 조회했다. 관리 ens33/.10.20을 유지했고 ens37 DOWN·ens38 monitor UP을 확인했다.
2. root가 sensor release를 확인한 후 gateway claim을 수행했다. gateway에 .1 두 개를 추가하고 via sensor 경로 두 개를 제거했다. gateway만600초 안전 원복 timer를 먼저 걸었고 sensor 자동 원복은 등록하지 않았다.
3. 초기 claim 검사는 NAT 주소의 일시 부재를 “Protected address changed”로 중단했다. 새 SSH 인증 후 동일 helper SHA·동일 flock에서 원래 verify_final 가드 전체를 재실행해 조건 충족을 확인했다. Netplan 재적용·가드 완화·600초 연장 없이 별도 검증 원장으로 정합화했다.
4. 양쪽 최종 역할과 신규 관리 접속을 확인한 후 현 주소 .20.50→.30.100으로 ID48124의 무해한 ping3회를 실행해3/3 응답을 받았다. attacker의 .20.1 ARP는 gateway MAC ...df:50, victim의 .30.1 ARP는 gateway MAC ...df:5a였다. source/return route와 끝점 주소 유지도 확인했다. **현 주소 라우팅만 PASS**이며 새 monitor capture·canonical 패시브 시험은 하지 않았다.
5. 초기 disarm은 timer/service 동시 stop 중 service가 이미 unload돼 native exit5/helper exit2로 중단됐다. 비활성 flag는 먼저 저장됐고 timer는 멈췄다. 후속 verify-disarm.py가 동일 flock·원래 verify_final을 유지해 **검증만** 수행하고 disarmed 상태를 확정했다. network 재적용은 없었다.

최종 gateway-disarm-verified-transport.json의 state는 disarmed, rollback_timer_armed=false다. 정확한 owned timer/service는 모두 LoadState=not-found, ActiveState=inactive, SubState=dead이며 service MainPID0·ExecMainStartTimestampMonotonic0, 관련 job0을 확인했다. 600초를 연장하지 않았고 최종 관측에서 실행·대기 중인 원복이 없음을 확인했다. 실제 자동 원복의 작동을 시험한 것은 아니다. 최초 claim·disarm 두 실패 기록(result BLOCKED, helper exit2)은 덮어쓰거나 성공으로 바꾸지 않고 그대로 보존한다.

**DHCP 재구성 교훈:** 최종 보고서의 networkd journal은 01:57:43 UTC에 ens33 재구성·DHCP lease lost, 01:57:44에 같은 .140/24와 gateway .111.2를 DHCP server .111.254에서 재취득한 사실을 보여준다. 보호 unit의 bytes·mtime가 같아도 networkctl reload가 보호 NIC를 재구성할 수 있다. “unit 불변=무중단”으로 가정하지 않는다. 향후 작업에서도 NAT/관리 재접속 수단, lease 재취득 관측과 원래 주소·경로·unit 가드의 재검증을 준비한다. 동일 가드를 충족하지 못하면 성공으로 정합화하지 않는다. [networkctl 공식 동작](https://www.freedesktop.org/software/systemd/man/latest/networkctl.html)

Suricata8.0.6·victim Wazuh Agent4.14.7은 기존 서비스 관측과 구분한다. 이 단위에서 IDS·Agent 설치/재시작·서비스 설정 변경은 하지 않았다. sensor monitor의 무L3와 기존 Suricata active만으로 capture·탐지 PASS를 주지 않는다.

## 4. D — current-profile Default Deny — 한정 PASS

[D 변경 검토·실제 결과](VMWARE_DEFAULT_DENY_CHANGE_REVIEW_2026-11-24.md), [EV-NET-009](../../evidence/EV-NET-009/metadata.md)에 근거한다. run02에서 gateway/sensor에 각각 soc_fw_gateway_20261124 / soc_fw_sensor_20261124 owned inet table을 적용했고 두 table 모두 input/forward/output policy drop이다. 기존 ip filter의 ACCEPT·NAT·다른 table을 보존했으며 runtime 전체 flush·서비스 reload/start는 하지 않았다. C의 주소·route·MAC·forwarding·monitor와 IDS/Agent 상태도 보존했다.

- 양쪽 후보의 check-only·격리 namespace semantic 검사 후 독립600초 원복을 준비하고 runtime을 적용했다. 새 SSH·현재 Lab ping/TCP22·DNS UDP/TCP·NTP·기존 victim .10.30:1514·관리 경계 거부 등 **12개 신규 flow 시험이 모두 PASS**였다. 거부는 gateway의 named counter 증가(input Attack1 / forward Attack1 / victim MGMT2)와 함께 검증했다.
- run01의 DNS1.1.1.1 UDP/TCP 실패와 negative ping 계측 실패·수동 원복은 별도 이력으로 보존했다. 정책 원복 후에도 같은 DNS 실패가 재현돼 기존에 허용된8.8.8.8의 UDP/TCP 응답을 검증했으며 DNS 설정이나 허용 범위를 넓히지 않았다. 이전 FAIL을 새 PASS로 덮어쓰지 않았다.
- 신규 관리 경로를 스스로 끊는 옛 짧은 TTL 초안 대신 **실측 192.168.111.1/32→.111.140:22/ens33 최소 예외를 전환 동안 조건부 유지**했다. 승인 MGMT에서 독립 신규 SSH를 확인한 후 해당 예외만 제거·재시험한다. 600초 원복 timer와 관리 예외는 별개다. victim→기존 .10.30:1514도 전환 예외이며 최종 SIEM 편입이 아니다.
- 원본+정확한 include 한 줄을 임시 aggregate에서 nft -c로 검사한 **뒤** main과 /etc/nftables.d/soc-lab-fw-20261124.nft를 저장했다. gateway/sensor persist는03:15:31/03:15:49 UTC에 PASS였다. 실제 main/service reload나 재부팅은 수행하지 않았다.
- gateway/sensor disarm은 **03:16:35/03:16:53 UTC**에 PASS, local_state=disarmed/armed=false다. owned timer/service는 inactive/not-found·PID0·실행 시각0·관련 job0이며 기존600초를 연장하지 않았다. 실제 자동 만료·영구 파일 변경 후 원복 작동·reboot/service reload 복구성은 미검증이다.

원본은 ignored runtime/vmware-firewall-2026-11-24/run-02/의 양 persist/disarm-report.json, 4개 flow-probes.json, verified-counter-deltas.json에 보존한다. 현재 프로파일 강화 PASS와 별도로 고정 .20 주소·host .10.10 관리/SIEM 경로·전환 예외가 미결이므로 **최종 GATE-FW-01=BLOCKED**다. 패시브 capture 없이 NET/MIRROR를 승격하지 않는다.

## 5. E — 남은 패시브 가시성 단위 — 미실행

Default Deny와 필요한 선행 연결·라우팅 검증 후 다음을 같은 scenario ID로 시험한다.

- sensor 관리/default/forwarding0과 monitor 무IPv4/IPv6/link-local/RA·UP을 재확인한다. 현재 끝점 .50/.100과 승인 .20.20/.30.20의 차이를 먼저 결정하며 사용자 NIC 추가가 주소 기준 변경을 뜻하지 않는다.
- victim·monitor 양단에서 두 Lab 대상에 한정한 동일 filter와 명시한 snaplen/count/timeout으로 capture를 시작해 ready를 확인한다. ARP 이후 sensor 자신이 목적지/다음 홉이 아닌 victim unicast를 비교한다. promiscuous flag·같은 PVN·ping 성공만으로 PASS를 주지 않는다.
- tuple·식별자/sequence·payload hash·방향·시각·record 길이와 PCAP 구조·완전성·SHA-256·종료 상태·drop 실측값을 보존한다. 일부 왕복 일치를 장기 무손실 보장으로 확대하지 않는다.
- victim은 받았지만 monitor에 동일 traffic이 없으면 GATE-NET-01=FAIL, 비교 자체가 불가능하면 BLOCKED다. 자료를 합성하거나 원본을 수정해 부족한 패킷을 보충하지 않는다.

NET/MIRROR gate 전에는 IDS 설정·restart·룰 검증·Snort/Wazuh 의존 통합을 진행하지 않는다. Workstation의 전달을 vSphere VDS나 Hyper-V mirroring과 동일한 기능이라고 표기하지 않는다.

## 6. 원복·보존 경계

C와 D run02의 owned 원복 timer/service는 해제·부재 확인됐다. 후속 원복은 현재 D 정책과 주소 의존성을 다시 관측해 별도 단위로 수행하며 기존 timer를 다시 켜지 않는다. run01의 수동 runtime 원복 검증을 자동 만료나 영구 파일 원복 시험으로 확대하지 않는다.

| 상황 | 필요한 순서와 경계 |
|---|---|
| 역할 이전을 되돌리는 경우 | gateway의 .1 두 개를 모든 NIC/runtime·영구 설정에서 먼저 제거하고 부재를 확인한다. 그 후 sensor 원래 주소·sysctl/linkstate를 복원하고 마지막에 gateway의 원래 두 via-sensor route를 복원한다 |
| 주소 소유권 확인 불가 | sensor에 .1을 자동 재추가하지 않고 관리 경로를 유지한 채 BLOCKED로 기록한다. 독립된 두 guest timer에 동시 복원을 맡기지 않는다 |
| 파일 복원 | 원본/예상 후보 SHA·mode·소유자를 확인하고 실제 바꾼 파일·unit·주소만 되돌린다. YAML만 복구했다고 linkstate·IPv6/RA/sysctl 원복 성공이라 하지 않는다 |
| sensor 링크 복원 | activation-mode: off를 원래 설정으로 복구한 뒤 생성 unit·renderer·원래 UP/DOWN·per-interface sysctl과 실제 주소를 확인한다. 관리 NIC나 호스트 전체 IPv6는 일괄 제거하지 않는다 |
| 다음 firewall 실패 | 해당 작업의 소유 runtime table을 먼저 제거하고 정확히 바꾼 main/include만 SHA 대조 후 복원한다. 기존 NAT를 flush하거나 모르는 main/include를 덮어쓰지 않는다. 원복 검증 전 성공을 주장하지 않는다 |
| 패시브 전달 실패 | 원본 PCAP과 상태를 보존하고 IDS 의존 작업을 멈춘다. sensor를 다시 라우터로 만들어 패시브 성공이라고 하거나 임의 bridge/IPS로 바꾸지 않는다 |

VMnet 리셋, Hyper-V 작업, VM/디스크/snapshot 삭제, OS 재설치, monitor IP 부여, running VMX 직접 편집, 버전 업그레이드, Attack/MGMT 통합은 하지 않는다. 보호 사본·큰 조회 원문은 ignored runtime에 유지한다. 기존 소형 승인 Lab PCAP 외의 raw log·대형 PCAP을 임의 공개하지 않는다. [Netplan 링크 설정](https://netplan.readthedocs.io/en/stable/netplan-yaml/), [Netplan 원복 확인 한계](https://netplan.readthedocs.io/en/stable/netplan-try/)

## Phase Result

Phase: VMware C 역할 이전 및 D current-profile Default Deny  
Status: **PASS — C/D 해당 단위에 한정; 전체 프로젝트 BLOCKED**

### Completed

- gateway 두 NIC/PVN·MAC/interface 확인, 중복 없는 .1 이전·direct route·old route 제거.
- sensor 관리 보존, ens37 DOWN·ens38 monitor UP/무L3, IPv4/IPv6 forwarding0·영구 설정 확인.
- 동일 가드의 검증-only 정합화, 신규 SSH·끝점 ARP/경로·ICMP3/3, owned timer/service/job 부재 확인.
- 이후 D run02의 두 owned table·각3DROP, 신규 flow12개·named deny 대조, 영구 include 저장·disarm 확인.

### Runtime Values / Tests

§1·§3·§4의 범위별 실측이다. C의 두 중단과 후속 검증, D run01의 실패/수동 원복과 run02의12개 성공을 각각 보존했다. canonical 프로파일·패시브 capture·탐지/통합·자동 만료·영구 파일 원복·reboot/service reload·전체 VM 복구는 미검증이다.

### Evidence

EV-NET-008/009와 위 runtime 원장. 앞선 EV-NET-006/007은 해당 시각·범위의 역사 자료다.

### Issues / Changes

실제 C는 gateway/sensor Netplan·관련 unit·sensor sysctl/runtime 주소·route/linkstate를 변경했고 당시 firewall 변경은 없었다. 이후 D는 두 owned table·main/include만 변경했다. D에서 끝점 .50/.100·C 네트워크 상태·DNS 설정·IDS/SIEM·VMnet은 변경하지 않았다. 이 문서 갱신 자체는 guest/VM/SSH/네트워크 조작을 하지 않았다. 고정 .20 주소·Wazuh .10.30·host 관리/SIEM 경로·기존 OS drift는 미결이다.

### Git / Gate / Next Phase

이 문서 작업에서 새 commit 없음. 최종 GATE-FW-01=BLOCKED, GATE-NET-01/GATE-MIRROR-01 및 의존 gate=BLOCKED다. 다음은 승인 주소·host 관리/SIEM 경로와 전환 예외를 정리하고 E의 제3자 패시브 유니캐스트를 검증한다. **IMPLEMENTATION IN PROGRESS**.
