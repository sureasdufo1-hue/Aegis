# VMware 승인 주소·관리 경로 정합화 — 2026-11-24

Authority: 사용자의 “허니팟·Gingerbread 확장안을 후속 계획에 반영하고, 우선 현재 남은 승인 주소·관리 경로 정합화와 패킷 가시성 검증부터 진행해” 지시.
Status: **PASS — 승인 주소·Windows 관리 경로·선정 canonical 방화벽 및 후속 ICMP3왕복 패시브 가시성 범위 한정**. 주소·관리 경로는 [EV-NET-010](../../evidence/EV-NET-010/metadata.md), 실제 제3자 유니캐스트는 [EV-MIRROR-001](../../evidence/EV-MIRROR-001/metadata.md)을 따른다. GATE-NET-01/GATE-MIRROR-01은 해당 bounded 시나리오에서 PASS이며 Suricata/탐지/Wazuh/SIEM/E2E는 BLOCKED다. 수집 당시 VALIDATION과 이후 ONLINE 복원은 별도 시점·원문으로 구분한다.
Baseline: [AGENTS](../../AGENTS.md), [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [EV-NET-009](../../evidence/EV-NET-009/metadata.md).

## 변경 범위

기존 VMware 4 VM·세 존·gateway 라우팅·패시브 sensor와 버전 기준을 유지한다. 승인 주소를 복원하는 작업이며 새 주소 기준을 승인하는 ADR을 요구하지 않는다. VMnet 재설정·네트워크 편집기의 전체 Apply·새 VM/NIC·Hyper-V 구성·bridge/ICS·관리망과 공격망 병합은 범위에 없다.

| 대상 | 변경 전 실측 | 적용 목표 |
|---|---|---|
| attacker eth0 / MAC 00:0c:29:56:f4:4e | 10.77.20.50/24, ifupdown static; NM은 unmanaged | 10.77.20.20/24. 기존 gateway 10.77.20.1·DNS·IPv6·관리 주체 보존 |
| victim ens33 / MAC 00:0c:29:92:fa:65 | 10.77.30.100/24, Netplan | 10.77.30.20/24. 기존 gateway 10.77.30.1·DNS·IPv6 보존 |
| gateway 관리 NIC | VMware Network Adapter 2 / ethernet1 / ens37 / MAC 00:0c:29:1f:df:46 / TRANSIT_NET PVN | 기존 Custom VMnet10으로 연결. 10.77.10.1·MAC·NIC 개수 유지 |
| sensor 관리 NIC | VMware Network Adapter / ethernet0 / ens33 / MAC 00:0c:29:20:2a:a3 / TRANSIT_NET PVN | 기존 Custom VMnet10으로 연결. 10.77.10.20·MAC·monitor NIC 유지 |
| Windows 10.77.10.10/24 | vEthernet(soc-vsw-mgmt), ifIndex65 / MAC 00:15:5D:46:97:00 | VMware Network Adapter VMnet10, ifIndex10 / MAC 00:50:56:C0:00:0A에 단일 소유 |
| Windows 반환 경로 | 10.77.20/30 대역 정적 경로 없음 | 필요한 두 /24만 VMnet10의 gateway 10.77.10.1 경유. 기존 기본 경로·NAT VMnet8 보존 |

변경 전 VMnet10은 host adapter UP, DHCP disabled, APIPA169.254.68.6이며 VMware registry subnet은10.77.10.0/24였다. 기존 MGMT PVN은 host가 참여하지 않아 Windows의 이전 Hyper-V 어댑터 주소로 직접 접근할 수 없었다. 관리 NIC 두 개의 접속 구현만 바꾸며 RED_NET/BLUE_NET PVN·sensor 무L3 monitor를 유지하는 범위다. VMnet10 네트워크 자체의 subnet/DHCP/NAT 설정은 변경 범위에 포함하지 않았다.

## 기존 Agent 경로의 예정된 단절

기존 다섯 번째 soc-siem은 TRANSIT_NET에 있으며 victim Agent는10.77.10.30:1514를 사용한다. 관리 NIC 두 개가 host가 참여하는 망으로 옮겨가면 이 기존 경로는 단절된다. 이번 사용자 지시의 승인 관리 경로 복원에 따라 비기준선 경로를 보존·종료하는 전환이며, soc-siem을 이동·중지·삭제하거나 승인 배치에 편입하지 않는다.

Agent 설정·서비스는 보존하고 기존 연결 상태·대상·구성 해시를 기록한다. 정식 `.10.10` retarget·Wazuh 구축은 패킷 가시성 이후 해당 Phase에서 수행한다. 전환 중 Agent 전달은 BLOCKED로 남기며 queue 보존·로그 무손실을 측정 없이 주장하지 않는다. 이전 임시 `.10.30` 허용 규칙도 최종 정책에서 제거한다. 이것은 Wazuh PASS를 요구해 네트워크 선행 검증을 막는 순환을 만들지 않는다.

## 실행 순서·검증

1. 실제 네 guest 구성·주소·MAC·route·운영 서비스·방화벽, VMX 네트워크 대응, Windows 양 PolicyStore 주소/route와 파일 SHA를 새로 보존한다. Kali는 NetworkManager 대신 실제 ifupdown 구성을 따른다.
2. gateway에 old/new 끝점만 함께 허용하는 한정 전환 규칙을 atomic transaction으로 반영한다. 관리/NAT/다른 table·기본 차단을 유지한다. NFT check-only와 격리 semantic을 먼저 검사한다.
3. 끝점별600초 원복과3초 뒤 적용 worker를 준비하고 승인 `.20`으로 변경한다. 각 새 주소에서 동일 pinned SSH host key와 신규 인증, 실제 source·default·MAC·IPv6·구성을 확인하고 해당 timer만 해제한다. 다른 guest의 주소·라우팅은 변경하지 않는다.
4. VMware 관리 NIC 두 개만 Custom VMnet10으로 연결한다. gateway NAT·RED/BLUE·sensor monitor·미사용 NIC와 나머지 VM은 보존한다. 실행 중 VMX를 직접 편집하지 않는다.
5. 관리자 helper가 기존 `.10.10`의 정확한 owner를 확인한 뒤 이전 어댑터에서 제거·부재 확인하고 VMnet10에 단일 소유로 이전한다. 두 Lab 반환 route와 정확한 관리 IP/수신 NIC/송신자/1514·1515에 제한한 Windows 수신 정책만 적용한다. 물리 기본 경로는 변경하지 않는다.
6. Windows source `.10.10`의 gateway/sensor 신규 SSH를 실제 인증으로 확인한다. 짧은 `.10.10:1514/1515` TCP probe listener의 고정 marker·수신 endpoint로 network 허용과 반환 경로만 확인한다. Wazuh 서비스·Agent 연동 시험이 아니다. probe listener는 종료하고 승인된 최소 네트워크 정책만 보존한다.
7. gateway의 최종 canonical 정책에서 old 주소·NAT 관리·legacy Agent 예외를 제거한다. 관리망 신규 SSH·canonical Lab ICMP/TCP, Attack→관리망/외부와 Victim→불허 관리 경계의 실패 및 정확한 drop counter, 허용1514/1515를 대조한다. restrictive 적용은600초 원복으로 전환 정책을 복원할 수 있게 보호한다.
8. GATE-FW-01 인수 후에만 새 scenario ID로 victim·무L3 monitor의 제한된 tcpdump를 시작한다. `.20.20→.30.20`의 동일 ICMP3왕복에서 ID/sequence/payload·gateway↔victim Ethernet MAC·방향과 전체 PCAP record·종료·drop 통계·SHA를 비교한다. sensor가 L2 endpoint인 패킷·ARP·promiscuous flag만으로 PASS를 주지 않는다.

## 중단·원복 경계

현재 source/파일 SHA·MAC·interface/VMX 대응·route·중복 주소가 예상과 다르면 변경 전 BLOCKED다. Unknown bytes/소유권을 원복 이름으로 덮어쓰지 않는다. 끝점별 원복은 해당 원본 파일과 old 주소만 복원하며 firewall 전환은 old/new를 모두 허용해 복구 접속을 보존한다.

Windows 원복은 이번 작업이 만든 target `.10.10`·route·수신 규칙만 제거한 뒤 이전 owner의 원래 store별 주소를 복원한다. 중복 소유를 만들지 않는다. NIC 전환 실패 시 두 관리 NIC를 원래 TRANSIT_NET에 되돌리는 절차와 원본 VMX 네트워크 대응을 사용한다. UI의 Take Ownership·VM 삭제·전원 종료·전체 네트워크 reset은 원복 수단이 아니다.

Windows UAC·관리자 VMware 창의 입력은 OS 권한 경계에 의해 직접 사용자 조작이 필요할 수 있다. 이를 우회하거나 인증창을 자동 조작하지 않는다. 필요하면 준비된 정확한 변경만 인계하고, 독립 가능한 SSH 작업은 계속한다.

## 결과 기록

위 실행 순서는 계획 원문으로 보존하며 실제 결과는 [EV-NET-010](../../evidence/EV-NET-010/metadata.md)과 [최소 실측 summary](../../evidence/EV-NET-010/summary.json)을 따른다. attacker eth0 `.20.20/24`·victim ens33 `.30.20/24`와 신규 canonical SSH를 확인했다. 보고서의 `state.network`는 변경 전 snapshot이므로 현재 주소는 실제 최종 `ip address` 출력에서 추출했다.

Host03은 실제 쓰기 전 raw 차분0에서 PowerShell5.1 배열 비교 false positive로 중단했다. Host04는 이전 후 source65의 native APIPA를 guard가 거부해 원복했고 rollback PASS였다. Host05는 정확한 native 부수 효과만 조건부 허용해 **2026-11-24 14:26:21 KST finalized PASS**를 기록했다. `.10.10/24`는 VMnet10 if10의 양 store에서 단일 인터페이스가 소유하며, 두 반환 경로는 gateway`.10.1`/metric50이다. 실제 source`.10.10`의 gateway/sensor 신규 SSH2개 및 sensor/victim→host1514/1515 고정 marker4개를 확인했다. 이는 네트워크 도달 증거이며 Wazuh 연동은 BLOCKED다.

canonical gateway 정책 `894d80d4…`는 **14:29:58 KST finalized/armed=false**이며 신규 관리 SSH·Lab ping3/3·TCP22·관리 경계 음성7개와 counter를 대조했다. Attacker 검증기 실패와 수정, Victim R02 자동 원복 FAIL·후속 metadata recovery PASS·R03 성공을 서로 다른 이력으로 보존한다. 이후 ADR-014 ONLINE 모드의 정책/통신 검증은 별도 시점의 증거로 인수한다.

각 gate의 결과는 PASS/FAIL/BLOCKED만 사용한다. EV-NET-010 작성 시점의 패시브 BLOCKED는 해당 이력으로 유지한다. 후속 [EV-MIRROR-001](../../evidence/EV-MIRROR-001/metadata.md)은 실제 양쪽 VALIDATION finalized/armed=false·canonical FW/BLUE PVN·READY 순서 선행 근거를 인수한 뒤 **2026-11-24 06:05 UTC**에 수집했다. canonical `.20.20→.30.20`의 요청3/응답3, 양쪽756bytes·6records·동일 제3자 Ethernet/payload/frame SHA·checksum·6/6/0 통계를 확인해 **GATE-NET-01/GATE-MIRROR-01=PASS — 이 시나리오 한정**으로 인수했다.

첫 수집 `net20261124-01`은 양쪽4records로 FAIL을 보존했다. 다음 수집은 STOP 전1.2초 drain만 추가했으며 원본을 고치거나6record 조건을 낮추지 않았다. sensor promisc reference는2→3→2로 기존 값을 보존했고 monitor 무L3·forwarding0을 전후 확인했다. 장기 무손실·다른 프로토콜·IDS/EVE/Wazuh/E2E의 PASS가 아니다. 이후 ONLINE 복원과4대 HTTPS 재확인은 [웹 실행 기록](CONTROLLED_WEB_EGRESS_EXECUTION_2026-11-24.md)의 별도 원문을 따른다. 다음 IDS 작업도 적용 모드·fresh runtime·pinned 버전을 다시 확인하고 구문·실제 탐지·EVE 검증을 순서대로 수행한다.
