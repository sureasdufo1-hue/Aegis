# EV-NET-005 — 기존 Hyper-V NIC 7개 승인 스위치 연결

Evidence ID: EV-NET-005  
Requirement: AGENTS.md 4/5/8/9/17/18/27/28; 사용자 기존 NIC7 연결 지시  
Design: 승인4VM·3vSwitch·주소/역할 유지; 기존 NIC의 switch binding만 설정  
Implementation Phase: Phase 3 / 기존 NIC 연결 구성 단위  
Test: HOST6항목·실제 baseline·정확 객체 WhatIf/Connect·매 연결 후 getter·보존/해시·독립 원문 대조  
Scenario: 기존4VM Saved를 유지하면서 미연결 NIC7개를 승인 switch에 연결  
Timestamp: 2026-11-24T09:08:18.8323381+09:00 ~ 09:13:06.4304295+09:00  
Component: Windows Hyper-V / 기존 VM network adapters  
Expected: 정확한7NIC ID 보존, 승인 switch ID/Name 연결, 보호 값 유지  
Actual: 7/7 native 호출·후속 재조회 PASS;4VM Saved·보호 메타데이터·VHD8/I32 해시 유지  
Result: NIC 연결 구성 PASS; guest/패킷/최종 release BLOCKED  
PCAP / Rule / Incident / ATT&CK: 새 캡처·룰·공격·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: Phase 3 / 기존 NIC7 binding 구성  
Status: PASS

### Completed

- [변경 패키지](../../docs/04-deployment/PHASE3_NIC_BINDING_CHANGE_PACKAGE_2026-11-24.md)를 구체화하고 VM/NIC/switch 객체와 HOST를 재조회했다. NIC Id/VMId/SwitchId는 이번 실제 getter에서 발견했다. 이전 EV-NET-004에 없는 값을 발명하지 않았다.
- [Microsoft Connect 객체 집합](https://learn.microsoft.com/en-us/powershell/module/hyper-v/connect-vmnetworkadapter?view=windowsserver2025-ps)으로 정확한 NIC·switch 객체만 WhatIf 후 한 개씩 적용했다. 매번 실제 getter에서 목표 연결과 보존 필드를 확인했다. Saved 지원을 WhatIf만으로 판정하지 않았다.
- VM ID/Saved·CPU/RAM 설정·CP/head·NIC ID/이름/MAC/mirror·다른 switch·host 주소/route/DHCP/GUID를 전후 대조했다. VHD8개와 I: 복구사본32개를 전후 재해시했다.
- 현재 VMCX4개 총303,104bytes를 새 ignored runtime에 사본으로 확보했다. 공유 읽기에서 원본 전후/사본 SHA가 같음을 확인했다. 원본 구성 파일을 직접 덮어쓰지 않았다.

### Runtime Values

| VM / 기존 NIC | 최종 승인 연결 | 유지한 mirror |
|---|---|---|
| soc-gateway / nic-mgmt | soc-vsw-mgmt | None |
| soc-gateway / nic-attack | soc-vsw-attack | None |
| soc-gateway / nic-victim | soc-vsw-victim | None |
| soc-attacker / nic-attack | soc-vsw-attack | None |
| soc-victim / nic-victim | soc-vsw-victim | Source |
| soc-sensor / nic-mgmt | soc-vsw-mgmt | None |
| soc-sensor / nic-monitor | soc-vsw-victim | Destination |

실제 전체 NIC Id·VMId·MAC·before/after SwitchName/Id는 [원장](nic-binding-result.json)에 기록했다. switch ID는 EV-NET-004와 동일하다. 신규 NIC 생성·재생성·이름/MAC 변경은 없다. host `10.77.10.10/24`, 두 PolicyStore, DHCP Disabled, 연결 경로와 adapter GUID/ifIndex도 전후 동일하다. PersistentStore AddressState=Invalid 원문을 유지하며 재부팅 영속성은 NOT VERIFIED다.

### Tests

| 검증 | 실제 결과·범위 |
|---|---|
| HOST6항목 | Hyper-V/Virtualization/WSL2/Docker/Git/이번 구성 범위 Storage PASS |
| 진입 자원 | 13개 표본 /65.553526초 / 최대 간격5.718669초. C:>24.5625GiB·free RAM>11.25GiB 충족 |
| 진입 최저값 | C:41.384140GiB / free RAM17.586636GiB |
| 전체27개 표본 최저값 | C:41.374977GiB / free RAM16.925735GiB. metadata 조회 중 연속 감시가 아님 |
| native 전후 자원 간격 | 7회 모두10초 이하, 최대0.522833초 |
| 연결 | 7개 고유 NIC /7 native 반환 /7 후속 목표 binding 재조회 PASS |
| 보존 | 4Saved 및 비binding 보호 메타데이터 PASS; VHD8·복구32 전후 SHA 동일 |
| 사전 소스 시험 | 23 passed /13.45s. 선택 함수·합성 Get-VM·생성 임시파일만 사용; 실행기 본문·실제 VM/provider 실행 없음 |
| 독립 원문 대조 | 실행기 SHA·표본/집계·7연결·보존·해시·사본의 확정 불일치 없음 |

예산은 VM configuration0.25GiB·host configuration0.25GiB·증거0.0625GiB·background2GiB·반응2GiB·reserve20GiB의 운영 가정이다. 전체 VM 부팅·OS 설치 수용을 의미하지 않는다. 최종 raw 실행 자료563,820bytes는64MiB cap 안이다.

### Evidence

[nic-binding-result.json](nic-binding-result.json)에 최초 두 BLOCKED 시도·최종 성공·전후 상태·7action·HOST·해시·사본 참조·원문25개 SHA를 연결했다. 실행마다 helper/package frozen 사본을 따로 보존했다. VMCX·VHD·Saved 원본과 raw 전체 자료는 Git에 추가하지 않는다.

### Issues

최초 시도는 VMCX 일반 읽기 공유 모드, 두 번째는 느린 구성 조회와5초 대기의 직렬 배치로 중단됐다. 두 실행 모두 연결0건/BLOCKED를 보존했고 보호된 디스크/복구사본은 전후 동일했다. [TRB-007](../../docs/09-troubleshooting/TRB-007-NIC-BINDING-PRECHECKS.md)에 원인·수정·시험을 기록했다. 표본 기준을 낮추거나 실패를 PASS로 바꾸지 않았다.

Guest OS/부팅·Saved 재개/복원·monitor 무L3·승인 IP/라우팅·Default Deny·실제 미러링 수신·tcpdump·IDS/SIEM은 NOT VERIFIED다. Saved는 전원 상태/메타데이터 보존 결과이며 Saved 파일 전체 바이트 동일이나 재개 성공을 뜻하지 않는다. 기존 Source/Destination 설정 보존을 GATE-MIRROR-01 PASS로 승격하지 않는다.

### Changes

요청한 설정 변경은7NIC의 switch 연결이며 관련 native 구성 커밋을 허용했다. VM 기동/종료·Saved 삭제·CP 생성/병합/삭제·disk 초기화/이동·host 주소/VMnet10·guest IP·mirror 설정·방화벽·IDS/SIEM·서비스·버전은 조작하지 않았다. 원복은 미실행이다. 필요 시 이번 연결의 정확한 NIC Id와 현재 목표 switch를 재확인한 뒤 이전 미연결 상태로 되돌리는 개별 [Disconnect](https://learn.microsoft.com/en-us/powershell/module/hyper-v/disconnect-vmnetworkadapter?view=windowsserver2025-ps)만 검토한다. 전체 VM 삭제·wildcard 원복은 하지 않는다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

- GATE-HOST-01: PASS — 이번 NIC 구성 진입 범위. 미래 기동/설치는 별도 인수.
- 기존 NIC7 연결 구성: PASS.
- GATE-NET-01 / GATE-MIRROR-01: BLOCKED — guest 준비·방화벽 선행 조건과 실제 packet visibility 미검증.
- 최종 release: BLOCKED. **IMPLEMENTATION IN PROGRESS**.

### Next Phase

기존 gateway의 OS/Saved 재개 준비와 한정 기동·복구·설치 예산을 검토한다. 무L3 monitor 설정과 Linux interface는 실제 guest에서 발견해야 한다. 이후 승인 IP→Connectivity→Routing→Default Deny firewall→mirror→tcpdump 순서를 따른다. 이번 요청에서는 VM을 기동하거나 OS를 설치하지 않았다.
