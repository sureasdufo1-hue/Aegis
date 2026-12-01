# EV-NET-004 — Phase 2 호스트 네트워크 적용과 후속 구성 재검증

> **후속 09:13:** [EV-NET-005](../EV-NET-005/metadata.md)에서 기존7NIC 승인 연결을 완료·재조회했다. 아래 미연결/다음 단계 설명은 Phase 2 당시의 기록이다. Guest/패킷 인수는 여전히 별도다.

Evidence ID: EV-NET-004  
Requirement: AGENTS.md 4/5/8/9/17/18/28; 승인 구현계획 v1.0 Phase 0→2  
Design: 승인 Hyper-V 3스위치 / host MGMT 10.77.10.10/24 유지  
Implementation Phase: Phase 0 범위별 HOST 인수 / Phase 2 Virtual Network  
Test: HOST 6항목·진입 전 자원 관측·고정 01 적용·VM 메타데이터 비교·별도 관리자 Preview·두 저장소 주소 재조회  
Scenario: VM을 기동하거나 연결하지 않고 승인 호스트 네트워크만 구성  
Timestamp: 적용 2026-11-24T08:24:44+09:00 ~ 08:26:53+09:00; 후속 관리자 구성 조회 08:28:47; 주소 조회 08:29:58  
Component: Windows / Hyper-V / vEthernet (soc-vsw-mgmt)  
Expected: Internal/Private/Private 3스위치와 정확한 host IPv4; 기존 VM 상태 유지  
Actual: 초기 적용 후 APIPA/Tentative로 FAIL, 후속 읽기 전용 구성 재검증 PASS  
Result: 후속 Phase 2 호스트 구성 PASS; 패킷/guest/최종 release BLOCKED  
PCAP / Rule / Incident / ATT&CK: 새 캡처·공격·룰·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: Phase 2 / 승인 호스트 vSwitch 및 MGMT 주소  
Status: PASS

### Completed

- 기존 자율 진행 권한에서 [단계별 실행 패키지](../../docs/04-deployment/PHASE2_CHANGE_PACKAGE_2026-11-24.md)를 구체화하고 HOST 여섯 항목을 이번 범위로 인수했다. 별도 사용자 예산 승인 규칙을 만들거나 Storage BLOCKED를 문구만 바꿔 해제하지 않았다.
- 관리자 실행 전 helper/source SHA를 고정하고 AST·독립 소스 검토를 수행했다. 실제 mutation은 기존 검증된 `01_create_vswitches.ps1` 한 번으로 제한했다. Windows UAC는 사용자가 직접 허용했다.
- 적용 직후 예상 외 APIPA와 Tentative를 발견해 FAIL을 남겼고 추가 변경·IP 삭제·reset·자동 원복을 하지 않았다. 이후 별도 관리자 수집기의 고정 01 `-Preview`가 ConfigurationResult=PASS / PlannedChanges=[] / AppliedChanges=[] / Issues=[]를 반환했다.
- 기존 4VM ID/Saved·7NIC 바인딩/미러·head/체크포인트 메타데이터 및 다른 스위치 보존을 확인했다. 최종 읽기 전용 수집에서도 4VM Saved·ID·checkpoint/head를 대조했다.

### Runtime Values

| 대상 | 실제 값 |
|---|---|
| soc-vsw-mgmt | Internal / 3b603fb2-f71b-4c52-9a3e-7a85b511b1f5 |
| soc-vsw-attack | Private / 6c0bca18-4df4-42ab-b1d3-f8bba61b3fdb |
| soc-vsw-victim | Private / 7cc35dc1-cf20-4eac-a857-60f1d7dbd8d8 |
| host adapter | vEthernet (soc-vsw-mgmt), ifIndex65, GUID CC09585E-04A0-4839-BB15-911CCFEB783A, MAC 00-15-5D-46-97-00 |
| host IPv4 | ActiveStore/PersistentStore 각 10.77.10.10/24 한 개, Manual |
| 활성 상태 | ActiveStore Preferred / DHCP Disabled / Connected |
| 저장 상태 | PersistentStore AddressState=Invalid 원문 보존. 이를 Preferred로 바꾸거나 재부팅 적용 PASS로 해석하지 않음 |
| 연결 경로 | 10.77.10.0/24, ifIndex65, next hop 0.0.0.0. 별도 default gateway/정적 next-hop 생성 없음 |
| Windows gateway 자기주소 | 두 저장소에서 10.77.10.1 소유 0개 |

### Tests

HOST 여섯 항목은 Hyper-V Enabled/Get-VMHost/VMMS Running, 활성 Hypervisor+WSL2 Linux Docker server, WSL2 2.7.12.0 및 Running docker-desktop, 로컬 desktop-linux named pipe의 Docker29.9.2, Git2.55.0.windows.2, 이번 단계 Storage 수용으로 확인했다. 기존 WMI CPU false 필드를 true로 바꾸지 않았다.

자원 기준은 VM 기동·guest 쓰기 없는 단계에 한정한 명시적 운영 가정 C:>24.3125GiB, free RAM>11.25GiB다. 4VM의 DRAFT 65.25GiB/29GiB를 줄인 것이 아니다. 쓰기 진입 전 **14개 유효 표본이 64.425036초**, 최대 간격5.91466초를 덮었다. 예약 loop의 첫13개만 보면 span58.510376초이며, 그 뒤 HOST 인수 전에 취득한 fresh14번째 표본까지 포함한 실제 시각으로 인수했다. 진입 전14개 최저 C:41.457420GiB/free RAM17.126541GiB와, 전체16개 최저 C:41.456413GiB/free RAM16.926556GiB를 원장에서 구분했다. 적용 중 관측기4표본도 기록했다. 미래 부팅/설치 수용을 입증하지 않는다.

초기 FAIL과 후속 PASS를 합치거나 덮어쓰지 않는다. [TRB-006](../../docs/09-troubleshooting/TRB-006-PHASE2-IPV4-SETTLEMENT.md)에 시각·관측 범위·미확인 원인을 기록했다. source 회귀 201개는 당시 스냅샷이고 이후 ISO 가드 관련89개는 [EV-REPO-006](../EV-REPO-006/metadata.md)의 별도 시험이다. 이 runtime PASS는 그 모킹 시험에서 가져온 것이 아니다.

### Evidence

[phase2-result.json](phase2-result.json): HOST 인수·budget·초기 변경/FAIL·후속 관리자 Preview/PASS·두 저장소·실제 원문 10개 SHA-256. 실행 당시 패키지 원문을 로컬 frozen 사본으로 보존했다. VM 디스크·Saved 원본·전체 로그는 Git에 추가하지 않는다.

### Issues

Blocker: 기존 7NIC는 아직 승인 switch에 연결되지 않았고 guest OS/부팅·guest 주소·라우팅·방화벽·tcpdump는 NOT VERIFIED다. PersistentStore의 주소 설정은 관측했지만 AddressState=Invalid의 정확한 내부 원인과 재부팅 후 적용은 NOT VERIFIED다. 이번 PASS는 활성 호스트 구성과 저장된 주소/prefix 관측의 범위이며 두 저장소의 DAD 상태 정상·재부팅 영속성을 선언하지 않는다.

### Changes

새 3스위치와 host 10.77.10.10/24만 생성했다. VMnet10·VMware·VM NIC·기동·Saved·체크포인트·guest IP·방화벽·IDS/SIEM·서비스·버전·저장소 위치·복구 원본은 변경하지 않았다. 자체 읽기 전용 자원 관측기는 종료했다. 전체 디스크 재해시를 수행했다고 주장하지 않는다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

- GATE-HOST-01: PASS — 이번 비guest쓰기 Phase 2 진입 범위. 미래 VM 설치/기동 예산은 별도 재인수 필요.
- Phase 2 호스트 구성: PASS — 후속 직접 재조회 범위.
- GATE-NET-01: BLOCKED — 승인 .20→.20 흐름의 sensor tcpdump 미실행.

### Next Phase

기존 7NIC의 승인 switch 연결을 별도 변경 단위로 준비한다. 기존 VM ID/Saved 보존과 현재 상태에서 연결 변경 가능 여부·원복·쓰기 예산을 먼저 검토한다. Saved 삭제/체크포인트 병합/디스크 초기화는 이 실행으로 승인되지 않았다. 이후 guest 준비→Connectivity→Routing→Default Deny firewall→mirror→tcpdump 순서를 유지한다. **IMPLEMENTATION IN PROGRESS**.
