# EV-NET-003 — 호스트 gateway 자기주소 충돌 해소

Evidence ID: EV-NET-003  
Requirement: AGENTS.md 5/9/17/18/24/27/28 및 사용자의 특정 주소 변경 예외 허용  
Design: 승인 gateway `10.77.10.1`과 Hyper-V 기준 유지  
Implementation Phase: 승인 관리 경로 복원 전 호스트 주소 충돌 해소  
Test: 적용 전후 두 PolicyStore 조회, exact address 제거, VM ID/상태 비교, gateway SSH 재인증  
Scenario: 검토된 호스트 IPv4 하나만 정리  
Timestamp: 2026-11-24 07:01:29~07:01:38 KST 적용, 이후 호스트 재조회·SSH 확인  
Component: Windows VMnet10 host interface / InterfaceIndex 10  
Expected: 호스트의 `10.77.10.1/24`만 ActiveStore/PersistentStore에서 없어지고 관리 경로 유지  
Actual: 두 저장소 모두 대상 주소 0개, gateway SSH command `true` exit 0  
Result: PASS — 해당 주소 변경 단위만  
PCAP / Rule / Incident / ATT&CK: 미해당, 새 트래픽 공격·캡처·탐지 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Phase Result

Phase: 호스트 gateway 주소 충돌 정리  
Status: PASS — 전체 네트워크 준비와 구분

### Completed

사용자가 [검토서](../../docs/04-deployment/HOST_GATEWAY_ADDRESS_CHANGE_REVIEW_2026-11-24.md)의 특정 주소 변경 예외를 허용했다. Windows 관리자 확인 후 해당 alias/index·주소·prefix·저장소·DHCP·보조 관리 경로와 VM 상태를 다시 읽고 새 보존본을 만들었다. 각 저장소에서 WhatIf 검토를 거쳐 일치하는 주소 구성만 제거한 뒤 매 단계 재조회했다.

### Runtime Values

- Before: `VMware Network Adapter VMnet10` / index10 / `10.77.10.1/24` / SkipAsSource=false가 ActiveStore·PersistentStore에 각 1개.
- After: 두 저장소에서 해당 주소가 각 0개. 별도 호스트 전체 IPv4 필터 조회도 `.1` 소유가 없음을 확인했다.
- DHCP: 전후 Disabled. 인터페이스 GUID 유지. 어댑터 제거·비활성화 없음.
- 승인 Hyper-V VM 4대: 기존 ID와 Saved 상태 전후 동일.
- 후속 gateway 보조 관리 SSH: `192.168.111.140`, 기존 known_hosts를 strict checking으로 사용, 인증 후 `true` exit 0. 비밀번호를 파일/명령 인자로 저장하지 않았다.

### Tests

해당 주소 제거·재조회 PASS, 보조 관리 SSH PASS. 실행용 단위의 AST parse 오류 0개와 변경 cmdlet이 정확한 주소를 선택하는 Remove-NetIPAddress 두 식뿐임을 확인했다. 운영 적용한 이 단위는 [별도 소스 회귀 201개](../EV-REPO-005/metadata.md)의 모의 시험과 구분한다.

### Evidence

[address-change-result.json](address-change-result.json)에 before/after·명령·로컬 원문 SHA-256·SSH tool session을 기록했다. 원문은 ignored `runtime/ssh-readiness-2026-11-24/host-address-change-20261124T070127/`에 보존했다. 사용자 확인 대기 중에는 같은 실행 handle을 기다렸으며 반복 실행하지 않았다.

### Issues

실제 원복과 VMware 서비스 재시작 후 주소 재생성 여부는 NOT VERIFIED다. 승인 vSwitch·관리 주소 `.10.10`·Hyper-V NIC 연결·게스트 역할·Default Deny·미러링/패킷 수신은 이 변경으로 완료되지 않았다. 저장소·메모리와 다음 단계 진입 요건도 별도로 남아 있다.

### Changes

Windows 호스트의 해당 IPv4 구성만 두 저장소에서 제거했다. VMware 편집기·VM·게스트 주소·CIDR·DHCP/NAT 서비스·방화벽·IDS/SIEM·버전은 변경하지 않았다. 실제 원복은 실행하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 미커밋 작업 유지

### Gate

주소 충돌 해소 단위: PASS. GATE-HOST-01: BLOCKED, GATE-MIRROR-01: FAIL(기존 미연결), GATE-NET-01 및 이후 IDS/SIEM/E2E: BLOCKED. 하나의 주소 변경 성공을 전체 gate PASS로 확대하지 않는다.

### Next Phase

남은 호스트 준비 인수 조건과 볼륨별 용량·메모리·복구/관리 경로를 확인한 뒤 승인 Hyper-V의 네트워크 복원 단위로 진행한다. **IMPLEMENTATION IN PROGRESS**.
# 후속 관측 — 2026-11-24 08:11:44 KST

이후 작업을 마친 시점에 Windows의 정확한 `10.77.10.1` 소유 여부를 두 PolicyStore에서 재조회했다. ActiveStore 0개 / PersistentStore 0개로 해당 관측 PASS다. [후속 원장](followup-address-ownership.json)에 시각·원문 SHA를 기록했다. 미래 VMware 서비스 재생성이나 Hyper-V/guest 통신의 검증으로 확대하지 않는다.

