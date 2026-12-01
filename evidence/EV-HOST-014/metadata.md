# EV-HOST-014 — VMware 전환 결정과 기존 실행 환경 확인

Evidence ID: EV-HOST-014  
Requirement: 최신 사용자 VMware 사용 지시; AGENTS.md / ADR-013 / 객관적 증거  
Design: 기존4VM 재사용;3zone·gateway 경계·passive sensor·버전/게이트 유지  
Implementation Phase: 플랫폼 정합화 / 기존 자산 읽기 전용 발견  
Test: vmrun list/getGuestIPAddress, VMX 선택 키·전체 SHA, 실행 파일 버전, PVN ID 대응  
Scenario: Hyper-V 추가 작업을 중단하고 실제 사용 중인 Workstation 자산 확인  
Timestamp: 2026-11-24T09:43~09:47+09:00, 개별 시각은 원장 참조  
Component: VMware Workstation Pro / 기존4VM  
Expected: 대상 VM 식별·현재 NIC/segment·버전·관측 한계 기록  
Actual: 설치17.5.2, 대상4VM 실행, 별도 soc-siem 포함 총5실행, 서로 다른3PVN 발견  
Result: 결정 기록/읽기 수집 PASS; 구성 전환·패킷·최종 gate BLOCKED  
PCAP / Rule / Incident / ATT&CK: 새 캡처·공격·룰·사건·매핑 없음  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: VMware 플랫폼 결정과 현재 자산 식별  
Status: PASS

### Completed

- 사용자 직접 지시를 [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 플랫폼 선택으로 기록했다. Hyper-V gateway observer는 실행하지 않았고 사용자 결정에 따라 즉시 거부하는 guard를 넣었다. Start/Save·새 OS 설치는 수행하지 않았다.
- 기존 Workstation 실행 목록과 대상4VM의 VMX를 읽었다. VMX 내용은 네트워크/기본 하드웨어 키만 화이트리스트로 추출했고 전체 파일 SHA를 기록했다. 설정을 편집하지 않았다.
- 공식 [Workstation17 가이드](https://techdocs2-prod.adobecqms.net/content/dam/broadcom/techdocs/us/en/pdf/vmware/desktop-hypervisors/workstation/vmware-workstation-pro-17-0.pdf)에서 다중 NIC·host-only·LAN segment 지원을 확인했다. Windows Workstation의 제3자 유니캐스트 전달을 실제 검증한 것으로 확대하지 않는다.

### Runtime Values

Workstation 실행 파일 버전: **17.5.2 build-23775571**. 설정된 대상4VM은 각각2vCPU/4096MiB이며 VMX의 `guestOS=ubuntu-64`는 구성 라벨이다. 실제 OS/버전은 이번 읽기로 확인하지 않았다. `soc-siem`은 별도 실행 자산으로만 관측했으며 이번4역할에 편입하거나 변경하지 않았다.

| 설정 그룹 | 현재 연결된 NIC |
|---|---|
| 관리 역할 PVN | gateway ethernet1 + sensor ethernet0 |
| 공격 역할 PVN | attacker ethernet0 + sensor ethernet1 |
| 피해 역할 PVN | victim ethernet0 + sensor ethernet2 |
| 기존 NAT 경로 | gateway ethernet0 |

정확한 PVN ID와 MAC·VMX 경로/해시는 [원장](vmware-platform-review.json)에 기록했다. `pvn` 세그먼트의 표시 이름을 추정하지 않으며 VMnet10과 같은 네트워크로 취급하지 않는다. 현재 배치는 gateway2NIC/sensor3NIC/attacker1/victim1이고 목표인 gateway 라우팅 전담·sensor 관리/monitor 분리와 아직 차이가 있다.

VMware Tools 응답은 gateway192.168.111.140, sensor10.77.10.20, attacker10.77.20.50, victim10.77.30.100이었다. query exit0은 주소 응답의 증거다. 패킷 연결·모든 guest NIC 주소·고정 IP 기준 승인·현재 SSH 인증의 증거가 아니다.

### Tests

4개 VMX의 최초/후속 읽기 SHA가 일치하고 PVN membership이3개의 서로 다른 ID로 분리됨을 대조했다. 대상4GuestIPAddress 응답 exit0, 버전 메타데이터·원문 SHA·로컬 링크를 확인했다. ping/tcpdump·공격·Suricata/Snort/Wazuh 실환경 시험은 하지 않았다.

### Evidence

[vmware-platform-review.json](vmware-platform-review.json): 읽기 원문4개 SHA와 대상별 설정/주소 응답. 기존 Hyper-V 결과는 EV-NET-004/005의 당시 구성 실측으로 보존하며 VMware 실측으로 재분류하지 않는다. 이번 Hyper-V 준비 단계의 선택 함수 시험도 실행기/VM 기동 증거로 사용하지 않는다.

### Issues

기존 SSH 실측(EV-NET-002)은 sensor의 라우팅/존 주소와 ACCEPT 정책을 확인했다. 이번에는 guest 내부를 재조회하지 않았으므로 그 상태를 새 사실로 단정하지 않는다. 우선 실제 guest 상태를 재조회하고 gateway/sensor 역할과 기본거부 정책을 교정할 범위를 확정해야 한다.

Host 관리 경로·SIEM 바인딩, 현재 `.50/.100` 주소와 기존 `.20/.20` 기준의 차이, 무L3 monitor와 제3자 유니캐스트 전달은 미결이다. promiscuous flag·PVN membership·라우터 자기 NIC의 패킷 수신만으로 passive capture PASS를 주지 않는다.

### Changes

ADR/운영 지침/문서와 metadata만 변경했다. VMnet 일괄 초기화·VMX/guest NIC/IP·VM 전원·디스크·스냅샷·방화벽·서비스·버전·Windows 가상화 기능은 변경하지 않았다. Hyper-V의 기존 VM/스위치/복구 사본은 삭제하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

결정/자산 수집: PASS.  
VMware GATE-HOST-01 / GATE-NET-01 / GATE-MIRROR-01: BLOCKED — 플랫폼 선택과 runtime 수용은 별개다.

### Next Phase

기존 VMware 접속 경로를 유지한 읽기 전용 guest 점검→역할/주소 차분 계획→무L3 monitor와 victim 유니캐스트 동시 tcpdump/PCAP/SHA 검증 순서로 진행한다. 선행 네트워크/방화벽/가시성 전에는 IDS/SIEM 의존 작업을 승격하지 않는다. **IMPLEMENTATION IN PROGRESS**.
