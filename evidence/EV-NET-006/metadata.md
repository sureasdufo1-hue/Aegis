# EV-NET-006 — VMware 게스트 재조회와 실제 ICMP/PCAP 대조

Evidence ID: EV-NET-006  
Requirement: 연결·라우팅·방화벽·무L3 패시브 가시성, 객관적 증거에 의한 PASS  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [DESIGN-ISSUE-003](../../docs/02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md)  
Implementation Phase: VMware Phase 4–8 선행 진단; 역할 전환은 미적용  
Test: SSH/root 읽기 조회 4대, 단일 피해 대상 ICMP 3회, 양단 PCAP 전체 레코드·체크섬·흐름·payload·SHA 대조  
Scenario: AS-IS-ICMP-3-20261124 (`10.77.20.50 → 10.77.30.100`)  
Timestamp: 게스트 조회 2026-11-24 09:59:33–10:00:10 KST; capture 10:02:19.707368–10:02:41.497077 KST  
Component: 기존 VMware soc-gateway/soc-sensor/soc-attacker/soc-victim  
Expected: 현 접속과 트래픽 경로를 실측하고 승인 패시브 기준과 구분  
Actual: SSH 4대/root 조회, ping 3/3, 양단 요청 3·응답 3 일치. sensor가 실제 라우터이고 gateway/sensor filter는 ACCEPT  
Result: **PASS — 이번 읽기 조회·AS-IS 라우터 경로 연결 smoke에 한정**. 전체 단계는 **BLOCKED**  
PCAP: 아래 원본 두 개, 각 708 bytes / Ethernet / 6 records  
Rule / Related Alert / Incident / ATT&CK: 해당 없음 — 연결 확인 ping이며 탐지·공격·기법 매핑 시험이 아님  
Git Commit: 기록은 미커밋. 작업 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 실제 실행과 판정

기존 gateway NAT `192.168.111.140`로 인증하고, gateway를 경유하는 SSH 포워딩을 `127.0.0.1:22022/22023/22024`에만 열어 세 게스트를 조회했다. 기존 공개 host key를 고정하여 사용했다. 자격 증명은 대화형 SSH/sudo 입력으로만 제공했다. 임시 포워딩은 종료했으며 후속 호스트 조회에서 해당 listen 소켓 0개다.

| 대상 | 실제 NIC / IPv4 | 실제 역할·상태 |
|---|---|---|
| gateway | ens33 `192.168.111.140/24`, ens37 `10.77.10.1/24` | NAT+MGMT. 공격·피해망 static route는 sensor `.10.20` 경유. IPv4 forwarding=1 |
| sensor | ens33 `.10.20/24`, ens37 `.20.1/24`, ens38 `.30.1/24` | IPv4 forwarding=1. 내부 두 망의 라우터이며 3 NIC 모두 IPv6 link-local도 보유 |
| attacker | eth0 `10.77.20.50/24` | default `.20.1` |
| victim | ens33 `10.77.30.100/24` | default `.30.1` |

gateway/sensor의 nft filter input·forward·output은 모두 accept이고 filter rule은 0개다. gateway의 추가 3개 NAT MASQUERADE는 접근제어 규칙이 아니다. nft 원문과 iptables의 호환성 경고를 함께 보존했으며, nft 조회를 정책 판정 근거로 사용한다.

sensor의 기존 Suricata는 `-V`에서 **8.0.6**, 서비스는 active/running이다. victim의 기존 Wazuh Agent 패키지는 **4.14.7-1**, 서비스는 active/running이다. 설치·재시작·통합 시험은 수행하지 않았다. Snort/libDAQ는 이번 PATH·dpkg 조회에서 확인되지 않았다. Ubuntu 3대의 **24.04.4 LTS** 차이는 [VERSION-DRIFT-003](../../docs/09-troubleshooting/VERSION-DRIFT-003-VMWARE-GUEST-OS.md)에 기록했다.

## ICMP와 PCAP

두 캡처가 `listening on` 준비를 보고한 뒤 attacker에서 아래 명령을 **한 번** 실행했다.

```text
ping -n -c 3 -W 2 -w 8 -e 43724 -p 534f432d415349532d49434d50 10.77.30.100
```

sensor ens38와 victim ens33에서 `tcpdump -p -s 160 -U -c 6`을 사용했다. BPF는 `icmp and host 10.77.20.50 and host 10.77.30.100 and icmp[4:2] = 43724`다. 각 6패킷·4KiB 상한, 준비 대기 5초, 준비 후 종료 대기 45초와 SIGINT 유예 3초로 제한했다. 실제 capture 창은 sensor **9.263990초**, victim **21.719418초**이며 20초 이내라고 주장하지 않는다. 둘 다 count 도달로 정상 종료했고 kernel drop은 정확히 0이다. 게스트 임시 PCAP 디렉터리는 수집 스크립트의 TemporaryDirectory 종료로 정리됐다.

| PCAP ID | 실제 수집 파일 | SHA-256 |
|---|---|---|
| PCAP-20261124-ASIS-ICMP-SENSOR-001 | [sensor-asis-icmp.pcap](sensor-asis-icmp.pcap) | `9acea757e903b4f21e6e4743bc24ab3b436f6368aab75af5e776fc1695ed04ed` |
| PCAP-20261124-ASIS-ICMP-VICTIM-001 | [victim-asis-icmp.pcap](victim-asis-icmp.pcap) | `a4232124da9b5d103316d456674d2002772f9efd3099579bc2b3e484add911fb` |

두 파일은 이번 허가된 Lab ping의 실제 캡처다(`data_provenance=RUNTIME`, `traffic_origin=CONTROLLED_LAB_ICMP`). 기존 합성 PCAP 6개와 섞거나 합성 manifest를 덮어쓰지 않았다. 필터를 통과한 ICMP만 보존했고 SSH·서비스 payload는 포함하지 않는다.

기존 strict PCAP parser로 classic 2.4/Ethernet, 전체 packet header/payload 길이, snaplen·원래 길이·정확한 EOF를 검사했다. 추가 검증은 IPv4/ICMP 길이·비단편·체크섬, ID 43724, sequence 1–3별 요청/응답 각각 1개, payload SHA 일치, 양단 packet multiset 일치, packet timestamp의 실제 capture 창 포함 여부다. 원격 캡처 SHA와 로컬 bytes SHA 및 evidence 사본이 일치한다. 다른 검토 에이전트가 두 PCAP bytes와 원본 envelope를 독립 대조했다. 오프라인 구조·해시 검증 자체가 수집 출처를 인증하는 것은 아니며, 이번 SSH 실행·수집 스크립트·envelope·시각을 함께 근거로 연결했다.

모든 frame의 Ethernet 상대는 **sensor victim NIC MAC ↔ victim MAC**이다. sensor 자신이 송수신하는 라우터 트래픽이며 제3자 패시브 수신 증거가 아니다. `-p`도 기존 NIC의 promiscuous 상태를 부정하는 증거로 사용하지 않는다.

## 보존·저장소·UI 제약

대상4 VMX의 읽기 사본 **16,338 bytes**를 ignored runtime에 확보하고 원본/사본 SHA를 대조했다. 해시는 EV-HOST-014 당시와도 일치한다. 이는 **VMX 설정 사본**이며 실행 중 디스크·게스트 설정·복구 가능한 전체 VM 백업을 확보한 것으로 표시하지 않는다.

10:07:47 KST 단일 표본은 C: **41.376GiB**, I: **79.846GiB**, 가용 RAM **18.42GiB**다. 단일 표본으로 HOST 자원 gate를 PASS로 승격하지 않는다. 다음 전환은 기존4 VM/3 PVN을 재사용하므로 새 VM 디스크를 만들지 않는다. 현재 증거 PCAP 합계는 1,416 bytes다. 게스트 설정의 변경 전 사본과 안정된 디스크 복구 방식·추가 SIEM 예산은 적용 전에 별도로 확보/검증해야 한다. 공간 확보 목적으로 기존 VM·디스크·스냅샷·Docker 자료를 삭제하지 않는다.

Computer Use가 `soc-gateway - VMware Workstation` 창에 대해 **higher Windows integrity로 접근성 제한**을 보고했다. 전면 관측은 복구했으나 메뉴 클릭 후 설정 메뉴가 열리지 않았다. 설정 대화상자·NIC hot-add 가능 여부는 NOT VERIFIED이며 NIC를 추가하지 않았다. 실행 중 VMX를 편집하는 우회는 사용하지 않았다.

원문·실행 스크립트·검증 결과·VMX 사본 경로와 **17개 원문 SHA**는 [vmware-guest-smoke-review.json](vmware-guest-smoke-review.json)에 있다. 큰 원문과 VMX 사본은 ignored `runtime/vmware-transition-2026-11-24/`에 보존했다. 첫 터미널 렌더링 수집의 불완전 출력은 제외하고 파일로 직접 받은 v2 base64/JSON 전체 검증본만 사용했다.

## Phase Result

Phase: VMware 연결·역할·방화벽 실측 및 AS-IS ICMP smoke  
Status: **BLOCKED**

### Completed

- SSH/root 조회 4대와 실제 ICMP 3/3 응답·양단 PCAP 6개 일치 확인.
- VMX 설정 사본 4개 확보 및 SHA 일치 검증. 임시 SSH 포워딩 종료.

### Runtime Values

- sensor 라우터/IPv4 forwarding=1/무L3 monitor 없음. gateway/sensor ACCEPT 정책.
- 기존 Suricata 8.0.6 및 victim Wazuh Agent 4.14.7 상태만 관측.

### Tests

- 2×708-byte PCAP 전체 구조·체크섬·ID/seq·payload·시각·해시 검증 PASS.
- VMX 설정 사본과 원본 4쌍의 해시 일치 PASS.

### Evidence

- EV-NET-006, 위 PCAP 2개, machine-readable review 및 해시 원문 17개.

### Issues

- sensor/gateway 역할 교정, Default Deny, 실제 무L3 제3자 유니캐스트 가시성 미충족.
- 승인 `.20.20/.30.20`과 현 `.20.50/.30.100` 주소 결정 미결. OS drift와 관리자 GUI 입력 제약.

### Changes

- 로컬 증거·설정 사본·문서 추가. VM 전원/NIC/VMnet/IP/route/firewall/서비스 구성 변경 0건.

### Git

Branch: main  
Commit: 새 커밋 없음  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

| Gate | Result | 근거 |
|---|---|---|
| GATE-FW-01 | FAIL | 실제 Default Deny 미충족 |
| GATE-NET-01 | BLOCKED | 승인 주소·무L3 패시브 경로 미구현/미시험 |
| GATE-MIRROR-01 | BLOCKED | router 자기 송수신만 관측 |
| GATE-SURI-01 및 후속 IDS/SIEM | BLOCKED | 패시브 가시성 선행 조건 미충족 |

### Next Phase

[VMware gateway/sensor 역할 복원](../../docs/04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md). gateway NAT 관리 경로를 보존해 기존 PVN 두 개의 zone NIC를 준비하고, `.1` 라우팅 역할을 중복 없이 이전한다. sensor를 무L3 패시브 역할로 전환하고 Default Deny 검증 후 제3자 victim 유니캐스트를 양단 대조한다.
