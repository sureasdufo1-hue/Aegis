# EV-NET-007 — 기존 연결 재확인과 게스트 설정 복구 준비

Evidence ID: EV-NET-007  
Requirement: 기존 연결·실제 라우팅 역할 식별, 설정 변경 전 사본과 구문 검증  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [역할 복원 실행서](../../docs/04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)  
Implementation Phase: 역할 전환 전 사전 보존. NIC 추가·역할 이전은 미적용  
Test: VMX/PVN/guest route 대조, 설정 사본 SHA, 원본 Netplan 격리 generate·원본 nft check-only  
Scenario: EXISTING-CONNECTION-RECOVERY-20261124  
Timestamp: guest snapshot 2026-11-24 10:19:27–10:20:10 KST; VMX 재확인 10:23:04 KST; PVN 표시명 확인 10:27:48 KST. 구문검사 시작·종료는 아래 JSON에 기록  
Component: 기존 VMware 4VM; 구문검사는 gateway/sensor  
Expected: 기존 연결을 중복 구성하지 않고 실제 역할 차이와 안전한 사전 작업을 구분  
Actual: 기존 7 NIC/PVN 연결 유지, sensor의 라우팅 역할 확인. 설정 사본 40개/26,051 bytes 해시 일치. 구문검사 4개 exit0, 운영 설정·상태 불변  
Result: **PASS — 재조회·선택 설정 사본·원본 구문검사 범위만**. 전체 역할 전환은 **BLOCKED**  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 신규 트래픽·캡처·탐지 시험 없음  
Git Commit: 미커밋. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 기존 연결과 추가 요청의 이유

기존 연결은 정상이며 [앞선 실제 ping/PCAP](../EV-NET-006/metadata.md)에서 통신을 확인했다. 이번 재조회는 그 연결을 다시 만들 필요가 있다는 주장이 아니다.

| VM | 현재 연결 | 현재 역할 |
|---|---|---|
| soc-gateway | NAT + LAN segment TRANSIT_NET | 관리망/외부 경로. 공격·피해망 route는 sensor `.10.20` 경유 |
| soc-sensor | TRANSIT_NET + RED_NET + BLUE_NET | `.10.20`, `.20.1`, `.30.1`, IPv4 forwarding=1인 실제 라우터 |
| soc-attacker | RED_NET | `.20.50`, default `.20.1` |
| soc-victim | BLUE_NET | `.30.100`, default `.30.1` |

현재 내부 경로는 `attacker → sensor(라우터) → victim`이다. 승인 목표는 gateway가 라우팅/보안 경계를 맡고 sensor가 무L3 패시브 관측을 맡는 것이다. 추가 요청했던 NIC 두 개는 **gateway에 RED_NET·BLUE_NET 경로를 준비하여 라우팅 역할을 옮기기 위한 것**이다. 기존 NAT·TRANSIT_NET의 재연결 요청이 아니다.

PVN 표시명은 VMware `preferences.ini`의 `pref.namedPVNs` 50–56행만 읽어 기존 ID와 대조했다. MGMT=`TRANSIT_NET`, ATTACK=`RED_NET`, VICTIM=`BLUE_NET`이다. Custom VMnet이나 VMnet10 번호로 치환하지 않는다. 4개 VMX의 해시는 EV-HOST-014/EV-NET-006 당시와 일치한다.

사용자가 기존 연결의 재작업 이유를 질문하여 추가 연결 요청은 우선 보류하고 읽기·사본·격리 구문검증을 진행했다. 질문을 기존 sensor 라우터 구성의 최종 승인이나 설계 변경으로 해석하지 않는다.

## 이번에 확보한 사본

Netplan/NetworkManager 연결 정의, sysctl 설정, nftables 설정을 선택하여 **40개·26,051 bytes**를 수집했다. path·원래 소유 UID/GID·모드·bytes·SHA-256을 기록하고 로컬 사본 bytes와 모두 대조했다. 전체 nft text/JSON과 주소·route·rule·forwarding 관측도 원문에 있다.

원문과 사본은 ignored `runtime/vmware-role-restore-2026-11-24/`에 보존한다. 공개 JSON에는 설정 내용·base64를 포함하지 않고 파일 메타데이터·해시·선별 관측을 기록했다. SSH/sudo 자격 증명은 대화형 입력으로만 제공했다. 이 사본은 **선택한 네트워크 설정 파일**의 사본이며 VM 디스크 백업, 실제 원복 성공, 전체 게스트 복구를 증명하지 않는다.

| VM | 사본 파일 수 | bytes |
|---|---:|---:|
| gateway | 13 | 8,709 |
| sensor | 13 | 8,544 |
| victim | 12 | 8,302 |
| attacker | 2 | 496 |

gateway SSH의 실제 peer는 `192.168.111.1 → 192.168.111.140:22`, 내부 세 게스트가 보는 peer는 `10.77.10.1`이다. 두 관리 경로를 같은 source로 가정하지 않는다. attacker는 NetworkManager 구성이며 networkd가 비활성이라 `networkctl status`가 exit1을 반환했다. 이는 다른 renderer의 상태이며 해당 조회를 PASS로 표기하지 않는다.

## 운영 적용 없는 구문검사

gateway와 sensor 각각 root 소유 임시 디렉터리에 현재 Netplan/nftables 원본을 복사했다. 임시 파일 모드는600이며 아래 검사만 실행했다.

```text
netplan generate --root-dir <isolated-temporary-directory>
nft -c -f <isolated-temporary-directory>/etc/nftables.conf
```

각각 exit0이다. 격리된 networkd unit은 gateway2개/sensor3개가 생성됐고 해시를 기록했다. 임시 디렉터리는 context 종료로 정리됐다. 검사 전후 실제 nft ruleset·주소·route·forwarding의 정규화한 상태 해시 및 원본 파일 bytes가 일치한다. Netplan apply/try, nft 정책 적용, 서비스 재시작은 실행하지 않았다.

이 결과는 **기존 원본의 구문과 사본 검증**이다. 현재 ACCEPT 정책의 적합성, 신규 최종 방화벽 후보, 새 NIC 설정, 시한 원복 작동을 PASS로 만들지 않는다.

## 새로 확인한 의존성

victim Wazuh Agent의 client/server 주소·port·protocol만 추출한 결과 `10.77.10.30:1514/TCP`이며 실제 해당 established 소켓도 관측했다. 승인 Windows 관리 호스트 `.10.10`과 다르다. Manager/Indexer/Dashboard까지 추적하지 않았으며 기존 soc-siem을 승인 SIEM으로 편입하거나 Agent 설정을 변경하지 않았다. 후속 방화벽 적용 전에 이 기존 흐름의 영향과 최종 관리 경로를 구분해야 한다.

NIC 추가·IP·route·forwarding·방화벽 적용 0건이다. 새 VM/서비스를 시작하지 않았고 Hyper-V 작업도 수행하지 않았다. task-local SSH 포워딩은 조회 후 종료했다.

실행 시각·20개 원문 SHA·40개 파일 원장은 [connection-recovery-review.json](connection-recovery-review.json)을 참조한다.

## Phase Result

Phase: 기존 VMware 연결 재확인과 사전 복구 준비  
Status: **BLOCKED**

### Completed

- 기존 NIC7개/PVN3개와 실제 라우터 역할을 재확인하고 LAN segment 표시명을 발견했다.
- 선택한 guest 설정 사본40개와 SHA를 대조했다.

### Runtime Values

- gateway NAT+TRANSIT_NET, sensor TRANSIT_NET+RED_NET+BLUE_NET.
- gateway/sensor IPv4 forwarding=1. sensor가 `.20.1/.30.1` 소유.

### Tests

- 40개 설정 사본 SHA 일치 PASS.
- gateway/sensor 원본 Netplan 격리 generate 및 nft check-only 각각 exit0.
- 운영 설정·주소/route/forwarding/nft 상태 불변 확인.

### Evidence

- EV-NET-007의 machine-readable review, 해시 원문20개, ignored guest 설정 사본.

### Issues

- gateway/sensor 역할·무L3 monitor·Default Deny 미충족.
- 기존 `.50/.100`과 고정 `.20/.20` 주소 결정, victim Agent `.10.30` 경로, 관리자 GUI 입력 제약.

### Changes

- 로컬 사본·문서 추가. 운영 네트워크·VM·서비스 변경0건.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

- GATE-FW-01: FAIL — 기존 ACCEPT 정책 유지.
- GATE-NET-01 / GATE-MIRROR-01: BLOCKED — 승인 역할의 무L3 패시브 가시성 미시험.

### Next Phase

기존 연결의 재작업과 gateway 역할 이전을 구분한다. 관리자 GUI 입력 경계에서 지원되는 NIC 추가 방법을 확보한 뒤 [실행서](../../docs/04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)의 역할 이전을 진행한다. 지금 확보한 사본·원본 구문검사는 그 사전 보존에 한정된다.
