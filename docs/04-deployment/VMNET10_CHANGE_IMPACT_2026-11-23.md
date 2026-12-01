# VMnet10 전환 영향 범위와 남은 확인

작성일: 2026-11-23 (Asia/Seoul). 범위: Phase 0 / WP-04 전환 준비. **결과: BLOCKED.** 승인된 Hyper-V 구성·고정 주소는 유지한다. 이번 문서는 읽기 전용 관측이며 전환 적용 결과가 아니다.

> 후속 사용자 확인: VMnet10은 **Lab 전용이며 재연결 가능**하다는 답변을 [EV-HOST-006](../../evidence/EV-HOST-006/scope-confirmation.json)에 기록했다. 아래 이전 소유 범위 미확인은 당시 관측의 한계이며, 허용 작업 범위를 다시 묻는 blocker로 사용하지 않는다. 실제 바인딩/통신의 관측과 사용자 허용 범위는 구분한다. 현재 적용·원복·실행 직전 조건은 [전환 단위](VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)를 따른다. 이 문서의 주소/소켓 실측을 소급 변경하지 않는다.

근거는 [VMnet10 영향 증거](../../evidence/EV-HOST-005/vmnet10-impact.json)다. 상세 VMX 경로·원문·관리자 방화벽 결과는 Git ignored `runtime/wp04-recovery-2026-11-23/`에 보존하고, 저장소에는 비식별 VMX ID·선택 설정·SHA-256을 기록했다.

## 관측 범위

- EV-HOST-003 저장소 실사에서 이미 확인한 VMware Documents root **한 곳**을 다시 조회했다. 깊이5 / 항목5,000 / 시간20초 / VMX100개 제한이며, 실제1,217항목·VMX20개를0.381초에 확인했다. 재분석 지점·깊이 제한으로 제외된 하위 디렉터리는 없었다. 다른 사용자 프로필이나 전체 디스크를 검색하지 않았다.
- VMX20개를 모두 읽고 SHA-256, 선언 인코딩, `ethernet*.present/connectionType/vnet/networkName/startConnected/virtualDev`만 정리했다. 디스크 내용이나 전체 VMX를 증거에 덤프하지 않았다.
- 20:51 KST의 현재 사용자 인벤토리는 `windows-949-2000` 선언을 CP949 strict로 해석한 유효 참조9개, 빈 할당27개다. 앞선 EV-HOST-004의 유효 참조11개와 다르며, 빠진 두 참조의 파일은 알려진 root에서 여전히 읽을 수 있었다. 변화 원인은 추정하지 않는다. 이전 인코딩 복구 대상 두 VMX도 이번20개에 포함된다.
- 현재 인벤토리9개와 인벤토리 밖에서 발견한 VMX11개를 합친 중복 제거 수가20개다. 인벤토리 밖의 파일을 실행 중이거나 전체 VMware 등록에서 해제된 VM으로 단정하지 않는다.
- Windows는 정확한 VMnet10의 주소·경로·인터페이스·프로토콜 바인딩과 `10.77.10.1` 로컬 소켓만 조회했다. 원격 주소·프로세스 명령행·네트워크 프로브는 수집·실행하지 않았다.

## 실제 영향 대상

| 대상 | 구분 | 관측 | 전환 시 고려할 영향·한계 |
|---|---|---|---|
| VMware Network Adapter VMnet10 / ifIndex10 | 실측 연결 | Up, MAC `00-50-56-C0-00-0A`, 수동 IPv4 `10.77.10.1/24`, IPv6 link-local 주소 | 주소 점유와 인터페이스 전체 중단을 구분해야 한다. 어댑터 비활성화는 IPv6에도 영향을 준다. |
| VMnet10의 Windows IP 경로 | 실측 연결 | IPv4/IPv6 경로8개. `10.77.10.0/24` connected 경로와 `10.77.10.1/32` local 경로 포함. IPv4 interface metric35, forwarding disabled | 승인 관리망과 같은 prefix를 점유한다. 원래 경로·metric·주소를 복구 값으로 보존해야 한다. 경로 존재는 실제 도달성의 증거가 아니다. |
| Windows 프로토콜·캡처 바인딩 | 실측 연결 | 바인딩16개 중13개 enabled. IPv4/IPv6, Windows client/server, NetBT, Npcap 포함. VMware Bridge·Hyper-V switch protocol은 disabled | 해당 NIC에 연결된 프로토콜/캡처 경로의 영향이 있다. 실제 파일공유·캡처 작업 사용 여부는 별도 미확인이다. |
| Windows System 로컬 소켓 | 실측 주소 바인딩 | PID4의 TCP139 Listen, UDP137/138이 정확히 `10.77.10.1`에 바인딩 | 주소나 NIC 변경에 따른 재연결 영향을 검토해야 한다. 원격 세션이나 트래픽 발생은 확인하지 않았다. |
| SSDPSRV / QWAVE / Chrome 로컬 소켓 | 실측 주소 바인딩 | SSDPSRV의 UDP1900·동적 포트, QWAVE의 UDP2177, Chrome의 동적 UDP 포트. 프로세스 이름/PID와 해당 svchost 서비스 이름만 조회 | 일시적인 로컬 바인딩일 수 있다. wildcard·IPv6 소켓, 사용자 업무 영향은 미확인이다. |
| 알려진 VMX20개 | 범위 내 명시 사용 없음 | `vnet` 또는 `networkName`이 VMnet10인 NIC0개 | 기본 연결과 다른 root·사용자·수동 게스트의 의존성을 배제하지 않는다. 안전한 삭제/비활성화의 근거로 사용하지 않는다. |
| VMware NAT/DHCP 저장 설정 | VMnet10 명시 사용 없음 | 세 설정 파일의 SHA-256은 EV-HOST-004와 동일. NAT host device는VMnet8, DHCP 등록 세그먼트는1/11/12/8이며 VMnet10 subnet은 알려진 DHCP 설정에 없음 | 저장 설정·등록 값이다. 실행 중 서비스의 실제 VMnet10 바인딩을 증명하지 않는다. 다른 세그먼트를 사용하는 공용 서비스 전체를 중단하는 방식은 영향 범위를 넓힌다. |
| Windows Firewall ActiveStore | 적용 범위 일부 미확인 | 관리자 조회2건 성공. 인터페이스 필터650개 중 VMnet10 명시0개, Any645개. 주소 후보1개는 광범위 원격 주소 range에 `10.77.10.1`이 포함된 경우 | VMnet10 전용 규칙이 아니다. Application/Service/Security 등 전체 조건과 effective authorization은 미확인이다. |
| 승인 Hyper-V 관리망·배포 소스 | 도입 전 주소 충돌 | 승인 gateway MGMT는`10.77.10.1`, host MGMT는`10.77.10.10`. 현재 VMnet10이 gateway 주소와 관리망 connected prefix를 점유 | 기존 점유 해소 전 승인 프로파일 활성화를 진행하지 않는다. 승인 CIDR·고정 IP·vSwitch 이름은 바꾸지 않는다. |
| 다른 사용자·알려진 root 밖의 VM·수동 게스트·운영 작업 | 미확인 | 이번 범위에서 검색·시험하지 않음 | 소유자 범위 확인이 필요하다. 프로세스0건이나 명시 참조0건으로 이 영역을 PASS 처리하지 않는다. |

## VMX 연결 설정의 해석

20개 파일에서 네트워크 설정 묶음24개를 읽었다. 명시적인 custom VMnet8 연결7개, 이름이 생략된 NAT5개·bridged3개·hostonly1개·pvn7개, connectionType도 생략된 묶음1개다. bridged3개 중1개는 `present`도 명시하지 않았다.

이는 파일에 적힌 값이다. `nat/hostonly/bridged/pvn` 또는 생략된 기본값을 실제 실행 중 연결 대상에 자동 매핑하지 않았다. 모든24개에서 `networkName`은 명시되지 않았다. per-file SHA-256과 NIC별 원문 줄 번호는 영향 증거에, 실제 경로는 ignored 원문에 둔다.

## 서비스·방화벽 근거의 한계

VMware NAT/DHCP 서비스는 Running이며 각각의 PID를 관측했다. 이전 PID 한정 UDP 조회는 provider NotFound를 반환했다. 서비스 상태·설정 등록·소켓 메타데이터는 서로 다른 근거이며, VMware 내부 데이터 경로가 VMnet10을 사용하지 않는다는 판정으로 합치지 않는다. VMnet10의 명시적 host-only 유형도 이번 선택 값에서 확정하지 못했다.

Windows Firewall의 세 프로필은 Enabled / 기본 Inbound Block / 기본 Outbound Allow였다. InterfaceIndex10의 NetworkCategory 조회는 일치하는 profile을 반환하지 않아 범주를 추정하지 않았다.

광범위 주소 후보의 관측 조건은 Enabled / Outbound Block / Any profile / Any ports / LocalAddress Any다. 원격 주소 range가 대부분의 IPv4와 IPv6 주소를 포함하지만, 관련 Application·Service·Security·기타 유효 정책 조건은 수집하지 않았다. **모든 outbound 또는 승인 Lab 흐름이 차단된다고 결론내릴 수 없다.** Any/LocalSubnet 규칙도 적용될 수 있으므로 명시 인터페이스 규칙0개를 무방비·무영향·통신 성공의 증거로 사용하지 않는다. 원문의 PowerShell `RemoteAddress` 직렬화 구조는 원문 그대로 보존했다.

## 승인 Lab 소스와 충돌 지점

실행성 Hyper-V/network/IDS 설정과 정규 Compose20개 파일을 확인했다. VMnet10 직접 참조는0개이며, 승인 관리망 값·스위치 참조가 있는 파일은13개다. 문서·생성 보고서·합성 이벤트는 실제 의존성으로 세지 않았다.

주요 적용 전 참조는 다음과 같다. 소스가 존재한다는 사실을 현재 호스트·게스트에 적용됐다는 증거로 사용하지 않는다.

| 소스 | 승인 값·역할 |
|---|---|
| [01_create_vswitches.ps1](../../infrastructure/hyper-v/01_create_vswitches.ps1) | `soc-vsw-mgmt` Internal과 host `10.77.10.10/24` |
| [04_configure_host_route.ps1](../../infrastructure/hyper-v/04_configure_host_route.ps1) | `vEthernet (soc-vsw-mgmt)`에서 victim망으로 가는 next-hop `10.77.10.1` |
| [netplan_gateway.yaml](../../infrastructure/network/netplan_gateway.yaml) | gateway MGMT `10.77.10.1/24` |
| [netplan_sensor.yaml](../../infrastructure/network/netplan_sensor.yaml) | 승인 관리 gateway `10.77.10.1` |
| [gateway_nftables.conf](../../infrastructure/network/gateway_nftables.conf) | 승인 관리 접근·Wazuh 경로와 Attack→MGMT 차단 |
| [정규 Wazuh Compose](../../wazuh/docker/docker-compose.yml) | 승인 host `10.77.10.10`에 관리 포트 바인딩 |

## 변경 전 필요한 정보와 복구 조건

영향 관측 후 별도로 수행한 [VMnet10 설정 복구 사본](../../evidence/EV-HOST-005/vmnet10-recovery-copy.json)은 PASS다. 기존 접근 제한 보존 위치에 VMware 설정3개와 네트워크 원래 값 JSON1개, 총4개 파일을 보존했고 원본 전후·사본 SHA-256이 일치했다. 정확한 `HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\vmnet10` 하위만 registry export하고 범위를 검증했다. 이 후속 결과는 앞선 선택 메타데이터 수집과 구분한다. **restore/import/undo 적용은 BLOCKED**이며, 같은 물리 Disk0의 사본이므로 독립 장치 복구 사본으로 판정하지 않는다. 원본 설정이나 어댑터 상태는 변경하지 않았다.

소유자가 확인해야 할 정보는 **알려진 root 외부·다른 사용자의 VMnet10 사용 여부와, 확인된 Windows/앱 바인딩의 일시 재연결 영향을 허용할 범위**다. 수동 고정 IP 게스트·파일공유·캡처 작업도 여기에 포함한다. 이것이 확인되기 전 전체 의존성 판정은 BLOCKED다.

1. VMnet10의 정확한 어댑터·MAC·주소·IPv4/IPv6 경로·interface/binding 원래 값을 보존하고 현재 관리 재접속 경로와 원복 순서를 확정한다.
2. 확보된 설정 사본·registry export·원래 네트워크 값과 정확한 undo 절차를 대조한다. 설정 사본 PASS를 import/원복 적용이나 복구 시험 PASS로 올리지 않는다. VM 디스크/Saved 상태 보존도 별도의 보존 단위다.
3. VMware 저장 subnet 설정과 Windows 주소 상태가 일치하는 하나의 변경안을 정한다. 단순 Windows 주소 제거를 영구 충돌 해소로 확정하지 않는다. 어댑터 삭제나 공용 NAT/DHCP 서비스 일괄 중단을 기본 방법으로 삼지 않는다.
4. 별도로 승인된 전환 후 Connectivity → Routing → Default Deny Firewall → Mirroring → Sensor tcpdump 순서로 검증한다. 같은 attacker→victim 흐름의 센서 가시성 전에는 IDS/SIEM 의존 작업을 진행하지 않는다.

실행한 호스트 변경은 없다. VM/서비스/주소/route/binding/firewall을 수정하지 않았으며 네트워크 시험도 수행하지 않았다. 원래 게이트를 유지한다: **GATE-HOST-01=BLOCKED / GATE-NET-01=BLOCKED.** 이번 구간의 PASS는 개별 파일·메타데이터 조회 성공에 한정하며 전환·복구·부팅·패킷 가시성 PASS가 아니다.

Git: `main` / 기준 `3db8b8af434e824f664f72f4a31957a8afa9f00d` + 미커밋 증거·문서. 새 커밋은 만들지 않았다. 다음 단계는 완료된 설정 사본 근거와 소유 범위·허용 중단을 대조한 뒤 정확한 전후 값과 원복을 갖춘 단일 전환안을 검토하는 것이다.
