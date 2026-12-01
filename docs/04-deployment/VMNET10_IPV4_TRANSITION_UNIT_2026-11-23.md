# VMnet10 IPv4 점유 해소 전환 단위

작성일: 2026-11-23 (Asia/Seoul). 범위: native 편집기 사전 확인과 직접 Computer Use 시도. **전환 BLOCKED — 현재 직접 입력 효과 미확인 / Apply 미실행.** 최신 결과는 [EV-HOST-009](../../evidence/EV-HOST-009/metadata.md), 앞선 pending 관측은 [EV-HOST-008](../../evidence/EV-HOST-008/metadata.md)에 기록했다.

사용자의 명시적 확인 **“VMnet10은 Lab 전용이며 재연결 가능”**을 `USER_CONFIRMED_SCOPE`로 반영했다. 소유 범위와 VMnet10 재연결 허용 조건은 충족 상태다. 과거 다른 사용자·미등록 VM 범위의 미확인을 같은 권한 장애물로 반복하지 않는다. 사용자 확인은 권한·범위의 근거이며, 실제 사용이 전혀 없었다는 실측 판정은 아니다.

정확한 전후 값·단계·출처 SHA-256은 [전환 계획 JSON](../../evidence/EV-HOST-006/vmnet10-transition-plan.json)에 있다. 이전 관측은 [영향 증거](../../evidence/EV-HOST-005/vmnet10-impact.json), 복구 자료는 [설정 사본 증거](../../evidence/EV-HOST-005/vmnet10-recovery-copy.json)에 구분해 보존한다.

## 고정 조건과 최신 시작 값

승인 Lab은 host MGMT `10.77.10.10/24`, gateway MGMT `10.77.10.1/24`, sensor MGMT `10.77.10.20/24`를 유지한다. Attack/Victim CIDR, 승인 vSwitch3개, sensor monitor 무IP 조건도 유지한다. VMware의 기존 논리 VMnet10 subnet도 이번 단위에서 다른 CIDR로 바꾸지 않는다.

| 항목 | 최신 읽기 전용 값 |
|---|---|
| 대상 | VMware Network Adapter VMnet10 / 설명 VMware Virtual Ethernet Adapter for VMnet10 / ifIndex10 / MAC `00-50-56-C0-00-0A`. GUID는 JSON의 target에 보존 |
| IPv4 ActiveStore | `10.77.10.1/24`, Manual, Preferred, SkipAsSource=false |
| IPv4 PersistentStore | 같은 주소·prefix, Manual, Invalid. 저장소별 상태를 기록한 것이며 DAD 실패로 판정하지 않음 |
| IPv6·경로 | IPv6 link-local1개와 ActiveStore 경로8개. PersistentStore route 조회는 해당 ifIndex의 일치 레코드를 반환하지 않음 |
| 인터페이스 | IPv4 DHCP disabled / forwarding disabled / metric35 / MTU1500. IPv6 설정은 별도 원문에 보존 |
| 바인딩 |16개. 원래 component별 enabled 값은 JSON에 보존 |
| VMware 저장 설정 | VMnet10 subnet `10.77.10.0`, mask `255.255.255.0`, UseAdapter=1, AdapterInstalled=1 |
| 공식 편집기 | Workstation17.5.2 build23775571 관리자 화면에서 VMnet10 선택·현재값 확인. Host-only, host connection Connected, host 연결 checked, local DHCP unchecked, subnet10.77.10.0 / mask255.255.255.0, Apply disabled |
| 복구 자료 재검증 | 설정3개+원래 네트워크 JSON1개, 총4개 원본/사본 해시 일치. 정확한 VMnet10 registry export 해시도 일치. restore/import/undo는 미시험 |

Native GUI 현재값은 후속 EV-HOST-007의 실제 관리자 스크린샷·접근성 트리로 확인했다. 체크값·행 선택의 직접 근거는 스크린샷이다. UseAdapter=1만으로 GUI 상태를 대신하지 않는다. 설치 편집기는 `C:\Program Files (x86)\VMware\VMware Workstation\vmnetcfg.exe`, SHA-256은 `777fec25a9c79230023f3c2bd23e8054bbb8591d979a69f849a17d3086c5cc04`다.

## 방법 비교와 선택

| 방법 | 변경 범위 | 이번 계획에서의 역할 |
|---|---|---|
| **A. VMware Native 편집기에서 VMnet10의 host virtual adapter 연결 제외** | 호스트 연결 전체이므로 IPv4·IPv6·프로토콜/캡처 바인딩·로컬 소켓 재연결 영향이 포함된다. 논리 VMnet10과 기존 subnet은 유지 | **영구 후보로 선택.** 현재17.5.2 GUI와 Apply 범위를 먼저 확인하는 조건부 단위 |
| B. Windows에서 정확한 IPv4를 Active/Persistent 양쪽에서 제거 | 어댑터와 IPv6·바인딩 설정을 남기고 해당 IPv4 할당을 제거. IPv4 소켓에는 영향이 있다 | 임시 진단 후보. VMware 저장 설정이 host 연결을 계속 정의하므로 영구 완료로 판정하지 않음 |
| C. VMnet10의 IPv4 프로토콜 binding만 해제 | Microsoft 예제상 어댑터 재시작과 다른 binding의 연쇄 변경 가능성이 있다. 일시적 IPv6 무중단을 보장하지 못함 | 비교 항목이며 선택하지 않음 |

Broadcom 공식 문서는 Virtual Network Editor의 **“Connect a host virtual adapter to this network”**를 호스트 어댑터 포함/제외 제어로 설명한다. 환경 목록은15.x까지이므로17.5.2의 정확한 GUI·적용 영향은 별도 관측한다. 해당 제어를 IPv4 주소 하나만 지우는 기능으로 해석하지 않는다. [Broadcom KB339371](https://knowledge.broadcom.com/external/article?legacyId=1018697)

Windows 주소는 ActiveStore와 재시작 때 적용되는 PersistentStore를 구분해 읽을 수 있다. 이번에 양쪽 주소를 관측했으므로 ActiveStore만 없어지는 결과를 영구 해소로 판정할 수 없다. VMware 설정 재적용·복구·업그레이드로 host 연결/주소가 돌아오는 경우도 재검증 대상이다. [Get-NetIPAddress](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipaddress?view=windowsserver2025-ps), [Remove-NetIPAddress](https://learn.microsoft.com/en-us/powershell/module/nettcpip/remove-netipaddress?view=windowsserver2025-ps)

binding 해제·재활성화는 어댑터 재시작과 종속 binding 변경이 발생할 수 있으므로 단순 주소 제거와 동일하지 않다. [Disable-NetAdapterBinding](https://learn.microsoft.com/en-us/powershell/module/netadapter/disable-netadapterbinding?view=windowsserver2025-ps), [Enable-NetAdapterBinding](https://learn.microsoft.com/en-us/powershell/module/netadapter/enable-netadapterbinding?view=windowsserver2025-ps)

## A 단위 — 사전 확인부터 적용 후 판정까지

아래는 기존 적용 절차다. EV-HOST-006에서는 계획만 작성했고, EV-HOST-007에서는 1~2의 제한된 재조회·GUI 현재값 확인을 수행했다. EV-HOST-008에서는 사용자 조작으로 3의 체크 한 항목을 미적용 편집했지만 4의 영향 범위를 확인하지 못해 Cancel로 폐기했다. Apply·5~8의 전환 검증은 미실행이다. WhatIf·주소/어댑터/registry/서비스 설정 적용도 하지 않았다.

1. **읽기 전용 재확인:** 실제 대상의 이름·설명·GUID/MAC·현재 ifIndex, 두 IPv4 store, IPv6·route·binding, 로컬 소켓, 공유 NAT/DHCP 상태/PID, 설정 사본 해시를 갱신한다. 현재 ifIndex10과 다르면 기존 번호를 재사용하지 말고 계획의 정확한 대상 매핑을 갱신한다. 사용자 범위 확인은 이미 충족된 조건으로 취급한다.
2. **공식 GUI 읽기 전용 확인:** 지원되는 관리자 문맥에서 설치된 VMware 편집기의 VMnet10 행만 선택한다. 실제 network type, subnet/mask, host 연결 체크값, DHCP/NAT 표시, 미적용 변경 내역을 기록한다. 현재 subnet/mask는 위 표와 같아야 한다. 다른 type으로 바꿔야 하거나 체크값이 기존 관측과 모순되면 Apply 전에 멈춘다.
3. **한 항목만 편집하는 제안:** VMnet10의 host 연결을 checked→unchecked로 바꾸는 것만 준비한다. 논리 VMnet10, subnet/mask, NAT/DHCP, 다른 VMnet은 유지한다. Remove Network·Restore Defaults·직접 registry 수정/임포트를 사용하지 않는다. 도구가 Windows의 호스트 어댑터를 제외하거나 재생성할 수 있으므로 장치 식별자와 IPv6까지 보존된다고 가정하지 않는다.
4. **Apply 중단 기준:** 표시되는 변경 내역/확인창을 검토한다. 다른 세그먼트 변경이나 공용 NAT/DHCP 재시작을 요구하면 Cancel하고 이 단위를 종료한다. 이용 가능한 화면으로 필요한 범위를 확인할 수 없으면 그 도구 한계를 기록하고 Apply를 보류한다. 별도 실행 단계에서 이 조건을 통과한 뒤에만 한 번 적용한다.
5. **설정 일치 확인:** 추가 Apply 없이 편집기를 다시 열어 host 연결이 unchecked로 저장됐는지 확인한다. VMnet10 논리 행·network type·subnet/mask가 유지돼야 한다. registry의 실제 변경값은 관측하되, `UseAdapter` 등의 사후 값을 비공개 API 계약처럼 미리 단정하거나 직접 쓰지 않는다.
6. **Windows 결과 확인:** VMnet10의 `10.77.10.1` active host 소유와 기존 host 연결을 통한 `10.77.10.0/24` active connected route가 없어야 한다. 실제 어댑터 존재·상태·식별자, IPv6·binding·소켓 변화를 기록한다. PersistentStore의 비활성 잔존 항목은 association과 native 연결 제외 상태를 함께 해석하며, active 충돌과 동일시하거나 자동 삭제하지 않는다. 의도하지 않은 재활성화 가능성이 남으면 Hyper-V 활성화 전에 멈춘다.
7. **범위 검증:** 다른 VMnet 설정, 공유 NAT/DHCP 상태/PID·설정 해시·등록 범위를 대조한다. 예상 밖 변화가 있으면 원인을 추정하지 말고 후속 작업을 멈춘다. 5초 간격3회 관측은 안정성 관측 창일 뿐 재적용·재부팅 이후의 영구성 보장이 아니다.
8. **후속 단계:** 단위의 설정 검증이 통과한 뒤에만 별도의 Hyper-V 관리망/스위치/NIC 단위를 진행한다. 이 단위의 성공을 전체 HOST·NET·패킷 가시성 PASS로 올리지 않는다.

전역 NAT/DHCP 중지·재시작, VM/디스크/논리 네트워크 삭제, 임의 대체 CIDR, 승인 Lab 주소 변경은 이 단위 밖이다. 공용 서비스를 다시 시작하는 우회 방법을 추가하지 않는다.

## B 임시 진단의 정확한 범위

선택한 A가 아직 실행되지 않은 상태에서 검토 가능한 **미실행 preview**는 다음과 같다. 실제 삭제 명령이나 WhatIf를 실행하지 않았다. 실행 시점의 대상이 현재 ifIndex10과 동일하다는 검증이 선행돼야 한다.

```powershell
Remove-NetIPAddress -InterfaceIndex 10 -IPAddress '10.77.10.1' -AddressFamily IPv4 -PolicyStore PersistentStore -WhatIf
Remove-NetIPAddress -InterfaceIndex 10 -IPAddress '10.77.10.1' -AddressFamily IPv4 -PolicyStore ActiveStore -WhatIf
```

정확한 IP·interface·family·store를 모두 제한한다. 실제 임시 제거를 별도로 수행하더라도 VMware native host 연결 설정과 일치하지 않으면 영구 전환 완료가 아니다. 광범위 수동 주소 전체 제거 또는 IPv6 주소 제거로 확장하지 않는다.

## 원복 순서

1. Apply 전이면 pending 편집을 Cancel한다. 아직 적용하지 않은 값에 registry import나 Windows 설정 복원을 수행하지 않는다.
2. **주소 재충돌 방지:** 승인 Hyper-V gateway가 이미 같은`10.77.10.1`로 활성화된 뒤 legacy host 연결을 무조건 되살리면 재충돌한다. A의 검증은 후속 MGMT 활성화 전에 끝낸다. 나중 단계가 실행됐다면 그 단계의 정확한 신규 변경에 대한 별도 rollback을 먼저 조정한다. 원래 Saved VM을 임의 중지/삭제하지 않는다.
3. Native 편집기에서 VMnet10의 host 연결만 캡처한 원래 상태로 되돌린다. logical subnet/type과 다른 VMnet을 유지하고 같은 Apply 범위 확인을 거친다. 광범위 변경이나 공용 서비스 재시작이 필요하면 별도 복구 판단을 위해 멈춘다.
4. 재연결된 host adapter를 새로 식별한다. ifIndex/GUID/MAC이 같다고 가정하지 않는다. 실제 VMnet10 행·이름·설명 연결을 확인하고 변경된 식별자를 기록한다.
5. Native 복구 후 두 IPv4 store와 binding을 먼저 읽는다. 원래 주소가 있으면 중복 추가하지 않는다. store가 서로 다르거나 예상 binding 차이가 남으면 전부 Enable/Set하지 말고 정확한 차이를 해결한다.
6. 두 store 모두 원래 주소가 없고, 정확한 대상·IPv4 binding·주소 중복 방지 조건을 확인한 경우에만 별도로 허용된 Windows fallback을 검토한다. 다음은 미실행 preview이며, gateway나 임의 route를 만들지 않는다.

```powershell
New-NetIPAddress -InterfaceIndex $currentVMnet10IfIndex -IPAddress '10.77.10.1' -AddressFamily IPv4 -PrefixLength 24 -SkipAsSource $false -WhatIf
```

실제 fallback에서 `PolicyStore`를 생략하면 양쪽 store에 기본 entry를 만든다는 Microsoft 문서를 따른다. 명시적 `New-NetIPAddress -PolicyStore PersistentStore`가 지원된다고 가정하지 않는다. native 복구로 이미 돌아온 값을 덮어쓰지 않는다. [New-NetIPAddress](https://learn.microsoft.com/en-us/powershell/module/nettcpip/new-netipaddress?view=windowsserver2025-ps)

7. 원래 IPv4·DHCP disabled·metric35·forwarding disabled, IPv6 enabled와 component별 binding 의미를 대조한다. 자동으로 만들어지는 local route를 수동으로 중복 생성하지 않는다. 재생성된 어댑터의 자동 IPv6 link-local ID나 동적 UDP 포트/PID를 과거 값으로 꾸며 맞추지 않는다.
8. 사본·registry export는 복구 진단 근거다. 살아 있는 전체 공유 설정 파일 교체나 `reg import`를 자동 원복으로 실행하지 않는다. 실제 재연결·검증 근거가 생기기 전 restore/undo PASS는 주지 않는다.

## 최초 준비 결과 — EV-HOST-006

읽기 전용13조회 중12건 성공, PersistentStore route 조회1건은 provider NotFound를 기록했다. 복구 자료5개 해시 대조(4개 파일 쌍+registry export)가 모두 일치했다. Mutation 명령·WhatIf·Native GUI는 실행하지 않았다. Git은 `main`, 기준`3db8b8af434e824f664f72f4a31957a8afa9f00d`+미커밋 계획·증거이며 새 커밋은 없다.

이 준비 당시에는 공식 GUI의 현재값과 Apply 범위가 모두 미확인이었다. 후속 결과는 아래와 같으며, 이전 JSON/증거의 미확인 표시는 당시 관측으로 보존한다.

## Native GUI 사전 확인 결과 — EV-HOST-007

- **현재값 PASS:** 관리자 VMnet10은 Host-only, host 연결 checked, DHCP unchecked, subnet10.77.10.0 / mask255.255.255.0이었다. Apply는 disabled였다. 체크박스·OK·Apply는 조작하지 않았다.
- **Apply 영향 범위 BLOCKED:** 이번 읽기 화면에서는 pending 차분이나 다른 VMnet·공용 NAT/DHCP 서비스 영향 preview를 확인하지 못했다. 현재 Apply disabled가 향후 한 체크박스 변경의 범위·무재시작을 보장하지 않는다. 모든 가능한 preview 기능의 부재를 시험한 것은 아니다.
- **권한 경계:** 사용자가 전면 읽기를 허용하고 관리자 행을 직접 선택했다. Orca의 관리자 행 선택 입력 1회는 `target_elevated` / no input sent로 거부됐으며 반복·우회하지 않았다. 사용자가 Cancel로 닫았다고 확인했고, 별도 프로세스 조회에서도 vmnetcfg0개였다.
- **전후 대조 PASS:** 21:34~21:45 KST의 두 스냅샷에서 성공한11조회 항목이 일치했다. VMnet10 주소·IPv6·8경로·16바인딩, 설정3개 SHA-256, 정확한 registry 값, 공용 서비스2개 상태/PID가 같다. PersistentStore route 조회1건은 두 번 같은 NotFound로 미검증을 유지한다. 연속 감시나 모든 호스트 상태의 불변 증명은 아니다.
- **보존 자료 PASS:** 네트워크 원본/사본4쌍과 기존 registry export·manifest 해시가 일치했다. import/복원은 미시험이다. GUI 원본 화면은 다른 네트워크 정보가 포함돼 Git ignored 로컬 경로에 보존하고, [현재값 JSON](../../evidence/EV-HOST-007/editor-observation.json)에는 대상 관측과 SHA-256만 기록했다.

이 구간 당시 남은 조건은 **Apply 영향 범위 검증**과 실제 변경 후 검증이었다. 후속 pending 확인 결과는 아래에 기록하며 같은 GUI 사전확인을 반복하지 않는다.

## 미적용 편집·취소 결과 — EV-HOST-008

사용자가 VMnet10의 host 연결 체크만 해제했다. Apply가 활성화됐고 하단 Host-only radio·DHCP unchecked·subnet/mask는 유지됐다. 상단 Type은 `Custom`, Host Connection은 `-`로 표시됐다. 상단/하단 표시를 각각 기록하며 이것으로 저장된 network type이나 승인 설계 변경을 단정하지 않는다. 기존의 “network type 유지” 조건이 이 상태에서 충족됐다고 소급 판정하지도 않는다.

편집 중에도 Windows Active/Persistent IPv4는10.77.10.1/24, 저장값은 UseAdapter=1 / AdapterInstalled=1이었다. before/pending/Cancel 후 세 스냅샷의 성공11조회와 원본10파일 SHA-256이 같았다. 각 스냅샷의 PersistentStore route1건은 같은 NotFound로 미검증이다. 사용자가 Cancel로 닫았다고 확인했고 프로세스0개를 관측했다. **미적용 편집 취소이며 실제 네트워크 원복/복구 시험이 아니다.**

pending 화면에서도 Apply 영향 preview를 확인하지 못해 기존 4의 중단 조건을 적용했다. Apply/OK는 누르지 않았다. [TRB-004](../09-troubleshooting/TRB-004-VMNET10-NATIVE-APPLY-SCOPE.md)에 한계를 기록했다. 같은 편집·Cancel을 반복하지 않는다.

공용서비스의 현재 설정 참조는 NAT=VMnet8, DHCP=VMnet1/VMnet8이다. 실제 Apply의 재시작·사용 중단은 미검증이다. 현재 사용자 `vmrun list`의 실행0개와 PID endpoint NotFound를 미사용 근거로 삼지 않는다. 기존 VMnet10 전용 허용을 이 범위에 확대하지 않는다.

이 구간 당시 다음 검토 대상은 [별도 Native Apply 변경안](VMNET10_NATIVE_APPLY_CHANGE_REVIEW_2026-11-23.md)이었고 미승인 제안이었다. 당시 EV-HOST-008 원장을 소급 변경하지 않는다. 사용자 소유 범위/현재값 확인은 반복하지 않으며, 승인 Hyper-V CIDR/VM/센서/버전과 다른 VMnet 설정은 유지한다.

## 직접 Computer Use 실행 결과 — EV-HOST-009

후속 사용자 지시를 위 구체 변경안의 진행 권한으로 해석하고, 공식 Windows Computer Use 스킬의 `@oai/sky`로 직접 편집기 실행·Change Settings·관리자 창 읽기를 수행했다. 최신 화면의 VMnet10 행 클릭1회 후에도 VMnet0 선택이 유지돼 선택 효과를 검증하지 못했다. 새 도구의 원인은 NOT VERIFIED이며 과거 Orca의 명시적 `target_elevated` 오류와 구분한다. Checkbox/Apply/OK/닫기 입력·보안설정 변경·대체 입력 우회는 하지 않았다.

전후13조회에서 실측12항목과 한정 이벤트 NO_MATCH1건이 같았다. 정확한10.77.10.1/24 소유와10.77.10.0/24 route는 남아 있다. 관리 편집기는 마지막 조회에서 열린 상태다. 현재 남은 조건은 **관리자 창에서 정확한 대상 선택과 입력 결과를 확인할 수 있는 지원 Computer Use 문맥**이다. 사용자 허용 부족을 blocker로 되돌리거나 같은 조건의 조작/확인 질문을 반복하지 않는다. 기능이 확보되면 변경안의 최신 precheck와 단일 Apply/사후 판정을 이어간다. [TRB-005](../09-troubleshooting/TRB-005-COMPUTER-USE-ADMIN-INPUT.md)에 실제 도구 결과·미확인 원인을 기록했다.

**GATE-HOST-01=BLOCKED / GATE-MIRROR-01=FAIL / GATE-NET-01=BLOCKED**를 유지한다. 실제 전환 전후 관측과 이후 Connectivity→Routing→Default Deny Firewall→Mirroring→Sensor tcpdump를 별도로 검증한다.
