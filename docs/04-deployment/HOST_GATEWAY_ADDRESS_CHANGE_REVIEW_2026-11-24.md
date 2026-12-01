# 호스트 gateway 주소 충돌 해소 — 적용 전 검토

작성일: 2026-11-24 (Asia/Seoul)  
검토 당시 Status: BLOCKED — 사용자 지시의 예외 확인 전 적용 금지  
후속 결과: 사용자 예외 허용 후 07:01 KST 적용·재조회·보조 SSH 검증 PASS. [EV-NET-003](../../evidence/EV-NET-003/metadata.md) 참조. 아래는 적용 전 검토 원문이며 실제 원복은 미실행이다.  
Scope: Windows 호스트의 특정 IPv4 구성 1개, ActiveStore/PersistentStore 두 저장소  
근거: [EV-NET-002](../../evidence/EV-NET-002/metadata.md), [승인 구조 복원 단위](../02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md)

## 필요한 이유와 승인 경계

사용자는 VMnet 설정 작업을 제외하도록 지시했다. 이번 제안도 VMnet10에 연결된 호스트 주소에 영향을 주므로 그 지시의 명시적인 예외가 필요하다. 기존 Lab 전용·재연결 가능 확인은 유지하며 소유 범위를 다시 묻지 않는다.

06:53~06:55 KST 읽기에서 Windows 호스트가 승인 gateway 주소 `10.77.10.1/24`를 보유하며 ActiveStore와 PersistentStore에 각각 1개 있음을 확인했다. 해당 주소의 호스트 로컬 경로 때문에 gateway로 가야 할 연결이 Windows 자신으로 선택된다. 승인 gateway IP를 바꾸지 않고 Hyper-V 관리 경로를 복원하려면 이 호스트 자기주소 충돌을 먼저 해소해야 한다.

## 정확한 변경 대상

| 항목 | 적용 전 확인값 | 제안 변경 |
|---|---|---|
| 시스템 | Windows Host | 해당 호스트에서만 실행 |
| 인터페이스 | VMware Network Adapter VMnet10 | 다른 인터페이스로 대체 금지 |
| InterfaceIndex | 10 | 매 실행 직전 alias와 재대조; 달라지면 중단 |
| IPv4 | 10.77.10.1/24, SkipAsSource=false | 이 주소 구성만 두 저장소에서 제거 |
| 저장소 | ActiveStore / PersistentStore 각각 1개 | 일치하는 항목만 처리하고 매 단계 재조회 |
| DHCP | 현재 Disabled | 변경하지 않음 |

VMware 편집기 Apply·네트워크 삭제·어댑터 제거/비활성화·DHCP/NAT 서비스 재시작·게스트 주소 변경·VM 종료/기동을 이 변경에 포함하지 않는다. 승인 Hyper-V의 후속 스위치·NIC 연결과 실제 패킷 시험은 별도 단위다.

## 적용 전 계획 — 실행 결과는 EV-NET-003에 별도 보존

1. 관리자 문맥에서 alias/index, 전체 해당 인터페이스 주소·경로·DHCP, 두 저장소의 대상 주소, 관련 소켓을 다시 읽어 새 로컬 보존본을 만든다. 현재 관측과 다르거나 조회가 불완전하면 중단한다.
2. 각 저장소에서 exact index/address/prefix 일치가 확인된 경우에만 아래 선택자를 먼저 `-WhatIf`로 검토한다. 실제 적용은 예외 허용 후 동일 선택자로 한 번씩 수행한다. 이미 첫 제거가 다른 저장소에도 반영됐다면 재조회 후 중복 제거하지 않는다.

```powershell
# 검토용 예시: WhatIf이며 이 문서 작성 중에는 실행하지 않았다.
Remove-NetIPAddress -InterfaceIndex 10 -IPAddress 10.77.10.1 `
  -PrefixLength 24 -AddressFamily IPv4 -PolicyStore PersistentStore -WhatIf
Remove-NetIPAddress -InterfaceIndex 10 -IPAddress 10.77.10.1 `
  -PrefixLength 24 -AddressFamily IPv4 -PolicyStore ActiveStore -WhatIf
```

3. 두 저장소에서 정확한 대상 주소가 사라졌는지, 다른 주소·DHCP·어댑터·VM 상태가 유지되는지 확인한다. Host가 더 이상 gateway 주소를 자체 보유하지 않는다는 결과까지만 판정한다. 이 한 변경으로 sensor 직접 접속·승인 관리망·패킷 가시성이 완료됐다고 주장하지 않는다.
4. 기존 `192.168.111.140` 보조 관리 경로를 기준으로 동일 gateway SSH 재접속을 확인한다. `.1`에 바인딩된 Windows Lab 소켓은 재연결이 필요할 수 있다. 영향을 새로 발견하면 다음 단위로 진행하지 않는다.

주소·prefix·interface를 명시하면 해당 주소 구성으로 제거 범위를 제한할 수 있고, PersistentStore는 재시작 시 ActiveStore에 복사되는 저장소다. [Microsoft Remove-NetIPAddress](https://learn.microsoft.com/en-us/powershell/module/nettcpip/remove-netipaddress?view=windowsserver2025-ps)

## 원복과 중단

원복 대상은 같은 index/alias의 원래 `.1/24`, SkipAsSource=false와 원래 저장소 상태다. 부분 실패 시 먼저 두 저장소를 재조회하고 실제 상태를 보존한다. 이 주소의 잔존 항목만 확인해 원래 상태를 복구하며 다른 주소를 일괄 삭제하지 않는다. 양쪽 대상 주소가 모두 없는 정상 제거 후의 복구 후보는 다음과 같다.

```powershell
# 원복 계획. 실행 전 동일 인터페이스·무충돌·현재 저장소 상태를 다시 확인한다.
New-NetIPAddress -InterfaceIndex 10 -IPAddress 10.77.10.1 `
  -PrefixLength 24 -AddressFamily IPv4 -SkipAsSource $false
```

`New-NetIPAddress`에서 PolicyStore를 생략하면 양쪽 저장소에 기록된다. DHCP가 켜져 있으면 자동 비활성화될 수 있으므로 원복 전에도 기존 Disabled 상태를 확인한다. [Microsoft New-NetIPAddress](https://learn.microsoft.com/en-us/powershell/module/nettcpip/new-netipaddress?view=windowsserver2025-ps)

검토 시점에는 제거·원복을 실행하지 않았다. 이후 제거와 보조 SSH 확인은 EV-NET-003에서 수행했고 실제 원복은 NOT VERIFIED다. 부분 상태가 예상과 다르거나 API·권한·관리 접속 오류가 나면 자동 반복·다른 주소 수정 없이 중단한다. VMware 서비스가 향후 주소를 다시 만드는지는 NOT VERIFIED이며 해당 재발을 영구 해결했다고 주장하지 않는다. 이 제안은 승인 CIDR·VM 이름·gateway 고정 IP·패시브 센서 구조를 바꾸지 않는다.
