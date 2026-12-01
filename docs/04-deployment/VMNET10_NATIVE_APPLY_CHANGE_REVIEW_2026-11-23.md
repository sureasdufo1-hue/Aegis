# VMnet10 Native Apply 별도 변경 검토안

작성일: 2026-11-23 (Asia/Seoul). **Status: BLOCKED — 후속 진행 지시는 확보, 직접 Computer Use의 선택 효과 미확인 / 실제 Apply 미실행.** 최초 제안 당시의 미승인 상태는 아래 이력으로 구분한다. 승인 Hyper-V 기준선을 변경하는 ADR이 아니다. 최신 실행 근거는 [EV-HOST-009](../../evidence/EV-HOST-009/metadata.md)에 있다.

## 문제와 확인한 사실

[EV-HOST-008](../../evidence/EV-HOST-008/metadata.md)에서 host 연결 체크 한 항목을 미적용 편집했지만 Apply 영향 preview를 확인하지 못해 Cancel로 폐기했다. Windows 주소/저장 registry/설정 해시·공용 서비스 상태는 편집 전·편집 중·취소 후 같았다. 같은 pending 조작을 반복해 공용 서비스 무영향을 증명하려 하지 않는다.

현재 [공용서비스 관측](../../evidence/EV-HOST-008/shared-service-scope.json)은 다음과 같다. 설정 참조는 실제 바인딩/사용자 목록과 다르다.

| 구성 요소 | 관측한 범위 | 이 제안에서 다루는 잠재 영향 |
|---|---|---|
| VMnet10 host 연결 | 기존 사용자 허용: Lab 전용·일시 재연결 가능 | 호스트 IPv4/IPv6·바인딩·소켓 재연결. host 연결 제외가 목적 |
| VMware NAT Service | Running / PID4664, 현재 nat.conf device=VMnet8 | Native Apply가 내부 재시작하면 NAT 소비자의 일시 재연결 가능. 실제 재시작 여부·시간은 NOT VERIFIED |
| VMnetDHCP | Running / PID4980, 현재 dhcp.conf host block=VMnet1/VMnet8 | Native Apply가 내부 재시작하면 DHCP 서비스 중단 가능. 기존 lease/연결 영향은 NOT VERIFIED |
| 과거 DHCP 등록11/12 | EV-HOST-005에서 ListenTo=0, 이번에 재조회하지 않음 | 현재 활성 DHCP 소비자로 합산하지 않음 |
| 실행/endpoint 관측 | 현재 사용자 vmrun list exit0 /0대. 정확한 PID TCP/UDP4조회 NotFound | 다른 사용자·호스트 작업·모든 소비자의 부재 증거가 아님 |

기존 사용자의 VMnet10 허용은 공용서비스까지 허용한 답변이 아니다. 적용 전에는 **공용 VMware NAT/DHCP를 사용하는 연결의 잠재 일시 중단까지 허용할지** 별도로 결정해야 한다. 허용은 위험/작업 범위의 승인이고 실제 영향이나 가시성 gate PASS가 아니다.

## 제안된 단일 변경

1. 설치된17.5.2 관리자 native 편집기에서 VMnet10의 **Connect a host virtual adapter to this network** 한 항목만 checked→unchecked로 변경한다.
2. 하단 Host-only radio, subnet10.77.10.0 / mask255.255.255.0, DHCP unchecked를 유지한다. 다른 VMnet·NAT/DHCP 설정을 편집하지 않는다.
3. pending 때 관측한 상단 Type=`Custom` / Host Connection=`-` / External Connection=`-`를 하단 radio와 별도 필드로 기록한다. 제안하는 사후 UI 기대값도 이 세 표시와 하단 Host-only 선택·고정 subnet/mask·DHCP unchecked·host unchecked다. 다른 Type, NAT/Bridged 선택, 새 External Connection, host 재연결 표시가 나오면 PASS하지 않고 중단·재검토한다. 이 판정 변경은 **미승인 제안**이며 pending만으로 저장된 network mode/보안 동작을 검증한 것으로 처리하지 않는다.
4. 추가 범위가 허용되면 위 한 항목을 **Native Apply 한 번**으로 적용하는 단위다. Apply를 눌러 preview만 확인할 수 있다고 가정하지 않는다. Apply 자체가 실제 변경이다. 내부의 공용 NAT/DHCP 일시 중단 가능성을 허용 범위에 포함하되 별도 `Stop/Restart-Service`를 호출하는 우회 방법은 포함하지 않는다.

목표는 VMware 호스트의10.77.10.1 점유를 해소하는 것이다. 논리 VMnet10 제거·다른 CIDR 배정·Hyper-V VM/스위치 생성·게스트 시작·방화벽 완화·IDS/SIEM 배포는 이 단위에 없다. 승인 아키텍처는 그대로다. 소스/VM 디스크/다른 VMware 네트워크의 구성 변경도 허용하지 않는다.

## 적용 전 준비와 관측

- 기존 복구 사본과 정확한 VMnet10 registry export·원래 네트워크 값·설정3파일의 해시를 대조한다. 다른 파일로 덮어쓰지 않는다. 사본이 같은 물리 Disk0임과 실제 복원/부팅 미시험을 유지한다.
- 정확한 adapter 이름/설명/GUID/MAC과 두 IPv4 store를 다시 식별한다. 과거 ifIndex10을 다른 장치에 재사용하지 않는다.10.77.10.1의 현재 소유자가 예상 대상과 다르면 멈춘다.
- 현재 NAT/DHCP 상태/PID·기존 설정3개 해시와 알려진 VMnet0/1/2/8/10/11/12의 선택 설정을 보존한다. 읽기 수집기는 `runtime/wp04-editor-edit-precheck-2026-11-23/apply-review/`의 제안 산출물이며 자동 Apply/복구 기능이 없다.
- 관리자 입력은 현재 Orca에서 차단된다. 기존 전면 확인 허용은 유지하고 사용자 직접 조작으로 진행한다. 입력 우회·Orca 강제 재시작/권한 변경을 실행하지 않는다.

## 중단 조건과 사후 판정

원래 subnet/mask/radio/DHCP·대상 식별이 다르거나, 다른 VMnet 편집·논리 네트워크 삭제·공용 서비스 설정 변경을 요구하는 대화상자가 나오면 진행하지 않는다. 허용되지 않은 추가 조치를 자동으로 승인하지 않는다.

적용 후 native 체크값과 하단 radio/subnet/mask/DHCP를 직접 확인한다. 상단은 위의 기대값 Custom / Host Connection `-` / External Connection `-`와 대조하고 예상 밖 표시는 중단·재검토한다. 정확한10.77.10.1 Active 소유와 VMnet10 경유10.77.10.0/24 connected route가 없어야 한다. 어댑터가 제외됐다면 이를 오류나 과거 ifIndex의 동일성으로 해석하지 않는다. 비활성 PersistentStore 잔존은 association·재활성화 가능성을 별도로 검토하며 자동 삭제하지 않는다.

다른 VMnet의 선택 설정·NAT/DHCP 설정 해시·서비스 상태/PID를 대조한다. PID 변화는 실제값이며 자체로 중단 원인/시간이나 정상 복구를 증명하지 않는다.5초 간격3회는 짧은 안정성 관측일 뿐 영구성 보장이 아니다.60초 이내 관측에서 상태가 안정되지 않거나 예상 밖 차이가 있으면 이후 Hyper-V 작업을 멈추고 실패/미검증을 기록한다.60초는 제안된 작업 중단 기준이며 보장 RTO가 아니다.

이 단위가 통과해도 HOST/NET/MIRROR·부팅·패킷 가시성은 각각 별도 gate다. IDS 의존 작업을 시작하지 않는다.

## 원복과 영향 범위

Apply 전에는 Cancel로 pending만 폐기한다. 적용했다면 native 편집기에서 정확한 VMnet10 host 연결만 원래 checked로 되돌리는 것이 제안된 undo다. 같은 잠재 공용서비스 영향 범위를 적용한다. 실제 adapter 식별자와 원래10.77.10.1/24 복귀를 읽어 확인하기 전 undo PASS를 주지 않는다.

이 단위에서는 승인 Hyper-V gateway/관리망을 활성화하지 않는다. 이후 단계가 같은10.77.10.1을 쓰기 시작했다면 무조건 legacy 주소를 되살리지 않고 그 단계와 주소 재충돌 방지 순서를 조정한다. `reg import`, 공유 설정 파일 일괄 교체, 광범위 adapter/IP 복구, 기존 VM 삭제·Saved State 제거를 사용하지 않는다. Native undo가 추가 변경이나 공용서비스 수동 재시작을 요구하면 중단하고 별도 복구 판단을 한다.

## 최초 제안 당시 승인 상태 — 이력

최초 제안 당시에는 **BLOCKED / PROPOSED_NOT_EXECUTED**였다. 필요한 결정은 “VMnet10 host 연결 한 항목 Native Apply와 그 과정에서 발생할 수 있는 공용 NAT/DHCP 연결의 일시 중단·재연결을 허용하는가”였다. 가능성을 허용하는 답변을 서비스가 실제로 재시작했다는 실측 결과로 사용하지 않는다.

허용이 없으면 기존 VMnet10 전용 범위를 유지하고 Apply하지 않는다. 공식 영향 근거 확보 또는 다른 검토된 전환안 없이 우회하지 않는다. 기존 승인 Hyper-V baseline은 어느 선택에서도 바뀌지 않는다.

## 후속 사용자 지시와 직접 실행 — EV-HOST-009

사용자는 위 구체 변경안 제시 후 **“다음 작업을 진행한다. 사용자의 지시를 기다리지 말고, 컴퓨터 유즈 스킬을 사용해서 네가 직접 작업을 진행해”**라고 지시했다. 문맥상 제시한 단일 변경안·잠재 내부 공용서비스 재연결·같은 범위 native undo의 진행 지시로 해석했다. NAT/DHCP 명칭을 이번 문장에서 직접 반복한 답변으로 꾸미지 않고, [권한 해석과 원문](../../evidence/EV-HOST-009/computer-use-attempt.json)에 구분해 기록했다. 같은 범위 확인 질문은 반복하지 않는다. Windows 보안/UAC 변경·수동 공용서비스 재시작·다른 VMnet 설정 변경을 허용한 것으로 확대하지 않는다.

공식 Windows Computer Use `@oai/sky`를 사용해 직접 편집기를 실행하고 Change Settings를 클릭했다. 새로 반환된 관리자 창에서 실제 화면을 읽었으나 접근성은 root/title만 노출했다. 최신 화면 기반 VMnet10 행 클릭1회 후에도 VMnet0 선택이 유지돼 효과를 확인하지 못했다. 새 도구는 명시적 권한 거부를 보고하지 않았으므로 이번 원인을 UIPI라고 확정하지 않는다. Checkbox·Apply·OK·닫기 입력과 권한/대체 입력 우회는 하지 않았다.

전후13조회에서 실측12항목과 한정 이벤트 NO_MATCH1건이 같았다. 이벤트 없음은 무재시작 보장이 아니다.10.77.10.1/24 점유가 남고 마지막 프로세스 조회에서 관리자 편집기는 열려 있었다. 현재 blocker는 **검증 가능한 관리자 대상 입력 기능**이며 사용자 허용 부족이 아니다. 이 기능을 제공하는 지원 Computer Use 실행 문맥이 확보되면 최신 precheck 후 이 단위를 이어간다. 같은 조건의 행 클릭·권한 질문을 반복하지 않는다. [TRB-005](../09-troubleshooting/TRB-005-COMPUTER-USE-ADMIN-INPUT.md) 참조.
