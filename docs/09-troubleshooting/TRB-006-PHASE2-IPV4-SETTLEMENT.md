# TRB-006 — Phase 2 직후 IPv4 중간 상태와 후속 구성 재검증

Phase: Phase 2  
Symptom: 생성 직후 관리 NIC에 APIPA와 승인 IPv4가 함께 관측돼 구성 검증 FAIL  
Environment: Windows 11 / Hyper-V / 새 Internal soc-vsw-mgmt  
Expected: 10.77.10.10/24 한 개, Active Preferred, 정확한 저장 주소/prefix  
Actual: 초기 두 주소/Tentative → 후속 읽기에서 승인 주소 한 개/Preferred  
Root Cause: 정확한 Windows 내부 원인과 주소가 사라진 시각 NOT VERIFIED  
Resolution: 추가 설정 변경 없이 상태를 보존하고 별도 읽기 전용 조회로 재검증  
Re-test: 2026-11-24T08:28:47+09:00 관리자 source01 Preview Configuration PASS; 08:29:58 두 저장소/활성 주소/연결 경로 확인  
Evidence: [EV-NET-004](../../evidence/EV-NET-004/metadata.md)

## 관측과 판단

08:26 적용 직후 `169.254.154.171/16`과 `10.77.10.10/24`가 같은 새 NIC에 관측됐다. 08:26:48 원문에서 두 활성 주소는 Tentative였고 관리 subnet 경로는 관측되지 않았다. source01과 wrapper 모두 FAIL을 기록했고 추가 변경을 중단했다. 주소 삭제·DHCP reset·재적용·어댑터 재시작·자동 원복은 수행하지 않았다.

08:27:12 읽기에서 APIPA는 관측되지 않았고, 08:28:47 별도 관리자 source01 `-Preview`는 실제 3스위치·유일한 관리 IPv4에 대해 ConfigurationResult=PASS, PlannedChanges=[], AppliedChanges=[], Issues=[]를 반환했다. 08:29:58에는 ActiveStore의 승인 주소 Preferred, DHCP Disabled, 연결 경로 next hop0.0.0.0을 확인했다. 시간별 원문과 최초 FAIL을 그대로 보존한다.

Tentative/Preferred는 [Microsoft의 주소 상태 정의](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-netipaddress?view=windowsserver2025-ps)에 따라 활성 주소의 사용 가능 상태와 구분해 읽었다. PersistentStore는 저장 주소를 제공하며 현재 관측된 AddressState=Invalid도 그대로 기록했다. 활성 주소의 Preferred를 PersistentStore에 복제하거나, 저장 주소 존재를 재부팅 후 영속성 시험으로 바꾸지 않는다. 저장소별 DAD 상태 차이의 정확한 원인과 재부팅 적용은 NOT VERIFIED다.

## 인수 범위

이 후속 PASS는 호스트 vSwitch와 활성 관리 주소 구성 재조회다. guest NIC 연결·OS·부팅·게이트웨이 라우팅·방화벽·미러링·패킷 가시성·IDS/SIEM은 포함하지 않는다. 최초 helper의 FAIL은 성공으로 수정하지 않았다.

자원 관측도 예약 시간과 실제 완료 시각을 구분했다. 첫13개 자원 표본의 span은58.510376초다. HOST 인수 전 fresh14번째 표본까지 총64.425036초, 최대 간격5.91466초이며 모두 해당 단계의 진입 기준을 충족했다. 증거는 이14개 실제 표본을 인수 근거로 사용하며 예약 loop를 그대로 60초 실측이라고 부르지 않는다.
