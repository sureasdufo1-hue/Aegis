# Phase 3 기존 7NIC 연결 변경 패키지

> **후속 실제 결과(09:08~09:13): [EV-NET-005](../../evidence/EV-NET-005/metadata.md) — 기존 NIC7 연결 구성 PASS.** 4VM Saved·보호 메타데이터·VHD8/복구32 해시와 host 구성을 유지했다. 앞선 두0action/BLOCKED 원문도 보존했다. 아래 DRAFT는 실행 전 검토 내용이며 실행 당시 frozen 사본/원문 SHA는 증거에 연결했다. Guest OS·부팅·패킷 가시성 인수는 별도다.

작성일: 2026-11-24 (Asia/Seoul). 상태: **DRAFT — 미실행·미인수 / BLOCKED**.

대상은 승인 Hyper-V **기존 4VM의 기존 7NIC**다. [EV-NET-004](../../evidence/EV-NET-004/metadata.md)의 Phase 2 호스트 구성 PASS와 당시 HOST 인수를 보존한다. 이번 VM 구성 쓰기 범위의 자원·원복 인수와 NIC 연결 적용은 아직 수행하지 않았다. 문서 작성 중 새 호스트 조회·관리자 실행·Preview/WhatIf·연결 변경은 수행하지 않았다.

## 1. 근거와 권한·게이트 경계

[AGENTS.md](../../AGENTS.md)의 승인 VM/네트워크·관측·증거·변경관리 규칙, 승인 [구현계획 v1.0](SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf)의 Phase 0→2→3 의존, 상세설계서 `docs/03-design/보안관제_프로젝트_상세설계서(LLD)_v1.0.pdf` p3/6~8의 NIC 이름·영역·주소를 유지한다. [Phase 2 패키지](PHASE2_CHANGE_PACKAGE_2026-11-24.md)와 [복구 runbook](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)의 부분 적용 보존·정확한 차분 원복을 계승한다.

기존 사용자 자율 진행 범위에서 필요한 변경 단위를 구체화한다. **새 사용자 승인을 반드시 요구하는 규칙을 만들지 않는다.** 이 DRAFT 표기 자체도 승인 장벽이 아니다. 실행자는 새 측정·정확한 객체·예산·중단·원복 근거로 이번 범위의 인수 여부를 기록한다. 현 시점에는 이 새 단위를 인수/실행한 증거가 없으므로 BLOCKED다. 아키텍처·CIDR·VM 이름/ID·고정 IP·버전을 바꾸는 ADR이 아니며 승인 문서로 표기하지 않는다.

Phase 2의 “VM 쓰기 계획0”은 **이번 단위에 적용되지 않는다.** NIC 연결은 VM 구성 메타데이터를 변경한다. 허용 쓰기는 정확한7NIC의 switch binding과 그 native 구성 저장뿐이다. guest/VHD·새 CP·Saved 상태 파일 쓰기·기동은 계획0이며, 과거 사본과 현재 구성 해시가 계속 동일해야 한다고 주장하지 않는다. 예상한 구성 차이는 원문과 새 해시로 기록하고 과거 보존 사본을 덮어쓰지 않는다.

## 2. 직전 실측과 고정 대상

기준 원장: [EV-NET-004 phase2-result.json](../../evidence/EV-NET-004/phase2-result.json), 정리 시각 `2026-11-24T08:32:28.428764+09:00`. 스위치 후속 조회는08:28:47, host 주소 후속 조회는08:29:58이다. 이 값은 **직전 실제 관측**이며 미래 실행 직전 조회를 대신하지 않는다.

| VM | 유지할 실제 VM ID | 직전 상태 | 기존 NIC 수 |
|---|---|---|---:|
| soc-attacker | e0150f88-e040-4af3-a4a8-4983c06aa67f | Saved | 1 |
| soc-gateway | 7a445086-3cae-4864-abd5-08f6608f2932 | Saved | 3 |
| soc-victim | 90aa5fa9-fc3d-4bd2-b365-8902fef33d0e | Saved | 1 |
| soc-sensor | cf6e5985-1971-4d75-9cb0-fe4e7d5d6dcb | Saved | 2 |

| 기존 대상 switch | 실제 ID | 유지할 Type |
|---|---|---|
| soc-vsw-mgmt | 3b603fb2-f71b-4c52-9a3e-7a85b511b1f5 | Internal |
| soc-vsw-attack | 6c0bca18-4df4-42ab-b1d3-f8bba61b3fdb | Private |
| soc-vsw-victim | 7cc35dc1-cf20-4eac-a857-60f1d7dbd8d8 | Private |

### 정확한 7개 연결표

아래 MAC·SwitchName·mirror 원시 값은 EV-NET-004가 참조한 `runtime/ssh-readiness-2026-11-24/phase2-apply-20261124T082441-2cb93897/result.json`의 BeforeVMs/AfterVMs를 대조한 값이다. 이 원문은 VM identity·NIC metadata 전후 동일을 기록했다.

| VM / 기존 NIC Name | 기존 MAC | 직전 SwitchName | 연결할 switch | 유지할 mirror 역할 / 원문 값 |
|---|---|---|---|---|
| soc-attacker / nic-attack | 00155D469707 | null | soc-vsw-attack | None / 0 |
| soc-gateway / nic-mgmt | 00155D469701 | null | soc-vsw-mgmt | None / 0 |
| soc-gateway / nic-attack | 00155D469702 | null | soc-vsw-attack | None / 0 |
| soc-gateway / nic-victim | 00155D469703 | null | soc-vsw-victim | None / 0 |
| soc-victim / nic-victim | 00155D469704 | null | soc-vsw-victim | Source / 2 |
| soc-sensor / nic-mgmt | 00155D469705 | null | soc-vsw-mgmt | None / 0 |
| soc-sensor / nic-monitor | 00155D469706 | null | soc-vsw-victim | Destination / 1 |

**기존 증거의 수집 한계:** 해당 BeforeVMs/AfterVMs NIC 배열은 `Name/MacAddress/SwitchName/PortMirroringMode`만 수집했고 **NIC Id·SwitchId는 수집하지 않았다.** 빈 SwitchName은 관측된 미연결 상태지만 누락된 SwitchId를 실제 null 조회값으로 바꾸지 않는다. NIC Id를 VM ID·MAC에서 만들어 채우지 않는다. 위 mirror 숫자만으로 새로운 provider 상태를 검증하지 않으며, 새 조회에서 원시 값과 문자열 값을 함께 대조한다.

쓰기 전 새 helper는 각 기존 NIC의 **Name·Id·VMId·MAC·SwitchName·SwitchId·PortMirroringMode**를 읽어 before 원문에 고정해야 한다. 명시적인 미연결 SwitchId의 null/Empty GUID 표현은 원문을 보존하고 해석을 별도로 기록한다. 필드 미수집·getter 오류는 명시적 null과 다르며 BLOCKED다. 문서의 NIC Id/현재 SwitchId 미확인은 새 실행 전 조회로 해소할 항목이지 새 사용자 확인을 반복할 사유가 아니다.

직전 host는 `vEthernet (soc-vsw-mgmt)`, GUID `CC09585E-04A0-4839-BB15-911CCFEB783A`, ifIndex65, MAC `00-15-5D-46-97-00`, `10.77.10.10/24`다. ActiveStore Preferred와 PersistentStore Invalid의 원문 차이를 유지한다. 이를 두 저장소 DAD 정상·재부팅 영속성 PASS로 바꾸지 않는다. host 주소/DHCP/route는 이번 쓰기 대상이 아니다.

## 3. 허용 호출과 기존 소스의 경계

새 연결 helper는 별도로 작성·검토한다. 이 문서 작성 시 그 파일 경로·원문 SHA·시험 결과는 **NOT VERIFIED**이며 준비 완료로 주장하지 않는다. 실행 전 helper와 사용 소스/문서 원문을 고정하고 mock·정적·독립 검토 결과를 연결한다. 기존 출력 파일을 덮어쓰지 않는다.

현재 구현 계획은 이전 `apply-phase2-bounded.ps1`의 고정 SHA `a92bf8bf0ae66ec52abd7cd3e0b895341f45e5bba87f32e807a6b9392181361f`에서 **읽기 함수5개의 AST 정의만** 재사용하는 것이다. 이전 main·Phase 2 적용 본문은 실행0이어야 한다. 선택 함수/추출 범위·새 helper의 실제 원문 일치와 부작용 여부는 peer 검토에서 확인한다. 이전 파일 전체를 dot-source하여 main이 실행되는 방식을 사용하지 않는다.

기본 동작은 getter로 재식별한 **기존 NIC 객체 하나**와 **기존 switch 객체 하나**를 `Connect-VMNetworkAdapter`에 전달하는 것이다. Microsoft 문서는 `-VMNetworkAdapter`와 `-VMSwitch` 객체 parameter set 및 WhatIf를 제공한다. [Connect-VMNetworkAdapter 공식 문서](https://learn.microsoft.com/en-us/powershell/module/hyper-v/connect-vmnetworkadapter?view=windowsserver2025-ps)

```powershell
# 개념상 호출 형태. $exactNic/$exactSwitch는 새 조회와 ID 검증을 통과한 객체다.
# 이 문서 작성 과정에서는 호출하지 않았다.
Connect-VMNetworkAdapter -VMNetworkAdapter $exactNic -VMSwitch $exactSwitch -ErrorAction Stop
```

이름 wildcard·자동 switch 선택·이름만 같은 대체 객체·새 NIC 생성으로 일치를 만들지 않는다. Get-VM은 위 VM ID와 이름을 함께 대조하고 switch도 Name+ID+Type을 함께 검증한다. 정확한 NIC Id와 MAC·Name·소유 VMId를 쓰기 직전 다시 대조한다. 같은 이름의 다른 switch ID가 발견되면 재생성 사실을 숨긴 채 연결하지 않는다.

| 기존 소스 | 이번 단위에서의 역할 |
|---|---|
| `01_create_vswitches.ps1` | Phase 2 구성 근거. 새 switch/IP 생성 재실행0. 필요한 host 상태는 읽기로만 대조 |
| `02_configure_port_mirroring.ps1` | Phase 7 수동 진입점. 이번에는 호출/Set-VMNetworkAdapter0; 기존 Source/Destination/None 값 보존 |
| `03_provision_vms.ps1` | 기존 VM/NIC를 repair하지 않고 불일치를 보고하는 provisioning 소스. 이번 연결을 위해 재실행하지 않음. 새 VM/NIC/디스크/DVD/firmware 생성·교체0 |
| `04_configure_host_route.ps1` | 후속 routing 진입점. 이번 호출·route 쓰기0 |

이 문서가 대조한 소스 SHA-256은 다음과 같다. 이는 새 helper의 검증을 대신하지 않는다.

| 파일 | SHA-256 |
|---|---|
| 01_create_vswitches.ps1 | `9ec38b4a4daa26f27a4378c7439d7f12293ca215db7d0b036c41c67d4dd50359` |
| 02_configure_port_mirroring.ps1 | `35ab41af12a7e2df14736d8568b8425faa35fbc1671e207d3eeee37a9f76339c` |
| 03_provision_vms.ps1 | `acf70627b2de2384d94925f9a20d41e12d037f4d6112fe370ce240adddd7c82c` |
| 04_configure_host_route.ps1 | `563fd3500ba6243aa4899d919dce83bf506d467eca9ad70a8617306d35329478` |

**Start/Resume/Stop/Save-VM·Remove-VMSavedState·checkpoint 생성/적용/삭제/병합·VHD 초기화/교체/이전·NIC 추가/삭제/이름/MAC 변경·mirror 설정 변경은0**이다. Saved 상태에서 native 연결이 거부되면 원문을 보존하고 BLOCKED로 끝낸다. 성공시키기 위해 Saved를 삭제하거나 VM을 시작/종료하지 않는다. WhatIf/매개변수 존재는 현재 Saved 조합에서 실제 연결 가능·Saved 재개 성공을 증명하지 않는다.

## 4. VM 구성 쓰기를 반영한 별도 자원 모델

전부 **이 단위에 한정한 운영 가정**이며 공식 최소치·실측 최대량·hard quota가 아니다. 이전 비VM쓰기 Phase 2보다 VM configuration 여유0.25GiB를 추가한다. C: 기존 작업 저장 위치를 유지하며 I: 복구사본/ISO는 변경하지 않는다.

| 항목 | C: 여유 | free RAM 여유 | 범위/한계 |
|---|---:|---:|---|
| VM configuration 증가 | 0.25GiB | 별도 합산0 | 기존7NIC 연결의 구성 저장 제안. native 최대 쓰기량 NOT VERIFIED |
| host configuration 증가 | 0.25GiB | 별도 합산0 | VMMS/host 내부 쓰기 제안. 실제 상한 보장 아님 |
| 새 증거 cap | 0.0625GiB | 별도 합산0 | 실행자가 만드는 새 파일 합64MiB. Windows 내부 로그/상태 전체 cap이 아님 |
| background 증가 | 2GiB | 2GiB | 현재 사용량은 free에 반영, 이후 증가 여유 |
| 중단 반응 여유 | 2GiB | 1GiB | 감시/정지 지연과 burst 최대량을 보장하지 않음 |
| host reserve | 20GiB | 8GiB | 이 한정 모델의 운영 가정 |
| 구성/관측 작업 overhead | 증거/구성 여유에 포함 | 0.25GiB | 실제 process 최대 메모리 NOT VERIFIED |
| guest/VHD·CP·Saved 쓰기·guest RAM 할당 | 0 | 0 | 계획 범위 밖. 구성 메타데이터 쓰기0이라는 뜻은 아님 |

```text
C: 시작 비교값 = 0.25(VM config) + 0.25(host config) + 0.0625(evidence)
                 + 2(background) + 2(reaction) + 20(reserve)
               = 24.562500GiB
free RAM 시작 비교값 = 0.25 + 2 + 1 + 8 = 11.250000GiB
C: 조기 보류 = free <=22GiB
RAM 조기 보류 = free <=9GiB
```

시작은 **엄격히 초과(>)**, 경계와 같으면 진입하지 않는다. fresh 값·전체 baseline 최저값과 비교한다. EV-NET-004의 이전 Phase 2 진입 전 최저 C:41.457420GiB / RAM17.126541GiB, 전체16표본 최저 C:41.456413GiB / RAM16.926556GiB는 역사 표본이며 이번 진입 판정에 재사용하지 않는다. 새 단위의 실제 자원 표본·숫자 비교·Storage/HOST 인수는 아직 미수행이다.

이 예산은 전체4VM의 DRAFT65.25GiB/29GiB를 줄이거나 대체하지 않는다. 200GB 권고를 mandatory 최소치로 만들지도 않는다. VM 부팅·OS 설치·패키지/IDS 설치·업데이트·guest 쓰기에 이 작은 configuration 예산을 사용하지 않는다. C:/I: free를 합산하지 않으며 같은 Disk0 사본을 독립 DR로 보지 않는다. 내부 쓰기/burst를 통제·보장할 수 없다는 한계를 기록하고 실행자가 충분성을 판단할 근거가 없으면 BLOCKED를 유지한다.

## 5. 실제 시간 기준 baseline·실행 전 인수

관측 주기 보완: 두 번째 실행은 공유 읽기 사본4개를 확보했으나, 자원 수집 루프에 전체 NIC/CP/head 조회와5초 대기를 함께 배치해 표본 간격13.9665715초로 **연결0건/BLOCKED**됐다. 10초 기준을 낮추지 않는다. 전체 보존 메타데이터는 baseline 직전/직후 및 각 실제 연결 전후에 검사하고, baseline 안에서는 가벼운4VM ID/Saved 조회만 약10초마다 수행하도록 분리한다. 자원은 별도로 약5초 간격을 유지하며 실제 span>=60초/count>=13/gap<=10초를 다시 만족해야 한다. 별도 background service/job나 강제 native 취소는 추가하지 않는다.

첫 시도(08:49~08:50) 후 보완: 일반 `Get-FileHash`가 VMMS 사용 중인 current VMCX의 공유 모드와 충돌해 **연결 0건으로 BLOCKED**됐다. 해당 원문과 실행 당시 소스를 보존한다. 사본 수집은 기존 `scripts/backup_hyperv_saved_state.ps1`과 같은 `FileMode.Open + FileAccess.Read + FileShare.ReadWrite`를 사용하도록 보완했다. 원본에 쓰거나 잠금·ACL·VMMS·VM 상태를 조작하지 않는다. 소형 VMCX는 4MiB 이내·정확한 길이/EOF·사본 CreateNew를 요구하고, 원본 전후 및 사본의 SHA-256 세 값이 일치해야 진행한다. 바이트 일치를 복구·Saved 재개 증명으로 확대하지 않는다. 수정 후 시험과 새 관리자 실행의 결과는 별도 원장으로 기록한다.

새 helper의 순서는 **검토·원문 SHA 고정 → 읽기 baseline/대상 검증 → 이번 범위 HOST/Storage 인수 → 한 NIC씩 연결·재조회 → 최종 비교**다. 사용자 자율 권한은 유지하지만 전 단계의 PASS를 범위가 늘어난 이번 구성 쓰기 인수로 자동 재사용하지 않는다.

1. **HOST 재인수:** Hyper-V·Virtualization·WSL2·Docker·Git·Storage 여섯 항목을 이번 범위로 기록한다. 앞의 다섯 항목은 필요한 최신 읽기 근거로 재검증하고, Storage는 새 모델·baseline·감시·증거 cap·부분 실패/원복의 충분성을 실행자가 판단해 인수한다. WMI CPU 원시 false를 true로 바꾸지 않는다. 하나라도 FAIL/BLOCKED이면 연결 쓰기0이다.
2. **최소60초 실측:** C:/I: free와 FreePhysicalMemory를 약5초 간격으로 읽는다. 유효 표본 **count>=13, 실제 마지막-첫 시각>=60초, 인접 최대 간격<=10초**를 모두 만족해야 한다. 예약 loop13회 자체를60초로 간주하지 않는다. 누락·중복/역행 시각·오류 표본을 성공 count로 세지 않는다. EV-NET-004의 첫13표본58.510376초/추가14번째까지64.425036초 사례를 이번 새60초 증거로 재사용하지 않는다.
3. **신선도/감시:** baseline은 약5초 간격이고 적용 중에는 각 native 연결 명령 **전후마다 Capacity와 전체4VM/Saved·NIC·CP·head 메타데이터를 재조회**한다. 별도 background monitor job은 사용하지 않는 계획이며 native 실행 중 연속 표본을 보장하지 않는다. 새 자원 판단용 유효 표본의 age는0~10초 이내, 연결 명령 전후 자원 표본 간격도10초 이내여야 한다. 샘플 획득 실패·age/gap초과·floor 도달이면 남은 연결/재시도를 보류하고 BLOCKED를 남긴다. 이미 실행 중인 Windows 작업을 강제 kill하지 않으며 완료/실패와 실제 연결 상태를 읽어 부분 적용을 기록한다. 10초를 넘긴 뒤 발견한 중간 자원 저하는 기록되지 않았을 수 있다. 반응 여유가 즉시 중단·burst 상한을 보장한다고 주장하지 않는다.
4. **정확한 사전 객체:** 위4VM ID/Saved,3switch ID/Name/Type,VM별1/3/1/2개 NIC와 정확7개 Name,고유 NIC Id/VMId/MAC·SwitchName/SwitchId·mirror를 확보한다. 필수 메타데이터 미확인/권한 오류는 BLOCKED, 성공 조회로 확인한 실제 identity/type/count/이름/원치 않는 binding 불일치는 FAIL이다. SwitchId 필드 누락을 명시적 null로 처리하지 않는다.
5. **불변 대조·구성 보존:** CPU/RAM 설정·disk head/attachment·checkpoint ID/count/type·Saved·host 주소/route·다른 switch의 전후 메타데이터를 남긴다. 기존 I: 복구사본의 정확한32파일 해시를 재검증하고, 원본 VHDX/AVHDX8파일의 전후 SHA와 현재 VMCX4개 소형 snapshot을 새 ignored C: run 안에 보존하는 계획이다. VMCX 사본도 증거64MiB cap에 합산하고 기존 I: 사본/원본을 덮어쓰지 않는다. 예상한 VMCX 구성 변화는 guest/Saved/체크포인트 변화와 구분한다. VHD8개 해시 일치를 Saved 상태 파일 바이트/재개 성공·전체VM 파일 불변으로 확대하지 않는다. 파일 보존/해시 조회 뒤에도 쓰기 직전 fresh 자원 표본이 필요하다. 이 문서 작성 시 새 사본/해시 검증을 실행한 것은 아니다.
6. **출력 보존:** 실행자가 생성하는 증거 합64MiB·세션 최대10분을 제안한다. 새 run/CreateNew와 reparse/기존 경로 충돌 검사를 포함한다. cap/시간 도달은 새 단계 보류 조건이며 PASS가 아니다. 환경변수/전체 process command line/무관한 서비스·전체 디스크·대형 재해시는 수집하지 않는다.

모든 대상의 before를 확보한 뒤, 한 NIC마다 fresh getter로 같은 Id/VMId/MAC와 기대하는 이전 binding을 재확인하고 정확한 switch 객체를 연결한다. 연결마다 after를 재조회해 성공을 확정한 뒤 다음 NIC로 간다. 현재 binding이 이미 정확한 목표라면 새 변경으로 소유했다고 기록하지 않으며 before/after의 무변경을 구분한다. 예상 밖 다른 binding은 조용히 덮어쓰지 않는다.

## 6. 결과와 부분 실패 계약

| 상황 | 결과와 다음 행동 |
|---|---|
| 새 baseline/자원 인수/필수 메타데이터·소스 검토 미완료 | BLOCKED, 연결 쓰기0 |
| 실제 조회에서 다른 VM/NIC ID·MAC·switch ID/type/count·예상 밖 binding 확인 | FAIL, 대체/추가/삭제/덮어쓰기0 |
| Saved 상태로 native 연결이 거부되거나 provider/권한 오류 발생 | BLOCKED, 오류와 적용 여부 재조회 보존. Saved 삭제·재개·Stop/Start로 해결하지 않음 |
| native 반환 후 같은 NIC Id·목표 SwitchId/binding이 정상 조회에서 불일치 | 구성 FAIL. 부분 성공과 불일치 분리, 다음 NIC 진행0 |
| 반환 후 조회 오류·상태 불명 | BLOCKED. 이전 호출이 모두 취소됐다고 추정하지 않고 가능한 부분 상태를 보존 |
| C:<=22GiB / RAM<=9GiB / 자원 표본 age 또는 명령 전후 gap>10초 / 증거 cap·시간 초과 / 계획 밖 변경 | 남은 연결/재시도 보류 및 BLOCKED, 현재 native 작업 강제 kill·서비스 종료·자동 원복0 |

**자동 rollback·다른 VM으로 범위 확대·반복 재시도는 없다.** 예상 밖 상태를 성공하도록 고치지 않는다. 7개 중 일부만 확인됐으면 완료 수·미적용 수·관측 불가 수를 각각 기록하고 패키지 전체를 PASS로 만들지 않는다.

전부 재조회되어 Name/Id/MAC/VMId는 그대로이고 SwitchName/Id만 위7mapping과 일치하며 mirror·4Saved/VMID·체크포인트/head·기타 host 구성이 유지되어야 **7NIC binding ConfigurationResult**를 PASS로 판단할 수 있다. 이것은 실제 guest/설치/Saved 재개·통신·routing/firewall·mirror packet·monitor 무L3·tcpdump 인수가 아니다. Overall/packet 게이트는 BLOCKED이며 실제 센서 관측은 NOT VERIFIED다.

기존 mirror 플래그를 연결 후 관측했다고 Phase 7의 선행 Connectivity→Routing→Default Deny Firewall를 건너뛰거나 GATE-MIRROR-01/GATE-NET-01을 PASS로 승격하지 않는다. Hyper-V IPAddresses 캐시는 guest monitor 무L3의 증거가 아니다.

## 7. 정확한 NIC Id 단위 역변경 검토

소유하는 것은 새 NIC/VM/switch가 아니라 **이번 run이 적용하고 after로 확인한 binding 차분**이다. 각 변경에 RunId,VMId,NIC Id/Name/MAC,BeforeSwitchName/Id,TargetSwitchName/Id,호출/조회 시각,Result/오류를 기록한다. 일부 실패하면 먼저 그 ledger와 현재 값을 비교한다.

별도 원복 검토는 변경 ledger의 역순으로 다음 조건을 확인한다.

1. 같은 VMId와 기존 NIC Id가 유일하게 발견되고 Name/MAC·Saved가 유지되어야 한다. 현재 SwitchId가 이번 run이 만든 after 값과 일치해야 한다. 후속 다른 변경·Id 소실·원래 값 미확인이 있으면 BLOCKED이며 이름만으로 대체 객체를 만들거나 원복하지 않는다.
2. **이전 SwitchId가 명시적 null(미연결)**이면 같은 기존 NIC 객체에 대한 `Disconnect-VMNetworkAdapter -VMNetworkAdapter <exactNic>`만 역변경 후보로 검토한다. 필드 누락은 이 조건이 아니다. provider Empty GUID 표현은 원문과 정규화 근거를 함께 확인한다.
3. **이전 SwitchId가 존재**하면 그 ID의 현재 switch 객체를 정확히 재식별하고 Name/Type·before와 대조한 뒤 같은 기존 NIC 객체를 그 switch 객체에 다시 연결하는 역변경만 검토한다. 사라진 switch를 재생성하거나 비슷한 이름으로 바꾸지 않는다.
4. 어떤 원복도 NIC 삭제/추가·MAC/이름·mirror·VM 상태/ID·host 주소·switch 삭제·디스크/Saved/체크포인트 조작을 포함하지 않는다. `00` 역할 전체 삭제 스크립트·wildcard Disconnect/Remove·원본 VMCX/VMRS 덮어쓰기는 금지다.
5. 별도 역변경의 Preview/WhatIf·실제 결과와 NIC/VM 보존을 재검증한다. native가 Saved에서 거부하면 Saved를 지우지 않고 BLOCKED로 보존한다. 원복 구문을 적은 것과 실제 원복 성공은 다르다.

Microsoft [Disconnect-VMNetworkAdapter](https://learn.microsoft.com/en-us/powershell/module/hyper-v/disconnect-vmnetworkadapter?view=windowsserver2025-ps)는 NIC 객체에 대한 분리와 WhatIf를 제공한다. 이 문서는 원복을 실행하거나 자동 승인하지 않는다. 새로운 사용자 승인 의무를 만들지 않되 현재 부분 상태·정확한 소유·영향 범위가 확인되지 않으면 원복을 실행하지 않는다.

## 8. 증거 연결과 후속 단계

| 읽은 원본 | SHA-256 |
|---|---|
| `evidence/EV-NET-004/phase2-result.json` | `0ee4979f2865ff95b019d2fa319de548fcfb23dc075f065e8be24150fc9a5e10` |
| EV-NET-004 참조 `phase2-apply-20261124T082441-2cb93897/result.json` | `f52913c539a38c45c730095508fc159d1d4d72cf25f561ad9f90ef2aadb2d05b` |

전후 getter 원문·baseline samples·새 helper SHA·binding ledger·오류·최종 자원·해시와 sanitized 증거를 새 run으로 남긴다. EV-NET-004와 과거 초기 FAIL/후속 PASS를 덮어쓰지 않는다. 현재 I: 복구사본은 보존하며, 이번 구성 변화로 원본 VMCX 해시가 달라질 수 있음을 새 변경 근거와 연결한다. 그 차이를 손상이나 과거 사본 실패로 자동 판정하지 않는다.

후속 VM/OS 준비는 별도 예산·Saved 보존·미디어 연결·복구 검토를 거친다. gateway copy RAW/파티션0과 승인 ISO 해시 일치는 OS 부팅 성공의 증거가 아니다. 이번 configuration 여유를 OS 설치 쓰기 cap으로 사용하지 않는다. 실제 게스트 준비 후 Connectivity→Routing→Default Deny Firewall→Mirroring→같은 `10.77.20.20→10.77.30.20` 흐름의 sensor tcpdump 순서를 유지한다. 그 전 IDS/SIEM 의존 배포는 진행하지 않는다.

## Phase Result

Phase: Phase 3 / 기존7NIC binding 변경 패키지 준비  
Status: BLOCKED — 미실행

### Completed

- EV-NET-004와 raw의 기존4Saved/VMID·7NIC MAC/이름/미연결/mirror·3switch ID/Type를 대조했다.
- 기존 NIC 객체 연결만 허용하고 VM 구성 쓰기를 포함한 별도 예산·실제60초 baseline·부분 실패·정확한 NIC Id 역변경을 정의했다.

### Runtime Values

이 문서는 새 runtime 값을 수집하지 않았다. 위 값은 EV-NET-004 관측의 인용이다. NIC Id/SwitchId는 해당 raw에서 미수집이며 새 쓰기 전 helper에서 읽어야 한다.

### Tests

문서 참조·산술·증거의 VM/switch/7mapping과 미수집 필드를 정적으로 검토했다. 새 helper mock/AST/독립 검토·baseline·WhatIf·실제 연결/원복·guest 테스트는 이 문서 작성의 결과가 아니다.

### Evidence

[EV-NET-004](../../evidence/EV-NET-004/metadata.md), 위 raw 경로/해시, [복구 runbook](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md). 새 실행 증거는 아직 없다.

### Issues

Blocker: 이번 범위의 새 helper 검토·NIC Id/현재 SwitchId 확보·자원 baseline·HOST/Storage 인수·실제 binding 검증 미수행. Saved에서 연결 가능/재개 가능은 미검증. DRAFT 표기나 새 사용자 승인 부재 자체는 blocker가 아니다.

### Changes

이 DRAFT 문서만 추가했다. 호스트 조회·관리자 실행·VM/NIC/switch/주소·Saved·CP·guest·서비스·디스크·소스 파일 변경은 수행하지 않았다.

### Git

Branch: 이 문서 작성에서 재조회하지 않음  
Commit: 이 문서의 신규 커밋 없음  
SHA: EV-NET-004가 기록한 기반 `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 커밋으로 주장하지 않음

### Gate

- 이전 Phase 2 host 구성/범위별 HOST 인수: EV-NET-004의 PASS 유지.
- 이번 VM 구성 쓰기 범위 HOST/Storage 인수와 7NIC binding: BLOCKED — 미실행·새 증거 필요.
- GATE-NET-01: BLOCKED — 같은 흐름 tcpdump 미실행. 전체4VM 부팅·OS 설치 예산은 별도다.

### Next Phase

별도 연결 helper의 원문·고유 출력·정확한 객체 조회·baseline/중단·mock·peer 검토를 갖추고 이번 범위의 인수 여부를 실제 근거로 판단한다. 이후 같은 기존7NIC만 연결·재조회하며 Saved 거부/부분 실패에는 상태를 보존한다. **IMPLEMENTATION IN PROGRESS**.
