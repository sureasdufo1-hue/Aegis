# gateway 한 대의 OS 확인 준비·한정 Saved 재개 패키지

> **SUPERSEDED / NOT EXECUTED:** 사용자의 VMware 전환 지시와 [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)에 따라 이 Hyper-V 계획은 중단했다. observer 본문·Hyper-V Start/Save는 실행하지 않았다. 부분 함수 시험은 기동/설치 증거가 아니다. 기존 파일은 역사 자료로 보존하며 실행하지 않는다.

작성일: 2026-11-24 (Asia/Seoul). 상태: **DRAFT — 미실행 / BLOCKED**.

대상은 기존 `soc-gateway` 한 대다. 이 문서 작성 과정에서는 새 provider 조회·관리자 실행·VM 기동/재개·Save/Pause·게스트/네트워크 변경을 하지 않았다. 실제 준비 수집기와 실행 코드는 root의 별도 작업이며, 그 결과를 미리 PASS로 표시하지 않는다.

## 1. 목적·권한·후속 게이트 경계

[AGENTS.md](../../AGENTS.md), 승인 [구현계획 v1.0](SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf), [한정 P0-B 예산](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md), [복구 runbook](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)을 기준으로 한다. [EV-NET-005](../../evidence/EV-NET-005/metadata.md)의 기존 NIC7 연결 PASS와 그 범위의 HOST 인수는 보존한다. 구성 PASS는 gateway OS·Saved 재개·게스트 인터페이스·통신·패킷 가시성 PASS가 아니다.

이번 목적은 **보존/자원/복귀 준비를 먼저 읽고**, 충분성이 확인되면 기존 gateway만 한 번 시작해 기존 OS와 콘솔·게스트 인터페이스 신호를 짧게 관측하는 것이다. 기존 사용자 자율 진행 지시와 현재 “다음” 요청 범위를 사용하며 **새 사용자 승인을 반드시 요구하는 규칙을 만들지 않는다.** 실행자는 정확한 대상·신선한 자원·보존·관측·종료 수단을 객관적으로 평가하고 이번 범위의 HOST/Storage 인수를 기록한다. DRAFT 표기 자체는 승인 장벽이 아니다.

현재는 새 firmware/DVD/CP·보존·baseline·실행/복귀 수단을 확인하지 않았으므로 **이 단위는 BLOCKED**다. 이 문서를 승인 문서나 재개 실행 기록으로 표현하지 않는다. VM 이름/ID·주소·NIC·스위치·버전·토폴로지 변경은 없다. 다른 VM 부팅·OS 설치·IDS/SIEM 배포로 진행하지 않는다.

## 2. 직전 실제 값과 새 준비 조회 항목

직전 원장은 [EV-NET-005 nic-binding-result.json](../../evidence/EV-NET-005/nic-binding-result.json)이다. `after.At=2026-11-24T09:12:57.208209+09:00`의 관측은 다음과 같다. 앞으로도 같다고 가정하지 않고 시작 전에 재조회한다.

| gateway 항목 | 직전 실제 값 |
|---|---|
| Name / VM ID | soc-gateway / `7a445086-3cae-4864-abd5-08f6608f2932` |
| State / Generation | Saved / 2 |
| vCPU / Startup | 1 / 1,073,741,824bytes = 1GiB |
| 메모리 모드 | 기존 한정 P0 관측은 DynamicMemoryEnabled=false. 새 조회로 재확인 |
| AutomaticCheckpointsEnabled | true |
| 기존 checkpoint | Standard 1개 / `3abe3567-f598-4c99-a34f-b5f28568eefb` |
| 현재 leaf | `C:\SOC-Lab\vm\soc-gateway\soc-gateway_48514737-18BA-431A-977C-50A244C04AB5.avhdx` |
| 부모 | 기존 체인 관측의 `C:\SOC-Lab\vm\soc-gateway\soc-gateway.vhdx`; 새 chain 조회 필요 |
| Path / Snapshot / SmartPaging | `C:\SOC-Lab\vm\soc-gateway\soc-gateway` |
| 현재 firmware / DVD / 부팅순서 | **이번 시점 NOT VERIFIED**. 11월23일 Network 우선·DVD0 관측을 현재 값으로 재사용하지 않음 |

| gateway 기존 NIC | MAC | 직전 승인 binding / switch ID | mirror |
|---|---|---|---|
| nic-mgmt | 00155D469701 | soc-vsw-mgmt / `3b603fb2-f71b-4c52-9a3e-7a85b511b1f5` | None |
| nic-attack | 00155D469702 | soc-vsw-attack / `6c0bca18-4df4-42ab-b1d3-f8bba61b3fdb` | None |
| nic-victim | 00155D469703 | soc-vsw-victim / `7cc35dc1-cf20-4eac-a857-60f1d7dbd8d8` | None |

위 gateway NIC의 전체 Id는 공통 prefix `Microsoft:7A445086-3CAE-4864-ABD5-08F6608F2932\`와 각각 `75A02E4F-25E1-4B11-BFE7-DE6DD7B3AE18`(mgmt), `DA66F921-D4FC-417E-8B2A-4D2406A90CF3`(attack), `7F90C632-3258-4651-B781-71F8655E00CD`(victim)다. 새 조회는 suffix를 생성하는 방식이 아니라 provider가 반환한 전체 Id·VMId·Name·MAC·SwitchId/Name을 대조한다.

다른 VM은 다음 ID와 Saved 상태를 유지한다. 이 단위에서 시작하지 않는다.

| VM | 유지할 VM ID | 직전 State |
|---|---|---|
| soc-attacker | e0150f88-e040-4af3-a4a8-4983c06aa67f | Saved |
| soc-victim | 90aa5fa9-fc3d-4bd2-b365-8902fef33d0e | Saved |
| soc-sensor | cf6e5985-1971-4d75-9cb0-fe4e7d5d6dcb | Saved |

[EV-HOST-012](../../evidence/EV-HOST-012/metadata.md)는 별도 읽기 전용 검사 사본에서 **RAW / NumberOfPartitions=0**을 관측했고 원본·주 복구사본·gateway Saved를 보존했다. 이는 빈 디스크·OS 미설치를 확정하지 않는다. **OSInstallation/GuestBoot/Saved 재개는 NOT VERIFIED**다. [EV-HOST-013](../../evidence/EV-HOST-013/metadata.md)의 새 Ubuntu22.04.5 ISO 해시 PASS도 부팅 증거가 아니며 이 단위에서 연결하지 않는다.

## 3. 읽기 전용 준비를 먼저 분리

다음은 root가 별도 수집/검토할 계획이다. 이 문서 작성에서 실행한 조회가 아니다. 새 ignored run에 원문·정확한 시각·helper/source/package SHA를 남기고 기존 출력/복구사본을 덮어쓰지 않는다. 수집기는 명시적으로 읽기 전용 준비와 이후 VM 상태 변경을 구분해야 한다.

1. **HOST 여섯 항목:** Hyper-V·Virtualization·WSL2·Docker·Git·Storage를 이번 1VM 재개 범위로 인수한다. 기존 WMI CPU false 원문과 기능 동작 관측의 한계를 유지한다. 과거 NIC configuration용 HOST PASS를 guest 실행 인수로 복사하지 않는다.
2. **정확한 VM/CP/전원 정책:** 위 gateway ID/Name/Saved·Generation/CPU/고정 Startup을 대조한다. 현재 checkpoint ID/type/부모 관계·자동 CP 설정·현재 leaf/모든 부모·Snapshot/SmartPaging 위치, 지원되는 자동 시작/종료/critical-error 정책 필드를 읽는다. 다른3VM Saved/ID와7NIC/mirror·3switch·host 주소/route를 비교한다. 정책을 바꾸지 않는다.
3. **현재 firmware/DVD:** `Get-VMFirmware`와 DVD 장치·현재 boot order를 읽고 원문을 기록한다. 설치 매체 연결·DVD 추가·boot order/firmware 변경은0이다. 누락/권한 오류를 DVD0·정상 firmware로 바꾸지 않는다.
4. **보존:** 기존 I: primary recovery **사본32파일 자체**의 SHA/길이를 기존 manifest와 대조하고 원본 VHDX/AVHDX8개를 한정 읽어 현재 기준 SHA를 기록한다. NIC 구성 후의 C: VMCX가 과거 I: 사본과 같은 해시여야 한다고 강제하지 않는다. gateway의 현재/CP head와 부모 해석·VHD 사용 가능성을 읽되 chain usability를 OS·Saved 복원 PASS로 승격하지 않는다. 전체 디스크 검색이나5초 주기 전체 재해시는 하지 않는다.
5. **현재 working configuration snapshot:** 새 구성 사본은 post-NIC-binding **현재** VMCX를 정확한 VM ID/path로 재식별해 공유 읽기(`FileAccess.Read`, `FileShare.ReadWrite`)로 새 C: ignored 출력에 보존하고 source-before/source-after/copy SHA를 대조한다. 기존 EV-NET-005의 prechange 사본을 현재 구성이라고 재사용하지 않는다. 사본도 host evidence64MiB cap에 포함한다. 기존 등록 VM의 VMCX/VMRS를 사본으로 덮어쓰지 않는다.
6. **반환/관측 수단:** 정확한 gateway 객체에 대한 Start·Save 후보 호출/예외 처리·현재 전원 상태 재조회, 콘솔/게스트 읽기 수단·타이머·자원/파일 크기 관측을 검토한다. Save/Pause 성공·실제 시간/쓰기량·Saved 재개 가능성은 현재 미검증이다. 이 한계를 평가할 수 없고 Running을 그대로 방치하지 않을 실행/보류 경로도 없으면 Start를 하지 않는다.

위 CP/firmware/DVD·HASH·구성 snapshot·Docker/WSL·전체 보호 metadata 조회는 **무거운 사전/최종 조회**다. 아래 5초 baseline loop 안에서 매번 반복하지 않는다. 이전 느린 전체 조회+대기로 생긴 gap을 숨기기 위해 표본 기준을 줄이지 않는다. 무거운 조회를 끝낸 뒤 경량 baseline을 새로 확보하고 Start 직전에 fresh 자원/전원 표본을 다시 읽는다.

I: 기존 복구사본은 같은 물리 Disk0의 별도 파티션에 있으며 독립 DR가 아니다. 새 snapshot/해시 일치는 실제 Saved 복원 시험·RTO/RPO 보장이 아니다. 이번에 시작하면 gateway 구성/상태/guest 디스크는 달라질 수 있으므로 “원본32파일 계속 같은 해시”를 정상 종료 요건으로 만들지 않는다. 다른 VM·primary recovery32파일의 보존과 gateway의 허용 변화는 나누어 기록한다.

## 4. 기존 P0-B의 별도 실행 예산

참여 VM은 **N=1, 고정 Startup M=1GiB**다. 기존 [DRAFT P0-B](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)의 가정과 수치를 유지한다. 공식 최소치·관측된 최대 쓰기·hard quota·5분 내 부팅/Save 보장이 아니다.

| 제안 항목 | C: 여유 | 해석 |
|---|---:|---|
| 새 CP 상태 | M+0.25N = 1.25GiB | 자동 CP가 발생할 수 있는 추가1세대 여유; 수동 CP 생성 계획은 없음 |
| CP format 여유 | 0.25N = 0.25GiB | 현재 작은 헤더가 향후 증가를 보장하지 않음 |
| guest VHD 양수 증가 cap | 0.5GiB = 512MiB | 이미 설치된 게스트의 짧은 관측 전용; guest 로그64MiB를 이 안에 포함 |
| 새 host evidence cap | 0.0625GiB = 64MiB | snapshot·JSON·콘솔 증거 포함, Windows 전체 내부 쓰기 cap 아님 |
| background / reaction | 2GiB / 2GiB | 현재 사용량 이후 증가·관측/반응 지연 여유, burst 보장 아님 |
| 비상 Saved 상태 여유 | M+0.25N = 1.25GiB | 새 CP 상태와 별도 쓰기 가정. 실제 Save bytes/지연 미측정 |
| host reserve | 20GiB | 이 한정 단위의 운영 가정 |

```text
C: 시작 비교값 = 1.25 + 0.25 + 0.5 + 0.0625 + 2 + 2 + 1.25 + 20
               = 27.312500GiB
free RAM 시작 비교값 = 1(guest) + 0.25(worker/관측) + 2(background)
                       + 1(reaction) + 8(reserve)
                     = 12.250000GiB
C: 조기 보류 경계 = 20 + 1.25(비상 Save) + 2 = 23.250000GiB 이하
free RAM 조기 보류 경계 = 8 + 1 = 9GiB 이하
```

진입은 시작 비교값보다 **엄격히 커야(>)** 한다. 경계와 같거나 신선한 표본이 없으면 시작하지 않는다. 4VM의65.25/29 모델을 줄인 것이 아니며 전체4VM 동시 실행·OS 설치 예산도 아니다. guest delta512MiB를 Ubuntu 설치/업데이트/패키지 설치로 소비하지 않는다. free RAM 스냅샷은 commit/Hyper-V admission 성공을 보장하지 않는다.

I: 추가 쓰기는0으로 계획하며 C:/I: free를 합산하지 않는다. 기존 P0-B의 I: free10GiB는 보존용 **제안 경계**이며 사본 삭제 정책이 아니다. primary recovery 접근/무결성 실패·경계 이하이면 새 작업을 보류한다. 작은 현재 파일이나 원본/CP/Saved 삭제로 생길 수 있는 공간은 credit으로 잡지 않는다.

guest 증가량은 발견한 기존/새 VHD 계열의 양수 증가를 보수적으로 합산하고 다른 파일 감소·merge로 상쇄하지 않는다. 자동 CP/head 생성과 guest 쓰기를 분리할 근거가 부족하면 보수적으로 기록하며 숫자 해석을 바꿔 cap 준수를 주장하지 않는다. 저장소 전체 write rate·guest 쓰기를 hard cap으로 통제한 것은 아니므로 cap/여유를 넘을 수 있는 불확실성을 평가한 실행자 판단이 필요하다.

## 5. 실제60초 경량 baseline과 준비 인수

Start 전 baseline은 **Capacity + 가벼운 전원 조회**로 구성한다. 예를 들어 C:/I: free·FreePhysicalMemory와 정확한4VM의 Name/Id/State/MemoryAssigned 등 필요한 경량 속성만 읽는다. CP/firmware/DVD/전체 NIC·chain/hash/snapshot을 매 표본에 넣지 않는다. 이 경량 구현과 시각 계산은 실제 helper 검토에서 확인한다.

- 약5초 간격, 유효 **count>=13**, 실제 마지막-첫 시각 **>=60초**, 인접 **max gap<=10초**를 모두 입증한다. 13회 loop 자체를60초로 간주하지 않는다.
- 표본의 오류·중복/역행 시각·누락을 성공으로 세지 않는다. 전체 baseline 최저 C:/RAM이 시작 비교값을 초과해야 한다. 이전 EV-NET-005의13표본65.553526초는 이번 baseline이 아니다.
- Start 직전 자원/전원 표본 age는0~10초 이내, 이후 마지막 유효 자원 표본도10초 이내를 목표로 한다. 마지막 표본이 오래됐으면 무거운 조회 결과를 숫자로 보정하지 않고 경량 재관측한다.
- gateway가 여전히 정확한 ID/Saved이고 다른3VM이 Saved인지 확인한다. CP/leaf/정책의 사전 원문과 설명되지 않는 차이가 있으면 시작을 보류한다.
- 준비/관측 시각·모델/최저값·실제 span/gap·보존 원장·종료 후보·예외 처리·helper/package SHA를 새 run에 연결한 뒤 이번 범위 HOST/Storage 결과를 기록한다. 정상 조회에서 실제 불일치는 FAIL, 조회/권한/기술적 미확인은 BLOCKED로 구분한다.

baseline의5초 목표는 무거운 native Start/Save 실행 중 연속 감시나 중단 지연을 보장하지 않는다. 상태 전환 중 어떻게 표본을 수집/보존하고, gap 발생 시 새 작업을 중단하며, native 완료/실패를 관측할지는 실행기에서 검토해야 한다. 그 구현이 없는데 연속 감시/5분 종료가 보장됐다고 주장하지 않는다. 진행 중인 Windows 작업을 강제 kill하거나 VMMS/WSL/Docker/기존 workload를 종료해 예산을 맞추지 않는다.

## 6. 단일 재개·관측의 조건부 실행 순서

아래는 **미실행 계획**이다. Microsoft [Start-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/start-vm?view=windowsserver2025-ps)은 VM 객체 대상 시작을 제공한다. cmdlet 존재·WhatIf·Running 표시만으로 이번 Saved 복원이나 OS 부팅 성공을 입증하지 않는다.

1. **정확한1대:** Name+VM ID로 재식별하고 Saved임을 확인한 gateway 객체에만 Start-VM을 한 번 호출하는 후보를 검토한다. 다른3VM·wildcard·Start 재시도·재부팅을 포함하지 않는다. 전원 상태가 이미 달라졌다면 새로 관측한 상태를 보존하고 이 계획을 그대로 실행하지 않는다.
2. **타이머:** 첫 Start 요청 직전 시각을 T0로 남긴다. 준비/응답 대기는 최대180초, OS가 확인된 뒤 읽기 관측은 최대120초이며 관측/새 작업은 **T0+300초** 이내에 끝낸다. 준비 실패나 일찍 범위 이탈이 보이면 남은 시간을 채우지 않고 보류/복귀 검토로 간다. 재시도/창 재연결로 시간을 초기화하지 않는다.
3. **게스트 신호:** VM State/Status·MemoryAssigned·통합서비스/host 캐시 신호와 실제 콘솔 화면을 구분한다. 가능한 기존 관리 경로/콘솔에서만 OS release·hostname·실제 interface/MAC/IP를 읽는다. Linux 인터페이스는 발견한 값을 쓰며 eth0 등으로 추정하지 않는다. 기존 접근이 확인된 경우 `cat /etc/os-release`, `uname`, `ip -br addr` 같은 읽기형 관측을 검토할 수 있지만 새 자격증명·도구/agent 설치·IP 설정은 하지 않는다.
4. **증거 수준:** Hyper-V NIC의 IPAddresses·heartbeat·Running은 보조 신호다. 그것만으로 Linux OS/게스트 IP/route/firewall의 실제 상태를 PASS로 판정하지 않는다. 로그인/읽기 명령도 guest 로그 쓰기를 만들 수 있으므로 guest delta 안에서 관측한다. 기존 콘솔/접근이 안 되면 추측하거나 다른 네트워크로 프로브하지 않고 미확인으로 기록한다.
5. **범위 이탈:** 설치/업데이트/PXE/firmware 대기·알 수 없는 OS·Saved 복원 오류가 보이면 재개/부팅을 반복하지 않는다. 상태·시각·오류/화면을 기록하고 OS/부팅 결과를 BLOCKED 또는 실제 실패 증거에 따른 FAIL로 구분한다. 이어서 아래 조건부 Save 복귀 가능성을 평가하며 설치 화면을 진행하지 않는다.
6. **새 공격/패킷 작업0:** ping/스캔/SSH 추측/브루트포스·PCAP 캡처·외부 통신 probe·Suricata/Wazuh 기동·라우팅/방화벽/NAT/IP 변경은0이다. Windows/VMware/NIC/mirror 설정도 바꾸지 않는다. gateway의 정상 부팅 과정에 생긴 실제 네트워크 신호가 있다면 권한 범위/격리 상태와 함께 기록하며 승인망 밖 신호가 보이면 관측 세션을 보류한다.

OS가 승인 Ubuntu22.04.5와 다르면 실제 값을 기록하고 VERSION-DRIFT/설계 영향 검토로 넘긴다. 자동 업그레이드/재설치하지 않는다. 이 관측 단위는 OS 설치가 필요하다는 결론을 내리더라도 설치를 수행하는 권한/예산으로 전환되지 않는다.

## 7. 자동 체크포인트와 기존 체인 보존

기존 `AutomaticCheckpointsEnabled=true`와 Standard1개를 유지한다. Microsoft는 자동 checkpoint가 start에 생성되고 stop에 merge될 수 있다고 설명한다. 그러나 이 설명만으로 **현재 Windows 11의 Saved→Start와 Save 복귀에서 언제/어떤 CP가 생기거나 정리되는지**를 확정할 수 없다. [공식 checkpoint/전원 동작 설명](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/features-terminology)

수동 CP 생성/적용/삭제/merge는0이다. 자동 정책을 끄거나 checkpoint type을 바꿔 쓰기/관측을 숨기지 않는다. 예산은 새 CP0~1세대를 고려하지만 실제 발생을 보장하지 않는다. 사전·전환 후·종료 후에 현재 CP ID/type·head/ParentPath·실제 파일 집합을 관측한다. 기존 Standard ID 소실·새 세대1개 초과·설명 불가 부모/head 변경·부모 해석 실패는 후속 작업 보류다. 자동 변화와 수동 변경을 구분해 기록하고, 의도하지 않은 파일을 AVHDX 정리로 제거하지 않는다.

첫 시작/Save에서 자동 merge 여부가 확정되지 않은 것은 기술적 한계다. 비용/관측/중단을 판단할 근거가 부족하면 Start 이전에 BLOCKED로 남긴다. 실제 자동 변화가 보이면 원문을 보존하고 충분성을 다시 평가하며 CP 삭제·Saved 삭제·이전 checkpoint 적용으로 과거 상태를 만들지 않는다. [Microsoft checkpoint 문서](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/checkpoints)는 AVHDX 직접 삭제를 피하도록 설명하며, checkpoint는 전체 backup이 아니다.

## 8. 정상 종료·조기 보류와 Save/Pause 한계

보류 조건은 C:free<=23.25GiB, free RAM<=9GiB, I: 제안 보존 경계/복구 접근 이상, guest 양수 증가512MiB·host 증거64MiB·추가 CP 세대/상태 여유·시간/gap 초과, 계획 밖 상태/정책/네트워크 변화다. 관측이 실패해 이 조건을 평가할 수 없는 경우도 보류한다. cap 도달은 정상 계획 종료일 수 있지만 게스트/패킷 PASS 근거가 아니다.

정상 종료 또는 OS/PXE/복원 실패 관측 후 **정확한 gateway 한 대를 Save로 되돌리는 것이 조건부 종료 후보**다. 시작 전에 대상·지원되는 상태·실제 파일 위치·예약 여유·예외/관측을 검토해야 하며 다음 한계를 남긴다.

| 후보/상태 | 조건과 한계 |
|---|---|
| Save-VM, 정확한 기존 gateway 객체1대 | 현재 State를 재조회하고, 저장 위치/체인·C: 여유·예약한1.25GiB 가정의 충분성을 평가한 뒤 한 번의 후보로 검토. 실제 반환과 후속 Saved 조회로만 완료를 판단. Save bytes/지연/복원 성공은 사전 보장되지 않음 |
| 이미 Saved 유지 / Start가 실제로 시작되지 않음 | 불필요한 재Start·Save 반복0. 원문/State와 호출 결과를 남기고 이번 OS 확인은 미수행/미확인으로 구분 |
| Save 실패·긴 전환·상태 불명 | BLOCKED. 현재 전원 상태와 오류·파일/자원/CP를 읽어 보존하고 강제 kill·TurnOff·Saved 삭제·checkpoint 적용으로 성공을 만들지 않음 |
| Pause 후보(Suspend-VM) | 별도 기술 검토가 필요한 조건부 후보이며 기본 자동 fallback이 아님. Paused는 Saved가 아니고 RAM을 계속 점유하므로 RAM 부족 회수 수단으로 취급하지 않음. 실제 상태/후속 Save 지원·여유가 미확인이면 수행 가능하다고 단정하지 않음 |

Microsoft [Save-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/save-vm?view=windowsserver2025-ps)은 저장을 물리 시스템의 hibernation과 유사하게 설명한다. 저장 성공이 첫 Saved 파일/디스크 바이트로의 원복이나 guest 쓰기 폐기를 뜻하지 않는다. [Suspend-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/suspend-vm?view=windowsserver2025-ps)은 pause와 후속 Resume 동작을 설명하지만 디스크 공간/메모리 압박에서 Save까지 성공하는 경로를 보장하지 않는다.

**300초는 관측/새 작업 종료와 복귀 전환을 시작할 계획 마감이다.** native Start/Save 완료 시간·감시 공백·종료 반응이 반드시 그 안에 끝난다는 보장은 없다. 마감에 이르면 관측을 계속 늘리지 않고 정확한 상태·조건부 복귀 판단을 남긴다. native 전환이 길어지면 실제 완료 시각과 초과·미확인을 BLOCKED로 기록하고 강제 종료하지 않는다. Running 상태를 계속 관측할 수 없거나 보존 가능한 종료 경로를 평가하지 못한 채 Start하지 않는다.

Stop-VM/TurnOff·Remove-VMSavedState·호스트/VM 재부팅·서비스 종료·CP cleanup/merge·새 ISO/DVD 연결·firmware/guest 설정 변경은 **금지**다. Pause/Save 기술 제한을 해소하기 위해 이 금지 범위로 자동 확대하지 않는다. 실제 복구가 필요하면 현재 상태와 잃게 될 guest 쓰기를 보존하고 [복구 runbook](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)의 정확한 대상/방법으로 별도 검토한다. 새 사용자 승인 의무를 만들기보다 기존 권한·기술적 가능성·보존 근거를 구분해 판단한다.

## 9. 종료 후 검증과 결과 분리

1. gateway의 실제 최종 State/VM ID·CP/head·세 NIC Id/MAC/binding/mirror·자원·발생 오류를 기록한다. Save 후보가 실제로 끝났을 때만 **관측된 Saved 복귀**를 판단하고 OS 부팅과 별도 결과로 둔다.
2. 다른3VM은 ID/Saved·NIC/CP/head 보호 메타데이터를 비교한다. primary recovery32파일은 불변을 재검증한다. 원본 gateway 디스크/상태 변화는 시작·자동 CP·guest 쓰기·Save와 연계해 기록하고 이전 해시로 덮어쓰지 않는다. 새/기존 chain의 사용 가능성이 실제 확인됐다면 그 범위만 기록한다.
3. 실제 OS/console/guest IP 근거가 없으면 NOT VERIFIED/BLOCKED다. Saved→Running→Saved 상태 관측만으로 OS·Linux 인터페이스·정상 부팅·복구·routing/firewall·tcpdump를 PASS로 올리지 않는다. 차이가 확인되면 실제 불일치와 관측 불능을 구분한다.
4. 허용된 세션의 시작/준비/관측/Save 요청/완료 시각·실제 span/gap·cap/최저값·새 파일/CP·종료 이유·helper/package/raw SHA를 새 run으로 보존한다. 비밀·자격증명·VM 디스크·Saved 원본·전체 로그는 Git에 넣지 않는다.

| 읽은 근거 원장 | SHA-256 |
|---|---|
| `evidence/EV-NET-005/nic-binding-result.json` | `187231deb0976dd340c4896f838ab4609b934aebe8320583df85044f384a6105` |
| `evidence/EV-HOST-012/gateway-inspection-review.json` | `6c800ddbf9591486258c15ec3af60ab6cae8ea7c725e457eb00a003ca2086892` |

## Phase Result

Phase: gateway 한 대 OS/Saved 재개 준비와 한정 관측 패키지  
Status: BLOCKED — DRAFT, 미실행

### Completed

- 최신 NIC7 구성 결과와 gateway RAW/0 메타데이터·보존 한계를 읽고 단일 VM·3NIC·기존 CP·다른3Saved 범위를 고정했다.
- 기존 P0-B 예산·실제60초 경량 baseline·최대180+120초 관측·조건부 Save 복귀·자동 CP/정책 불확실성과 금지 동작을 정리했다.

### Runtime Values

위 VM/NIC/CP 값은 EV-NET-005/012의 기존 관측 인용이다. 이 문서 작성에서 현재 firmware/DVD·용량·guest·전원 상태를 새로 조회하지 않았다.

### Tests

문서의 참조·산술·VM/NIC/CP 식별과 원장 해시를 정적으로 대조했다. 새 준비 조회·baseline·Start/Save/Pause·guest 테스트는 수행하지 않았다.

### Evidence

[EV-NET-005](../../evidence/EV-NET-005/metadata.md), [EV-HOST-012](../../evidence/EV-HOST-012/metadata.md), [P0-B 초안](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md), [복구 runbook](RECOVERY_RESTORE_RUNBOOK_2026-11-23.md) 및 위 입력 해시. 새 실행 증거는 없다.

### Issues

Blocker: 새 HOST/보존·현재 firmware/DVD/CP/정책·60초 자원 baseline·실행/관측/조건부 Save 종료 수단 미인수. 자동 CP와 Save의 실제 쓰기/지연·Saved 재개·OS 부팅은 NOT VERIFIED. DRAFT 표기나 새 사용자 승인 부재 자체가 blocker는 아니다.

### Changes

이 DRAFT 문서만 추가했다. 새 실제 provider/게스트/GUI 조회·권한상승·기동/Save/Pause·호스트/VM/CP/디스크/설정·소스 변경은 수행하지 않았다.

### Git

Branch: 이 문서 작성에서 재조회하지 않음  
Commit: 이 문서의 신규 커밋 없음  
SHA: EV-NET-005의 기반 `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 커밋으로 주장하지 않음

### Gate

- 이전 Phase 2/기존7NIC 구성 및 그 범위 HOST 인수: 기존 PASS 유지.
- 이번 gateway guest 실행 범위 HOST/Storage·Saved 재개/복귀·OS 확인: BLOCKED — 미실행/새 증거 필요.
- GATE-NET-01 / GATE-MIRROR-01: BLOCKED — 동일 흐름 tcpdump와 guest 선행 조건 미검증.

### Next Phase

root의 별도 읽기 준비 수집과 실행/종료 수단 검토를 실제 증거로 평가한다. 충분성이 확인되는 경우에만 정확한 gateway 한 대의 단일 한정 관측을 진행하며 OS/복원 미확인·설치/PXE에는 보류한다. 설치나 다른 VM 실행으로 범위를 확대하지 않는다. **IMPLEMENTATION IN PROGRESS**.
