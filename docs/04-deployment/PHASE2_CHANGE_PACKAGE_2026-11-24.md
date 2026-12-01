# Phase 2 변경 패키지: C: 유지·VM 쓰기 없는 네트워크 구성

> **후속 실제 실행(2026-11-24 08:24~08:29):** [EV-NET-004](../../evidence/EV-NET-004/metadata.md)에 HOST 범위별 인수·초기 적용 FAIL·추가 변경 없는 후속 관리자 구성 재조회 PASS를 기록했다. 아래 DRAFT는 실행 전 검토 내용을 보존한 것이다. 실행 당시 원문 SHA와 frozen 사본은 증거 원장에 연결했다. 미래 VM 기동·설치·guest 네트워크 인수는 여전히 별도다.

작성일: 2026-11-24 (Asia/Seoul). 상태: **DRAFT — 운영 검토용, 미실행·미인수**.

**GATE-HOST-01 = BLOCKED / Storage = BLOCKED.** 이 문서는 검토할 작업 단위와 인수 조건을 구체화한 것이며, 현재 게이트를 통과시키거나 실행을 승인하지 않는다. 이 문서 작성 과정에서는 배포 스크립트·Preview·WhatIf를 실행하지 않았고 호스트 설정을 변경하지 않았다.

## 1. 승인 계획과 인수 경계

우선순위는 [AGENTS.md](../../AGENTS.md)와 승인 [구현계획 v1.0 PDF](SOC_Detection__Monitoring_Lab_Implementation_Plan_v1.0.pdf)다. PDF p6의 RAM 32GB·SOC Lab free storage 200GB는 **권고**다. p7의 GATE-HOST-01은 Hyper-V·Virtualization·WSL2·Docker·Git·Storage **여섯 항목 모두 PASS**를 요구하고, p56 Dependency Matrix는 Phase 2가 Phase 0에 의존한다고 명시한다.

현행 계획에 별도의 “비VM쓰기 HOST 대체 게이트”는 없다. 따라서 Storage BLOCKED를 남겨 둔 채 Phase 2를 진행하거나 다섯 항목의 PASS만으로 HOST를 PASS로 바꿀 수 없다. 반대로 200GB를 임의의 필수 바이트 기준으로 만들거나, [한정 P0 예산](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)의 **DRAFT 4VM 65.25GiB C: / 29GiB free RAM**을 모든 작업의 공통 최소치로 강제하지 않는다.

이 패키지는 **단계별 Storage 인수 기준의 검토안**이다. 기존 사용자 자율 진행 지시는 유지된다. AGENTS.md 27절이나 위 구현계획에는 이 운영 예산에 **새 사용자 승인을 반드시 요구하는 조항이 없다.** 이 DRAFT 표기는 승인 장벽이 아니다. 실행자는 기존 권한 범위에서 객관적 예산·측정·실측 한계·중단·원복을 평가하고 여섯 HOST 항목을 인수할 수 있다. 이런 운영 판단 자체는 아키텍처 기준선 변경이나 게이트 우회가 아니다.

단, 인수는 새 관측과 근거가 있는 **실제 결과**로 기록해야 하며, 문구 변경이나 이 문서 작성으로 기존 Storage BLOCKED를 지울 수 없다. 인수할 다음 작업 범위는 아래 호스트 네트워크 구성에 한정하고, 뒤의 VM 기동·설치·운영 여유를 검증한 것으로 표현하지 않는다. 미래 쓰기 범위가 늘어나면 그 진입 전에 별도 자원·보존·복구 인수가 필요하다. 현재는 이 패키지의 baseline·실행자 Storage 판단이 미완료이므로 HOST/Storage를 BLOCKED로 유지한다.

승인 VM 4대·이름/ID·CIDR·고정 주소·스위치 유형·센서 무L3·Hyper-V/IDS/SIEM 버전은 변경하지 않는다. **아키텍처 변경 ADR은 아니며, 이 초안을 승인 문서로 표기하지 않는다.** [DESIGN-ISSUE-002](../02-architecture/DESIGN-ISSUE-002-APPROVED-PROFILE-RECONCILIATION.md)의 기존 충돌 해소 상태도 바꾸지 않는다.

## 2. 정확한 변경 단위

기본안은 **기존 C: VM 작업 저장 위치 유지**다. I: 작업 저장소 이전·정리·확장은 이번 단위에 없다.

| 항목 | 이 패키지의 목표 변경 | 적용 전 확인 |
|---|---|---|
| `soc-vsw-mgmt` | 없는 경우 Internal vSwitch 생성 | 이름·유형·ID와 동명 자원 충돌 재조회 |
| `soc-vsw-attack` | 없는 경우 Private vSwitch 생성 | 이름·유형·ID와 동명 자원 충돌 재조회 |
| `soc-vsw-victim` | 없는 경우 Private vSwitch 생성 | 이름·유형·ID와 동명 자원 충돌 재조회 |
| Windows host MGMT | 새로 재식별한 `vEthernet (soc-vsw-mgmt)`에 `10.77.10.10/24` 생성 | 현재 GUID/MAC/ifIndex, 기존 모든 IPv4, 정확한 주소 소유 확인 |

스위치/어댑터 생성과 고정 IP 설정에 따르는 Windows 내부 구성 기록·연결 경로 생성은 관측한다. `New-NetIPAddress`는 해당 인터페이스의 DHCP 상태에 영향을 줄 수 있으므로 DHCP 전후 값을 함께 남긴다. 별도 게이트웨이·정적 next-hop 경로·NAT·DNS·방화벽·공용 서비스 설정은 변경하지 않는다. 기존 IP를 삭제하거나 다른 인터페이스의 주소를 옮기지 않는다.

**VM guest/VHD/체크포인트/Saved 쓰기 0, VM 기동·재개 0, VM NIC 연결 변경 0**이 이 단위의 허용 범위다. Hyper-V 호스트 서비스의 내부 메타데이터 쓰기까지 0이라고 주장하지 않는다. 기존 4VM의 ID/Saved 상태·7개 NIC 바인딩·미러 플래그·디스크 head·체크포인트 ID를 보존한다. `02`·`03`·`04`·`deploy_all` 또는 부팅/게스트/미러링 스크립트를 연쇄 호출하지 않는다. VMnet10·VMware 설정·기존 다른 스위치는 조작하지 않는다.

## 3. 입력 증거와 최신 자원 표본

| 입력 | 근거와 현재 해석 |
|---|---|
| HOST 여섯 항목 | [EV-HOST-011](../../evidence/EV-HOST-011/host-readiness-review.json): 앞의 다섯 항목 PASS, Storage/HOST BLOCKED. Docker/WSL 확인은 실제 제품 배포·Wazuh 인수가 아님 |
| gateway 사본 관측 | `runtime/ssh-readiness-2026-11-24/gateway-copy-probe-20261124T074903-c9612371/inventory.json`: 읽기 전용 사본의 PartitionStyle RAW / NumberOfPartitions 0; 원본·복구사본·VM 상태 유지 및 분리 완료. **OSInstallation/GuestBoot NOT VERIFIED** |
| 설치 미디어 | [EV-HOST-013](../../evidence/EV-HOST-013/media-integrity-review.json): 새 I: Ubuntu Server 22.04.5 전체 SHA-256 일치. 서명 검증·VM 연결·OS 부팅 미검증. 기존 C: Ubuntu 이름/내부 라벨 불일치 파일은 보존 |
| 최신 용량 | `runtime/ssh-readiness-2026-11-24/post-media-capacity.json`, **2026-11-24 08:08:03.0024335+09:00**. 새 ISO 확보 이후 표본 |

| 자원 | 원시 값 | 변환 값 |
|---|---:|---:|
| C: free | 44,527,325,184 bytes | **41.469303GiB** |
| I: free | 85,733,879,808 bytes | **79.845898GiB** |
| FreePhysicalMemory | 18,612,916 KiB | **17.750660GiB** |

GiB는 bytes/1024³, WMI KiB는 1024bytes로 변환했다. C:/I:는 NTFS/Healthy 관측이지만 **같은 물리 Disk0의 별도 파티션**이다. free를 합산하지 않으며 I: 복구사본을 독립 DR 사본으로 표현하지 않는다. 새 ISO 약1.99GiB는 이 I: free에 이미 반영됐으므로 중복 차감하지 않는다. 이 표본은 미래 실행 직전의 신선한 값이나 baseline을 대체하지 않는다.

| 입력 파일 | SHA-256 |
|---|---|
| `post-media-capacity.json` | `3b5d86b26694a50cc1de5209282e23e43b9ff697168a9cf637876252fc85b8ee` |
| `EV-HOST-011/host-readiness-review.json` | `b5d2e66cb1dafebe5424115a18814a6824feb55c1062b41e101ca54faf525d19` |
| `EV-HOST-013/media-integrity-review.json` | `02fb6f021386e7740cf49cab18b7168408f8f6dd79d0e34c03a6ddb5c0bb1178` |

gateway RAW/0은 OS 부재를 확정하는 근거가 아니다. 미디어 해시 PASS는 HOST/게스트/패킷 gate PASS가 아니다. OS 미확인은 Phase 0의 여섯 항목에 없는 별도 필수 조건을 추가하는 데 사용하지 않으며, **향후 부팅·설치 단위를 현재의 짧은 관측 예산으로 실행하지 못하게 하는 경계**로 유지한다.

## 4. 단계별 Storage 수용을 위한 제안 산식

아래는 **이 변경 단위에만 적용할 DRAFT 가정**이다. Windows 공식 최소치·실측 최대 쓰기·hard quota·승인된 운영 정책이 아니다. VM을 실행하지 않으므로 기존 4VM 모델의 guest/CP/Saved 항목을 이 작업에 넣지 않는 것이며, **4VM의 65.25/29를 줄이거나 대체하는 것이 아니다.** 해당 4VM 모델과 미충족 상태는 별도로 보존한다.

| 이 단위의 제안 항목 | C: 추가 여유 | free RAM 여유 | 근거/한계 |
|---|---:|---:|---|
| VM guest·CP·비상 Saved 증가 | 0 | 0 | VM 상태/쓰기 변경이 허용 범위 밖이므로 계산에서 제외. 발견되면 범위 이탈로 보류 |
| 새 host 증거 파일 cap | 0.0625GiB | 포함하지 않음 | 합계64MiB. raw를 ignored C: 경로에 한정; 새 VM 디스크/전체 로그 복사 없음 |
| host 네트워크 구성 증가 여유 | 0.25GiB | 포함하지 않음 | 실행자가 검토할 **256MiB 제안**. 실제 VMMS/Windows 내부 쓰기의 최대량·hard cap이 아님 |
| 추가 비Lab background 증가 | 2GiB | 2GiB | 기존 점유량은 현재 free에 반영; 이후 증가에 대한 제안 |
| 중단 반응 여유 | 2GiB | 1GiB | 관측·중단 지연/단일 cmdlet burst 상한을 보장하지 않음 |
| host에 남길 reserve | 20GiB | 8GiB | 기존 한정 P0 초안과 같은 제안값. 승인 OS 최소치 아님 |
| 구성/읽기 관측 작업 overhead | 증거 cap에 포함 | 0.25GiB | 실제 프로세스·관측기 최대 메모리는 NOT VERIFIED |

```text
C: 시작 비교값 = 0.0625 + 0.25 + 2 + 2 + 20 = 24.312500GiB
RAM 시작 비교값 = 0.25 + 2 + 1 + 8 = 11.250000GiB

C: 조기 보류 경계 = 20 + 2 = 22GiB 이하
free RAM 조기 보류 경계 = 8 + 1 = 9GiB 이하
```

시작은 비교값보다 **엄격히 커야(>)** 한다. 경계와 같으면 진입하지 않는다. 08:08 표본을 대입한 산술 여유는 C: **17.156803GiB**, free RAM **6.500660GiB**다. 이는 **제안 숫자 비교의 양수 차이**이며 Storage/HOST PASS가 아니다. 실행자는 동시 쓰기·관측·중단 수단과 아래 실행 전 근거를 함께 평가해 인수 결과를 기록한다. 부족 시 reserve를 줄여 진입시키지 않는다.

네트워크 구성에 따르는 VMMS/Windows 내부 쓰기는 **NOT VERIFIED**다. 구성 증가256MiB·2GiB background·2GiB reaction은 이 짧은 구성 작업과 동시 호스트 활동에 대비하는 운영 가정이며, 각각의 실제 최대량이나 합산 burst 상한으로 입증된 값은 아니다. 내부 쓰기를0으로 단정하거나 별도 hard cap을 준수한다고 주장하지 않는다. 이 불확실성을 평가할 수 없거나 감시·부분 상태 보존 수단이 없으면 Storage를 BLOCKED로 유지한다. 미래 실측은 별도 기록으로 모델을 검토하는 근거가 되며, 현재 실행 가능성을 만들기 위한 가정 축소에 사용하지 않는다.

I:의 추가 계획 쓰기는 **0bytes**이며 기존 복구사본·검사 사본·ISO를 유지한다. I: 여유를 C: 계산에 보태지 않는다. I: 경로를 새 증거 목적지나 작업 디스크로 사용하려면 그 쓰기·피크·원복 예산을 별도 검토한다. 실제 C: free 변화에는 관계없는 호스트 활동이 섞이므로 네트워크 내부 쓰기량으로 단정하지 않는다. 이 패키지에서 회수 가능한 공간은 **0bytes**다.

## 5. 실행 전 60초 baseline과 인수 기록

다음은 **미실행 절차**다. 기존 증거를 덮어쓰지 않는 새 run ID 아래 C: `runtime/`에만 읽기 관측 원문을 보존하고 sanitized 결과·원문 SHA를 연결한다. 증거 경로/조상 reparse·기존 출력 충돌을 확인하고 기존 파일을 교체하지 않는다. 설치 매체나 VM 디스크의 전체 재해시는 이 네트워크 작업의 baseline에 포함하지 않는다.

1. **HOST 여섯 항목 인수:** EV-HOST-011의 검증 범위를 유지하며 Hyper-V/Virtualization/WSL2/Docker/Git/Storage 항목별 근거·시각·Result를 기록한다. 기존 WMI raw CPU flags가 false였던 사실을 true로 바꾸거나 기능 동작 관측의 한계를 숨기지 않는다. Storage에는 이 패키지의 위치·쓰기·reserve·감시·중단·원복 조건 수용 기록이 필요하다. 하나라도 FAIL/BLOCKED이면 쓰기를 시작하지 않는다.
2. **60초 연속 baseline:** C:/I: free와 FreePhysicalMemory를 5초 주기로 t=0~60초, 최소13개의 유효 표본으로 남긴다. 단일 표본 양수만으로 진입하지 않는다. VM/체크포인트/head/NIC 불변 메타데이터는10초 주기로 한정 읽고 시작/끝을 대조한다. 관측 때문에 기존 workload를 종료하거나 저장소를 정리하지 않는다.
3. **신선도:** 쓰기 진입 판단용/실행 중 마지막 유효 자원 표본은10초 이내를 제안한다. 오류·표본 누락·시계 역행·비교 기준 소실은 BLOCKED다. baseline 동안에도 시작 비교값보다 커야 하며, 감소 추세나 관측하지 못한 burst가 여유를 잠식해도 충분하다고 판단할 근거가 없으면 원인을 단정하지 않고 보류한다. 수집/적용 helper의 코드·새 출력 경로·감시·최종 재검증을 peer review하고, 관리자 실행 전에 원문 SHA를 고정한다. 별도 helper 준비는 이 문서가 실행한 작업이 아니다.
4. **정확한 네트워크 원래 값:** 전체 스위치의 Name/Type/ID, 관련 어댑터 GUID/MAC/현재 ifIndex/DHCP, ActiveStore/PersistentStore IPv4의 정확한 `10.77.10.1`·`10.77.10.10` 소유와 대상 어댑터의 모든 IPv4, 정확한 `10.77.10.0/24` 경로를 읽는다. ifIndex는 관측할 때마다 GUID와 대조하고 캐시 값으로 쓰지 않는다.
5. **VM 보존 원래 값:** 승인 4VM의 ID/Saved, 기존7NIC의 정확한 이름·바인딩·미러 플래그, 현재 disk head와 checkpoint ID/count를 기록한다. 현재 관측이 바뀌었다면 이 문서의 예상값에 맞추지 말고 원인·권한 범위를 재검토한다.
6. **실행 환경:** 관측기 출력 cap·원문 보존·중단 표시를 준비하고, 아래 정확한 소스와 Preview를 다시 검토한다. 준비됐다는 문구나 기존 mock 테스트는 실제 HOST 인수를 대체하지 않는다. 이 초안 작성 시에는 새 baseline·자원 관측기·쓰기 실행을 준비/가동한 것으로 주장하지 않는다.

host 증거 총량은64MiB, 준비/적용/검증을 포함한 세션은 최대10분으로 제안한다. 이 cap은 실행자가 생성하는 증거 파일에 적용하며 Windows 내부 로그·구성 쓰기의 상한이라고 주장하지 않는다. 과거 무관한 로그·전체 process command line·환경변수·전체 firewall/VMware 자료를 반복 수집하지 않는다. cap/시간 도달은 새 관측·변경을 끝내는 계획 종료이며 PASS 근거가 아니다.

## 6. 정확한 소스와 Preview 검토

실행 후보는 [01_create_vswitches.ps1](../../infrastructure/hyper-v/01_create_vswitches.ps1) **한 파일**이다.

```text
SHA-256: 9ec38b4a4daa26f27a4378c7439d7f12293ca215db7d0b036c41c67d4dd50359
SupportsShouldProcess: true
Scope: approved_switch_and_host_address_configuration_only
```

실행 직전에 실제 파일 SHA가 위 값과 같은지 다시 확인한다. 달라졌으면 변경된 소스를 읽고 재검토하기 전 BLOCKED다. 아래는 **미실행 검토 명령**이며 이 문서가 권한상승이나 실행을 지시하지 않는다.

```powershell
# 이후 인수·권한 범위가 충족된 문맥에서 수행할 읽기 전용 Preview 후보
& .\infrastructure\hyper-v\01_create_vswitches.ps1 -Preview
```

`-Preview`는 실제 getter로 선행 조건과 계획만 읽고 새 자원을 만들지 않는다. `-WhatIf`도 쓰기 대안이 아니라 계획 검토다. 문서 작성 시의 현재 근거는 EV-HOST-011의 기존 Preview로, 세 스위치·host IP 생성 계획, `PreflightResult=PASS`, `ConfigurationResult=BLOCKED`, `OverallResult=BLOCKED`, `Pass=false`, `AppliedChanges=[]`였다. 이는 적용 성공이 아니다.

새 Preview의 필수 비교 항목은 다음과 같다.

- 계획이 위 3개 스위치와 `10.77.10.10/24`에만 한정되고, 실제 변경 목록은 비어 있어야 한다. 현재 타입이 맞는 기존 자원은 삭제/재생성하지 않으며, 새 실행의 소유 자원으로 취급하지 않는다.
- 동명 스위치의 유형 불일치·주소 중복·host의 gateway `10.77.10.1` 소유·대상 어댑터의 기존 비기준 IPv4는 **FAIL**이다. 다른 어댑터에서 `10.77.10.10`이 발견되면 이동하지 않고 거부한다.
- getter 권한/실행 오류·필수 Name/Type/ifIndex/주소 소유 메타데이터 미확인은 **BLOCKED**다. 이를 실제 자원 부재나0개 관측으로 바꾸지 않는다.
- 01 소스는 ActiveStore를 검사하므로, 이 패키지의 별도 PersistentStore 확인을 생략하지 않는다. 불일치·향후 재적용될 주소 충돌이 있으면 적용하지 않는다.

쓰기 실행은 실행자가 이 패키지 범위의 HOST 인수·예산·감시·부분 상태 보존 조건을 실제 근거로 판단한 뒤에만 별도 기록으로 남긴다. 추가 사용자 확인을 의무화한 절차는 아니다. 소스의 Preview 옵션을 제거하는 호출을 이 문서 작성 과정에서 수행하지 않았다.

## 7. 적용 중 중단·부분 실패 계약

기준은 `관측 → 단일 패키지 적용 → 재관측`이다. 01은 한 호출 안에서 최대3스위치 생성과 host IP 생성을 수행하며 **각 cmdlet 사이 자원 표본 확인/외부 감시 연동 기능은 없다.** 5초 관측 계획이 코드 내부의 즉시 중단·hard quota를 보장한다고 표현하지 않는다. 이 한계를 포함한 관측·중단 수단의 수용 기록 없이 준비 완료로 판정하지 않는다.

| 조건 | 결과와 처리 |
|---|---|
| 쓰기 전 자원 비교값/60초 baseline/신선도/소스 해시/여섯 HOST 항목 미충족 | BLOCKED. 쓰기 호출0 |
| 정상 조회로 이름·유형·주소의 실제 충돌 확인 | FAIL. 기존 값 삭제·교체0 |
| 새 Internal 어댑터에 APIPA/자동 IPv4 또는 다른 비기준 IPv4가 이미 생성됨 | **ConfigurationResult=FAIL**. 생성된 스위치 등 부분 적용을 기록하고 host 정적 IP를 추가하지 않음. APIPA 삭제·DHCP 일괄 reset 없이 상태 보존 |
| 생성 후 getter 오류/권한 실패/필수 메타데이터 미확인, native cmdlet 예외 | BLOCKED. 확인된 부분 적용과 원문 오류를 보존. 예외만으로 모든 작업이 취소됐다고 추정하지 않음 |
| C: free<=22GiB, RAM free<=9GiB, 관측 신선도 초과, 증거 cap/시간 도달 | 후속 변경·재실행/다음 Phase 보류. 진행 중 native cmdlet의 완료/실패와 실제 적용 상태를 먼저 관측; 강제 프로세스 종료·서비스 중지·자동 Undo를 안전한 중단이라고 가정하지 않음 |
| 계획 밖 VM/CP/head/NIC/비Lab 스위치/주소 변화 또는 새 디스크 쓰기 징후 | 범위 이탈로 BLOCKED. 원인/행위자를 추정하지 않고 비교 원문과 시각 보존 |

소스가 부분 적용으로 돌아왔을 때 남은 항목을 자동 반복하지 않는다. 새 증거에 아직 적용된 자원과 미적용 자원을 각각 기록하며, 예산/영향 범위가 계속 유효한지 재검토한다. APIPA FAIL을 성공으로 감추기 위해 IP 제거 범위를 넓히지 않는다.

## 8. 최종 구성 검증과 원복 검토

완료 직후 신선한 getter로 다음을 대조한다.

1. 승인 스위치 이름3개 각각 유일, Type=Internal/Private/Private, 실제 ID를 기록한다. 기존 비Lab 스위치의 Name/ID/Type이 유지됐는지 비교한다.
2. 실제 `vEthernet (soc-vsw-mgmt)`의 GUID/MAC/현재 ifIndex를 발견하고, 해당 어댑터의 IPv4가 정확히 `10.77.10.10/24` 한 개인지 확인한다. ActiveStore/PersistentStore 및 AddressState/DHCP 값을 별도로 남기고, host의 정확한 `10.77.10.1` 소유가 다시 생기지 않았는지 확인한다. 정책 저장소/주소 상태가 미확인·불일치이면 이 패키지의 검증을 보류한다.
3. 정확한 `10.77.10.0/24` 연결 경로와 인터페이스를 전후 비교한다. 별도 gateway/정적 next-hop 경로를 추가하지 않았음을 관측 범위 안에서 확인한다. 이 단계는 게스트 연결·라우팅/방화벽 PASS가 아니다.
4. 기존 4VM ID/Saved,7NIC 바인딩/미러,체크포인트/head를 전후 비교한다. 예상치 못한 변화가 있으면 ConfigurationResult만으로 패키지를 PASS로 승격하지 않는다.
5. 실제 `AppliedChanges`·전후 getter 원문·최종 자원·오류·시각·파일 SHA를 새 run에 연결한다. 비밀·큰 raw 자료는 Git에 넣지 않는다.

소스의 `ConfigurationResult=PASS`는 **스위치/host 주소 구성만의 결과**다. `OverallResult=BLOCKED`, legacy `Pass=false`, `PacketVisibility=NOT VERIFIED` 계약을 유지한다. HOST 전체 인수·GATE-NET-01·패킷 미러링·게스트 통신/방화벽·Suricata·Snort·Wazuh 인수로 승격하지 않는다.

**자동 원복은 없다.** 별도 원복 검토에서는 이번 실행의 `AppliedChanges`와 before/after로 소유가 확인된 새 객체만 대상으로 삼는다.

- 새 스위치는 기록된 Name+ID를 현재 조회 결과와 다시 대조하고, 다른 VM/host 사용이 생기지 않았는지 확인한 뒤에만 원복 변경을 검토한다. 이름만 같은 기존 스위치는 제거하지 않는다.
- 새 host IP는 기록된 정확한 주소/prefix와 현재 adapter GUID·그 실행이 만든 switch ID, 원래 정책 저장소/주소/DHCP 값으로 소유를 대조한다. ifIndex만으로 제거하지 않으며 새 주소 제거의 정책 저장소/DHCP 영향도 별도 검토한다.
- APIPA 등 자동 생성 주소를 삭제해 완료를 유도하지 않는다. 부분 상태를 먼저 보존한다. 기존 주소/스위치/VMnet10/VM/디스크/복구사본을 지우는 원복은 이 범위 밖이다.
- `00` 역할 전체 삭제 스크립트나 `Remove-VMSwitch -Name 'soc-vsw-*'` 일괄 제거는 **금지**다. 별도 원복의 정확한 대상·명령·Preview/WhatIf·검증을 검토하기 전 삭제를 실행하지 않는다.

## 9. 이 단위 이후의 별도 예산

다음 VM 부팅·Saved 복원·OS 설치는 이 패키지에 포함하지 않는다. gateway RAW/0 관측, 네 VM DVD 미연결·OS 미확인, 기존 Saved/Standard 체크포인트 보존을 먼저 반영해야 한다. 새 ISO의 DVD 연결·firmware·Saved 상태·현재 VHD/차등 체인 변경은 정확한 원본 보존·복구와 별도 변경 검토가 필요하다.

기존 512MiB 단일 gateway/4GiB 4VM guest delta는 **설치된 OS에서의 짧은 관측 제안**이다. Ubuntu 설치·업데이트·패키지/IDS 설치·새 OS 디스크 생성의 예산으로 사용하지 않는다. C: 유지와 I: 작업 저장소 이전은 별도 선택지이며, 후자는 Windows 11/Saved/체크포인트 조합의 native 지원·정확한 경로 역매핑·볼륨별 증가/피크/원복 예산을 검토해야 한다. `Move-VMStorage`를 자동 후속으로 실행하지 않는다.

별도 예산을 수용하고 HOST 선행 조건을 충족한 뒤 승인 순서대로 VM 준비 → IP/실제 인터페이스 → Routing → Default Deny Firewall → Mirroring → 같은 `10.77.20.20→10.77.30.20` 흐름의 sensor tcpdump를 검증한다. 가시성 전 IDS/SIEM 의존 배포를 진행하지 않는다.

## Phase Result

Phase: Phase 0 / Phase 2 실행 패키지 초안  
Status: BLOCKED

### Completed

- C: 유지·VM 쓰기 없는 3스위치/host 주소 단위, 미측정 가정·산식·최신 표본, 신선도·증거 cap·중단·원복 검토 조건을 정리했다.
- 현재 01 소스와 EV-HOST-011/013을 대조했다. 기존 VM/OS/패킷 미검증 범위를 유지했다.

### Runtime Values

08:08 표본: C:41.469303GiB / I:79.845898GiB / free RAM17.750660GiB. 이 문서의 실행 결과가 아니며 새 baseline은 미수행이다.

### Tests

문서의 단위/산술·참조·소스 해시를 정적 확인한다. 호스트 Preview/WhatIf/쓰기·새 60초 baseline·VM 테스트는 이 초안 작성 과정에서 실행하지 않았다.

### Evidence

[EV-HOST-011](../../evidence/EV-HOST-011/metadata.md), [EV-HOST-013](../../evidence/EV-HOST-013/metadata.md), 위 post-media-capacity 및 gateway copy raw 경로/입력 SHA.

### Issues

Blocker: HOST 여섯 항목의 실행 범위 인수 미완료, 새 baseline/관측·중단 수단과 실행자 Storage 판단 미완료. background/reaction·관측 overhead는 미측정 가정이며 native 내부 쓰기/burst·중단 지연의 상한은 보장하지 않는다. 이 문서의 DRAFT 표기나 새 사용자 승인 부재 자체는 blocker가 아니다. 이 문서 작성만으로 BLOCKED를 해제하지 않는다.

### Changes

이 DRAFT 문서만 추가했다. 기존 소스·게이트 기록·VM·호스트 설정은 변경하지 않았다.

### Git

Branch: 이 문서 작성 과정에서 재조회하지 않음  
Commit: 이 문서의 신규 커밋 없음  
SHA: EV-HOST-013이 기록한 기반 `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 현재 새 커밋으로 주장하지 않음

### Gate

Gate: GATE-HOST-01  
Result: BLOCKED — Storage 인수 및 새 실행 전 검증 필요. GATE-NET-01은 미시험으로 BLOCKED.

### Next Phase

위 단계별 Storage 인수·정확한 변경·관측·중단·부분 상태·원복 조건을 검토해 실행 가능 패키지로 확정한다. 그 전에는 Phase 2 쓰기나 VM 부팅/설치를 실행하지 않는다.
