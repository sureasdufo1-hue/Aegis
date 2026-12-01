# 한정 P0 실행 검토용 공간·메모리·중단 예산

작성일: 2026-11-23 (Asia/Seoul). 문서 상태: **DRAFT — 세션 한정 제안값**. GATE-HOST-01: **BLOCKED**.

현재 승인 범위는 복구 절차, VMnet10 변경/원복 단위, 한정 P0 예산을 준비하는 1~3단계다. **이번 구간에서 VM 재개/기동·상태·서비스·IP·스위치·디스크·보존 정책은 변경하지 않는다.** VMnet10은 Lab 전용이며 재연결 가능하다는 사용자 확인을 [scope-confirmation.json](../../evidence/EV-HOST-006/scope-confirmation.json)에 기록했으므로 같은 소유 범위 질문을 반복하지 않는다. 이 확인과 미래 VM 실행 승인은 구분한다.

계산 원장: [p0-budget.json](../../evidence/EV-HOST-006/p0-budget.json). 선행 근거: [실제 공간·사본·후보](STORAGE_REMEDIATION_2026-11-23.md), [사본 증거](../../evidence/EV-HOST-005/recovery-copy.json), [전환 전 확인](HYPERV_TRANSITION_PRECHECK_2026-11-23.md).

**166GiB 가상 최대치와 194/772GiB 장기·스트레스 모델을 읽기 전용 준비나 모든 P0 작업의 필수 최소 공간으로 강제하지 않는다.** 여기서는 짧은 작업별로 실제 Startup 메모리, 추가 상태/체크포인트, 제한된 쓰기와 복구 여유를 계산한다. 아래 cap·reserve·overhead·중단 주기는 미측정 계획 가정이며 제품 보장·승인된 운영/보존 정책·실행 권한이 아니다.

## 1. 최신 실측 입력

관리자 수집 시각: 2026-11-23 21:19:16~21:19:24 KST. 45조회 중41개 성공, 사본 VMCX의 Compare-VM4개는 동일 ID가 이미 등록되어 있다는 예외로 BLOCKED였다. 원본 제거·import·등록·복구를 실행하지 않았다. 원문 경로와 SHA-256은 계산 원장에 있다.

| VM | 실제 Startup | DynamicMemoryEnabled | vCPU | 상태/체크포인트 | DVD 장치 |
|---|---:|---|---:|---|---:|
| soc-gateway | 1GiB | false | 1 | 전후 Saved / Standard1개 | 0 |
| soc-victim | 4GiB | false | 2 | 전후 Saved / Standard1개 | 0 |
| soc-sensor | 8GiB | false | 4 | 전후 Saved / Standard1개 | 0 |
| soc-attacker | 4GiB | false | 2 | 전후 Saved / Standard1개 | 0 |
| 합계 | **17GiB** | 모두 고정 메모리 | **9** | 자동 체크포인트 모두true | 모두 없음 |

Maximum은 VM마다1TiB라는 설정 메타데이터지만, DynamicMemoryEnabled=false이므로 할당 메모리로 합산하지 않는다. 고정 메모리에서는 Startup이 할당할 전체 메모리의 기준이다. 현재 MemoryAssigned/MemoryDemand=0은 Saved 시점의 관측이며, 앞으로17GiB가 필요하지 않다는 뜻이 아니다. [Microsoft StartupBytes/MaximumBytes 설명](https://learn.microsoft.com/en-us/powershell/module/hyper-v/set-vmmemory?view=windowsserver2025-ps).

| 호스트 입력 | 실제 값 | 관측 시각 |
|---|---|---|
| OS에 보이는 RAM | 66,945,364KiB = 63.844074GiB | 21:19:23.8358411+09:00 |
| FreePhysicalMemory | **38,125,412KiB = 36.359226GiB** | 같은 시각 |
| C: free | **54,038,552,576bytes = 50.327324GiB** | 21:19:24.1844828+09:00 |
| I: free | **87,879,233,536bytes = 81.843914GiB** | 같은 시각 |

WMI 메모리 값은 KiB를1024bytes로 변환했다. FreePhysicalMemory는 현재 스냅샷이며 commit 한도·연속 메모리·Hyper-V admission 성공을 보장하지 않는다. 현재 호스트/WSL 사용량은 이미 이 free 값에 반영되어 있고, 이후의 background 여유는 추가 증가에 대한 가정이다. [Microsoft WMI 메모리 단위](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-operatingsystem).

기존 I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516의32파일146,914,036bytes와 VMnet10 설정 보존 사본을 유지한다. 이번 예산 구간의 추가 I: 쓰기는0으로 계획한다. I: free10GiB 보존 경계는 후속 검토용 제안이며 현재 정책 변경이나 사본 삭제 조건이 아니다. C:/I:는 같은 Disk0의 별도 파티션으로 free를 합산하지 않고 독립 DR 사본으로 부르지 않는다.

### 게스트/부팅의 미확인 범위

4대의 firmware 첫 항목은 Network, 다음은 연결 VHD였다. DVD 장치는4대 모두 없다. 이 메타데이터와 작은 VHDX 길이로 OS 미설치를 단정하지 않는다. **OS 설치 상태·게스트 부팅·Saved 복원은 NOT VERIFIED**다. Compare-VM의 동일 ID 예외도 디스크 손상·OS 설치 상태·복구 성공을 판정하지 않는다.

아래0.5GiB/4GiB guest delta는 **이미 설치된 게스트에서 수행하는 아주 짧은 관측 세션**에만 해당한다. 설치 화면·PXE/firmware 대기·알 수 없는 OS·실패한 Saved 복원이 나타나면 진행을 보류한다. 이 예산으로 OS 설치, 패키지/OS 업데이트, IDS/Snort/Wazuh 설치에 진입하거나 firmware/DVD/Saved 상태를 고치지 않는다. 필요한 설치·복구에는 별도 원인 확인과 예산·변경 단위가 필요하다.

## 2. 단계별 한정 작업

아래 B/C는 **검토 대상**이며 현재 실행하지 않았다. 숫자 비교의 PASS를 기동/게이트 승인으로 해석하지 않는다.

| 단계 | 작업 범위 | 제안 세션 길이·쓰기 cap |
|---|---|---|
| P0-A 읽기 전용 준비 | 기존 사본·정확한 VM ID/상태·설정·주소 전후표 확인, 미래 감시 baseline 설계 | 최대10분, host 증거256MiB, VM guest/새 체크포인트 쓰기0 |
| P0-B 단일 gateway 재개 검토 | 향후 승인 후 soc-gateway 한 대의 기존 OS·인터페이스를 짧게 관측하는 조건부 단위 | 최대5분(준비/응답 대기180초+관측120초), guest VHD 증가512MiB, 그 안에 로그64MiB, host 증거64MiB, PCAP0 |
| P0-C 4VM routing/visibility 검토 | 향후 승인망·라우팅·기본거부 방화벽·미러링 조건을 갖춘 뒤 같은 흐름을 확인하는 조건부 단위 | 총15분, guest VHD 증가각1GiB/합계4GiB, 그 안에 로그합256MiB·sensor PCAP64MiB, host 증거256MiB |

P0-C 시간 상한 예시: VM별 준비 대기각180초 이내, 한정 트래픽/캡처60초, 증거 종료/기록120초로 총900초다. OS가 이 시간 안에 부팅한다고 보장하지 않는다. 하나라도 준비되지 않거나 세션 상한에 이르면 다음 VM/작업으로 진행하지 않는다. 재시작·재개를 반복해 시간을 초기화하지 않는다.

guest 로그와 sensor PCAP은 guest VHD 증가 cap 안에 포함한다. 호스트로 복사한 증거는 별도 사본이므로 host 증거 cap에 포함한다. 현재 보존 파일 삭제·축소로 생길 수 있는 공간은 credit으로 계산하지 않는다. 관측되는 guest VHD 증가량은 알려진 원본/새 head 파일의 양수 증가를 추적하고, 다른 파일의 감소로 상쇄하지 않는다.

## 3. 공간·메모리 산식과 제안 경계

`M`은 참여 VM의 실제 고정 Startup 합계(GiB), `N`은 참여 VM 수다. 상태 파일 overhead0.25GiB/VM, format 여유0.25GiB/VM, host reserve와 background/reaction 값은 모두 **제안**이다.

| 제안 항목 | 산식·값 | 해석 |
|---|---|---|
| 새 체크포인트 상태 여유 | M + 0.25N GiB | 참여 VM당 추가1세대만 모델링. 추가 RAM 상태를 포함할 수 있다는 보수적 가정 |
| 체크포인트 format 여유 | 0.25N GiB | 작은 현재 헤더 크기가 향후 최대 크기를 보장하지 않음 |
| 비상 Saved 상태 저장 여유 | M + 0.25N GiB | 새 체크포인트 상태와 **별도** 잠재 쓰기. 실제 bytes/지연 미실측 |
| 동시 비Lab C: 증가 여유 | 2GiB | Docker/WSL/호스트의 기존 사용량이 아니라 이후 증가 가정 |
| C: 중단 반응 여유 | 2GiB | background와 별도. 감시/정지 지연을 보장하지 않음 |
| host C: reserve | 20GiB | 세션 제안. Windows 공식 최소/기존 승인값이 아님 |
| 추가 Hyper-V RAM 여유 | 0.25N GiB | 실제 worker 최대치 아님. A의 관측기 RAM은0.125GiB 가정 |
| 추가 background RAM / 반응 / host reserve | 2 / 1 / 8GiB | 각각 추가 증가·중단 반응·남겨둘 free RAM 제안 |

```text
C: 시작 비교값 = 신규 CP 상태 + CP format + guest VHD cap + host 증거 cap
                 + background 2 + 반응 2 + 비상 Saved 여유 + host reserve 20
RAM 시작 비교값 = M + worker/관측기 여유 + background 2 + 반응 1 + host reserve 8
C: 조기 보류 경계 = host reserve 20 + 비상 Saved 여유 + 반응 2
RAM 조기 보류 경계 = 8 + 1 = 9GiB FreePhysicalMemory
```

시작은 비교값보다 **엄격히 커야(>)** 하며 같으면 진입을 보류한다. 보류 경계에서는 **이하(<=)** 가 되면 새 작업을 중단한다. 관측 스냅샷에서의 계산은 다음과 같다.

| 단계 | C: 시작 비교값 | 현재 C:와의 차이 | free RAM 시작 비교값 | 현재 free RAM과의 차이 | 숫자 비교만의 결과 |
|---|---:|---:|---:|---:|---|
| A 읽기 전용 | >24.250000GiB | +26.077324GiB | >11.125000GiB | +25.234226GiB | C/RAM 비교 PASS |
| B 단일 gateway | >27.312500GiB | +23.014824GiB | >12.250000GiB | +24.109226GiB | C/RAM 비교 PASS, **실행은 BLOCKED** |
| C 4VM | >65.250000GiB | **-14.922676GiB** | >29.000000GiB | +7.359226GiB | C 비교 BLOCKED / RAM 비교 PASS |

| 단계 | C: 조기 보류 경계 | free RAM 조기 보류 경계 |
|---|---:|---:|
| A | <=22.000000GiB | <=9GiB |
| B | <=23.250000GiB | <=9GiB |
| C | <=40.000000GiB | <=9GiB |

B의 공간 예시: CP상태1.25 + format0.25 + guest0.5 + host증거0.0625 + background2 + 반응2 + 비상Saved1.25 + reserve20 =27.3125GiB다. C는18+1+4+0.25+2+2+18+20=65.25GiB다. A에는 VM/CP/Saved 증가를 넣지 않았다.

4VM의14.922676GiB는 이 보수적 세션 가정에 대한 차이이며, 구매 최소치나 모든 P0 진입의 필수 추가 확보량이 아니다. 미래 한정 세션의 실측으로 상태 파일·체크포인트/guest 증가를 확인한 뒤 모델을 고칠 수 있다. 값을 줄여 맞추거나 기존 사본·체크포인트·Saved 상태를 삭제하지 않는다. pause만 사용하는 별도 프로파일은 RAM을 계속 점유하므로 메모리 부족 대응을 해결하지 못하며 여기서는 기본안으로 채택하지 않았다.

## 4. 측정 주기와 정상 종료·조기 보류

감시는 **아직 실행/설치하지 않은 계획**이다. 미래 실행 전에 동일한 값·대상·중단 수단을 검토하고, 진입 직전5초 이내 표본과60초 baseline을 확보한다. 새 진입 판단은 현재보다 오래된21:19 스냅샷만으로 내리지 않는다.

| 관측 | 제안 주기 | 허용 관측 지연·기록 |
|---|---:|---|
| C:/I: free, 호스트 FreePhysicalMemory | 5초 | 마지막 유효 표본10초 초과 시 보류. 시각·bytes/KiB·정확한 단위 기록 |
| 참여 VM 상태/MemoryAssigned·체크포인트 ID/count·연결 head | 10초 | 유효 표본15초 초과 시 보류. 반복 전체 드라이브/깊은 재귀 검색 없음 |
| session 소유 host 증거, guest log/PCAP, 알려진/새 head 파일 크기 | 5초 | 내용 수집 대신 길이/할당 메타데이터 우선. 실제 파일/인터페이스는 발견한 값 사용 |
| VHD 사용 가능성·원본/사본 무결성 | 진입/종료 또는 head 변경 시 한정 검토 | 매5초 큰 디스크 해시·전체 체인/볼륨 검색을 반복하지 않음 |

정상 계획 종료는 시간·허용 트래픽 수·캡처 count·계획 파일 cap 도달이다. 자체 트래픽/캡처를 끝내고 증거를 닫아 해시·시각·종료 이유를 남긴다. cap 도달 자체는 네트워크/탐지 PASS가 아니다. 기대한 같은 흐름이 없으면 실제 시험 여부와 결과에 따라 BLOCKED/FAIL을 기록한다.

조기 보류 조건은 다음과 같다.

- C:/RAM이 위의 보류 경계 이하, I:가 제안10GiB 경계 이하이거나 사본 접근/무결성에 문제가 있음.
- 예상 cap을 넘는 양수 guest VHD·host 증거 증가, 모델 밖의 host/WSL 증가나 감시 실패/시간 초과.
- 참여 VM당 신규 체크포인트1세대 초과, 기존 checkpoint ID 누락, 예상하지 않은 head/부모 경로·VM ID·서비스/네트워크 변화. 기존 자동 체크포인트 설정은 변경하지 않음.
- 설치/업데이트/PXE/firmware 화면, 알 수 없는 게스트 상태, 승인망 밖의 통신 또는 모니터 NIC의 L3 발견.

**5초 감시는 quota가 아니며 2GiB background/반응 여유가 burst·관측 지연·중단 지연의 최대치를 보장하지 않는다.** 사전 감시·중단 수단이 검증되지 않으면 실행을 보류한다. 범위 밖 설치·업데이트·pull·대형 캡처를 이 상한 안의 작업으로 취급하지 않는다.

현재 준비 단계에서는 문제가 있으면 메타데이터 작업과 이후 의존 작업을 보류하며 VM 상태를 바꾸지 않는다. 미래 실행 단위에는 자체 트래픽/캡처 정지 → 기록/보류의 순서를 먼저 구체화해야 한다. Pause는 RAM을 계속 점유하고, Save는 예약한 상태 쓰기를 소비한다. Pause/Save/강제 종료/재시작/체크포인트 정리는 이 예산에 의해 자동 승인되거나 실행되지 않는다. 메모리 압박에서 필요한 실제 회수·보존·복구 명령과 정확한 VM ID를 실행 전 별도 단위로 검토한다.

## 5. 아주 작은 패킷 가시성 시험의 후속 제안

P0-C는 설치된 OS, 확인한 실제 NIC·센서 monitor 무L3, 승인 스위치·라우팅·Default Deny Firewall·미러링과 관측 수단이 선행된 후에만 검토한다. 승인한10.77.20.20→10.77.30.20의 ICMP echo/reply로 한정하고, 최대10요청·초당1개·payload최대64bytes·캡처60초를 예시로 둔다. 공개 대상 스캔이나 공격 시험은 포함하지 않는다.

후속 tcpdump 검토에서는 실제 버전/도구를 확인한 뒤 count최대100, snaplen256을 사용해 이 ICMP 시험의 데이터를 제한할 수 있다. 두 옵션은 수신/기록할 패킷 수와 패킷당 저장 길이를 제한한다. [tcpdump upstream 매뉴얼](https://github.com/the-tcpdump-group/tcpdump/blob/master/tcpdump.1.in). classic PCAP의 헤더를 가정한100×(16+256)+24는27,224bytes이며, 64MiB 세션 예산 안의 작은 예시다. 실제 파일 포맷과 종료 동작은 런타임에서 확인한다.

고유 새 파일에 기록하고 순환 덮어쓰기하지 않는다. 이 짧은 snaplen은 작은 ICMP 가시성 시험 전용이며 나중의 IDS payload 검증/보존 PCAP 설정으로 승격하지 않는다. 종료 후 SHA-256·시나리오/시각·source/destination·실제 interface·결과를 기록한다. 이번 작업에서는 명령을 실행하거나 PCAP을 생성하지 않았다.

## Phase Result

Phase: Phase 0 / 준비1~3의 한정 P0 자원·중단 예산

Status: BLOCKED

### Completed

- 최신 고정 Startup17GiB와 RAM/볼륨 스냅샷을 사용하고 DynamicMemory Maximum 합산을 배제했다.
- 읽기 전용/단일 gateway/4VM 검토를 나눠 상태·체크포인트·쓰기·reserve·주기·중단값을 제안으로 계산했다.
- I: 사본과 승인 아키텍처를 유지하고 OS 설치·기동/복구·네트워크 미검증 범위를 구분했다.

### Runtime Values

21:19 KST: Startup합17GiB, free RAM36.359226GiB, C:free50.327324GiB, I:free81.843914GiB. VM4대 전후 Saved, auto checkpoint=true/기존Standard각1개, DVD장치0. 게스트 OS/부팅/복원은 NOT VERIFIED.

### Tests

산술·KiB/GiB 변환·실측/가정·중복 계상·source SHA-256·링크·준비 범위 검증. 실제 재개·라우팅·캡처·IDS/Wazuh 시험 없음.

### Evidence

[p0-budget.json](../../evidence/EV-HOST-006/p0-budget.json), 관리자21:19 원문·SHA-256, scope-confirmation 및 EV-HOST-005 사본 증거 참조. 산술 검증 결과는 ignored readiness/storage-budget 영역에 기록한다.

### Issues

Blocker: 실행 권한은 현재 준비 범위에 한정, 설치 OS/부팅·Saved 복원 미검증, 실제 증가/burst/stop 지연 미측정, 한정4VM 예시의 C: 비교 미충족, 선행 네트워크/정지 단위 미검증.

Required Action: 준비 결과를 검토하고 미래 전환의 정확한 대상·관측·중단·복구를 결정한다. 숫자 비교 PASS만으로 VM을 재개하거나 자원 상한을 승인하지 않는다.

### Changes

예산 문서·계산 원장만 작성했다. VM/서비스/주소/스위치·메모리/디스크/firmware/DVD·체크포인트·보존 정책 변경이나 대형 스캔/df 반복은 수행하지 않았다.

### Git

Branch: main

Commit: 신규 커밋 없음

SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 미커밋 작업 보존.

### Gate

Gate: GATE-HOST-01

Result: BLOCKED

### Next Phase

복구 절차와 VMnet10 변경/원복 단위를 포함한 준비1~3 결과를 통합한다. 이후 정확히 승인된 전환/관측 단위를 신선한 자원 표본으로 재검토하며, 설치나 IDS/SIEM 작업은 별도 예산과 기존 선행 게이트를 따른다.
