# 기존 Saved VM 복구 사본 검증·사용 절차

작성일: 2026-11-23 (Asia/Seoul). 범위: 승인 Hyper-V VM4대의 기존 복구 사본 재확인, 향후 변경 단위별 원복 범위 확정. 실제 복원·import·VM 재개·IP/vSwitch 변경은 수행하지 않았다.

현재 결과는 **복구 사본 파일 무결성 PASS / 실제 복원·Saved 재개·게스트 부팅 BLOCKED**다. 이미 확보한 사본의 위치·무결성을 미확인으로 되돌리지 않는다. 사용자가 확인한 VMnet10의 Lab 전용 사용·재접속 가능 여부는 작업 범위의 근거로 반영하며, 런타임 관측과 구분한다.

실측 원장: [recovery-readiness.json](../../evidence/EV-HOST-006/recovery-readiness.json). 실제 사본 생성 근거는 [EV-HOST-005](../../evidence/EV-HOST-005/metadata.md), 전환 전 절차는 [HYPERV_TRANSITION_PRECHECK](HYPERV_TRANSITION_PRECHECK_2026-11-23.md)다. 승인 VM 이름·ID·주소·버전·패시브 센서 구조를 유지한다.

## 1. 복구 지점과 원본 대응표

사본 루트는 `I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516`이다. `payload` 아래에 원래 `C:\SOC-Lab\vm`의 상대 디렉터리 구조를 유지했다. VHDX/AVHDX8개와 VMCX/VMRS/VMGS24개, 총32개146,914,036bytes를 보존했다. 실제 사본 검증 완료 시각은2026-11-23 20:57:01 KST다. 이는 파일 대조 시각이며, 저장된 게스트 내부의 마지막 업무 시각이나 데이터 손실 허용량을 뜻하지 않는다.

| VM | 원래 VM ID | 보존된 Standard 체크포인트 ID | 원래 VM별 루트 |
|---|---|---|---|
| soc-attacker | e0150f88-e040-4af3-a4a8-4983c06aa67f | 8a82d7a6-3023-430a-816b-968f66222242 | C:\SOC-Lab\vm\soc-attacker |
| soc-gateway | 7a445086-3cae-4864-abd5-08f6608f2932 | 3abe3567-f598-4c99-a34f-b5f28568eefb | C:\SOC-Lab\vm\soc-gateway |
| soc-victim | 90aa5fa9-fc3d-4bd2-b365-8902fef33d0e | 98a37489-daa9-44df-8546-838d247a2dc2 | C:\SOC-Lab\vm\soc-victim |
| soc-sensor | cf6e5985-1971-4d75-9cb0-fe4e7d5d6dcb | d6ecfd9c-0a2b-4578-a132-012426679b7b | C:\SOC-Lab\vm\soc-sensor |

현재 구성 VMCX는 각 `C:\SOC-Lab\vm\<VM>\<VM>\Virtual Machines\<VM ID>.vmcx`이고, 같은 상대 구조가 I:payload에 있다. 체크포인트 VMCX와 현재 구성 VMCX를 혼동하지 않는다. 정확한32개 원본/사본 경로·길이·해시는 로컬 `recovery-manifest.json`과 원장 JSON에 기록했다.

C:/I:는 같은 물리Disk0의 별도 파티션이다. 이 사본은 구성 변경 실수에 대비한 보존 자료이며 Disk0 고장을 견디는 독립 재해복구 백업은 아니다. 실제 복원시간, 게스트 파일시스템·부팅, RTO/RPO는 미측정이다.

## 2. 이번에 실행한 읽기 전용 사전검증

기존 manifest와 파일을 읽어 다음8개 검사를 수행했다. 새로운 VM 데이터 사본을 만들거나 원본/사본 내용을 수정하지 않았다. 정확한 재관측 시각과 원문 SHA-256은 EV-HOST-006 원장을 참조한다.

| 검증 | 결과 | 범위 |
|---|---|---|
| VM manifest | PASS | 기존 recovery-manifest.json의 SHA-256이 EV-HOST-005와 일치 |
| 고유 파일 집합 | PASS | 정확한32개 고유 원본/사본 경로 대응 확인 |
| 원본/사본 파일 | PASS | C:원본/I:사본32/32의 SHA-256·길이 및 원본 마지막 쓰기 시각이20:57 보존 기준과 일치 |
| VMnet10 registry export | PASS | 기존 vmnet10.reg의 SHA-256 일치. registry import/undo 검증은 아님 |
| VMnet10 전용 manifest | PASS | 기존 vmnet10-recovery-manifest.json의 SHA-256 일치 |
| 네트워크 설정 사본4개 | PASS | 설정3파일과 원래 네트워크값 JSON1개의 기존 사본 해시 일치 |
| 원본 ACL32개 | PASS | 현재 SDDL이 보호된 로컬 manifest의 원래 SDDL과 일치. 원본 ACL 변경 없음 |
| 사본 루트 ACL | PASS | 상속 차단 및 현재 사용자/SYSTEM/Administrators3개 주체만 명시 FullControl 유지 |

사본 VHD의 부모 해석·Test-VHD는 EV-HOST-005의20:57 실측에서8개 시작점 모두 PASS였다. 이번 파일 사전검증에서는 해당 provider를 재실행하지 않았다. 현재 VM/메모리/firmware/DVD/호환성 관리자 관측은 별도 결과로 구분하고, 파일 검사만으로 Saved 복원·부팅을 PASS로 올리지 않는다.

후속 관리자 읽기(21:19:16~21:19:24 KST)는45개 조회 중41개 성공, 사본 현재VMCX4개의 Compare-VM은 **동일ID가 이미 등록돼 있다는 예외로 BLOCKED**였다. 등록VM은 조회 전후4대·동일ID·Saved 상태를 유지했다. 호환성 보고가 완성되지 않았으므로 다른 호환성 문제가 없다고도 판단하지 않는다. 이 결과는 사본 손상의 증거가 아니며, 원VM 삭제·동일ID 재등록·새ID 생성을 해결책으로 실행하지 않았다.

Compare-VM 이후에는 provider 조회 없이 같은32파일/ACL과 네트워크 보존파일을 한 차례 다시 읽어8개 검사 모두 PASS를 확인했다. 후속 결과는 `recovery-postcompare-check.json`에 새로 저장했고, 최초 `recovery-precheck.json`은 해시 전후 동일하게 보존했다. 파일/ACL과 등록ID/Saved 상태의 전후 관측을 연결한 것이며 실제 복원·부팅 성공의 의미는 아니다.

최초 Windows PowerShell5의 ACL 호출은 Security module autoload에 실패했다. 오류 원문을 raw에 보존한 뒤 pwsh7을 명시해 같은 ACL 읽기를 완료했다. ACL 완화나 권한 변경은 사용하지 않았다.

재확인용 읽기 전용 최소 예시는 다음과 같다. 실제 결과를 기록하지 않고 PASS로 취급하지 않는다.

```powershell
$manifestPath = 'I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516\recovery-manifest.json'
Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$manifest.files | ForEach-Object {
    Get-FileHash -LiteralPath $_.source -Algorithm SHA256
    Get-FileHash -LiteralPath $_.destination -Algorithm SHA256
}
Get-VM -Name 'soc-attacker','soc-gateway','soc-victim','soc-sensor' |
    Select-Object Name,Id,State,AutomaticCheckpointsEnabled
```

manifest 자체의 SHA-256을 EV-HOST-005와 비교한 뒤32개 경로·확장자·C:원본/I:payload 대응·reparse 부재를 확인한다. 위 예시는 전체 비교·ACL·VM 검증 로직을 생략한 명령 예시이므로 명령 성공만으로 사전검증 PASS를 주지 않는다. SDDL·VM 내용은 Git이나 배포용 증거 ZIP에 넣지 않는다.

## 3. 변경 직전 확인과 중단 조건

1. **같은 대상인지 확인:** 정확한4VM 이름/ID, Saved 상태, 체크포인트 ID 집합, 현재 AVHDX, NIC 이름/MAC/스위치/미러값, 자동 체크포인트 설정을 최신 관리자 관측과 비교한다. 설명되지 않는 차이는 다음 변경을 중단하고 재계획한다. 이름만으로 대상을 선택하지 않는다.
2. **전체 파일 집합 확인:** 현재/체크포인트 VMCX·VMRS·VMGS와 각 AVHDX에서 Dynamic VHDX까지의 모든 부모를 포함한다.32개 경로/길이/시각/해시가 달라졌다면 이전 복구 기준을 현재 값으로 사용하지 않는다. 새 AVHDX를 무시하지 않는다.
3. **승인 변경 후 차이 구분:** NIC/설정 변경이나 향후 게스트 실행 뒤 C:해시는 달라질 수 있다. 이를 즉시 손상으로 판정하거나20:57 사본으로 덮어써 없애지 않는다. 변경 ID·기대 차이·잃게 될 게스트 쓰기를 기록하고 필요한 복구 시점을 먼저 선택한다. 기존 사본은 불변으로 보존한다.
4. **부모 해석 확인:** 사본 Get-VHD의 ParentPath가 같은 I:payload 안의 기대 부모/디스크 ID와 일치한 뒤 Test-VHD를 평가한다. 원본 C:부모에 의존한 채 성공한 Test-VHD는 사본 내부 체인 검증 PASS가 아니다. 이 사본의 부모 locator를 수정해 성공시킨 것으로 제시하지 않는다.
5. **ACL·위치 확인:** 원본 ACL은 로컬 manifest의 원래 SDDL, 사본 ACL은 명시3주체/상속 차단과 비교한다. 향후 복원에 필요한 VM별 접근 권한을 사본의 일반 사용자 ACL로 대체하지 않는다. SDDL 일괄 재적용은 이번 범위에 없다.
6. **용량 확인:** 볼륨별 free, 변경 전후 파일 공존 공간, Saved/자동 체크포인트 증가, 중단 임계값을 한정P0 예산과 대조한다. 원본 삭제를 전제로 피크 공간을 줄이지 않고 C:/I:free를 합산하지 않는다.

현재32/32 일치는 지금 이 파일 복원을 수행할 필요가 관측되지 않았음을 보여 준다. 보존 사본의 올바름과 향후 복원 작업의 실행 여부는 별도 판단이다.

## 4. 복구 방식과 정확한 원복 범위

| 변경/상황 | 확정한 원복 범위 | 실행 전에 필요한 항목 |
|---|---|---|
| VMnet10 IPv4만 변경 | 해당 단위의 정확한adapter/MAC/원래IPv4·prefix/영속화 속성·관련route만 되돌림. VM 파일은 건드리지 않음 | 사용자 확인한Lab 범위, 최신socket/재접속 영향, 정확한적용값/undo쌍과 변경값 기록. 별도 VMnet10 변경 단위 사용 |
| 승인 스위치/NIC 연결만 변경 | 변경한 정확한7NIC의 원래SwitchName=null·Mirror값, 그 단위가 만든 스위치/host설정만 | 실제 적용한 값과 전후 관측 비교. 비Lab 스위치·원래VM·디스크·Saved상태·체크포인트는 삭제하지 않음 |
| 원래VM 구성/상태/디스크 손상 | 해당VM의 동일ID·원래C:구조와 일관된 부모/자식/상태/구성 집합 | 정지/저장/등록 상태, 복원 대상·후속 데이터 손실, 현재 상태 보존, 호스트/구성 호환성, ACL·전후 검증·실패undo를 포함한 별도 실행 단위 |
| 다른 경로/호스트에서 copy import 시험 | 현재 원본/사본을 불변으로 둔 별도 승인 시험 범위 | 추가VM/새ID/중복MAC·IP/시험망/호환성/시험 후 처리 정의. 승인4VM 토폴로지에 임의 추가하지 않음 |

현재4VM은 원래ID로 등록돼 있다. 등록된VM의 C:VMCX/VMRS를 바이트 단위로 덮어쓰기, 등록을 제거한 뒤 동일ID로 import, 체크포인트 적용/삭제, Saved State 폐기를 일반적인 복구 명령으로 실행하지 않는다. 현재 사본을 직접 운영 디스크/VM으로 등록하지 않는다.

호환성 조사가 필요하면 사본 안에서 **현재 VM ID와 파일 stem이 같은 VMCX4개**만 골라 `Compare-VM -Path <정확한 VMCX>` 보고를 읽는다. Microsoft는 [Compare-VM](https://learn.microsoft.com/en-us/powershell/module/hyper-v/compare-vm?view=windowsserver2025-ps)을 호스트와의 호환성 비교·보고용으로 설명한다. 최소 조사에서는 Copy/Register/GenerateNewId, 후속 Import와 자동 수정을 사용하지 않는다. 동일ID 등록이나 미구성 스위치 등의 불일치가 보고돼도 원VM 삭제·재등록·스위치 변경을 승인한 것은 아니다. 실제 결과가 없는 항목은 NOT VERIFIED로 유지한다.

이번에는 위 읽기 비교를4개에 실제 시도했고 동일ID 등록 때문에 완료되지 않았다. 현재 ID를 유지하는 조건에서 확인할 수 있는 범위와 실제 복원 시험을 구분한 결과다. 이후 실행 단위가 정해져도 이미 등록된 원VM을 제거해 비교를 통과시키는 방식으로 이 제한을 해소하지 않는다.

## 5. VMnet10 설정 사본 사용 범위

같은I:루트의 `vmnet10-config`에 설정3파일, 원래adapter/IP/routes/bindings JSON1개, 정확한VMnet10 registry하위 export가 있다. registry범위는 `HKLM\SOFTWARE\WOW6432Node\VMware, Inc.\VMnetLib\VMnetConfig\vmnet10`이다. 이 사본은 공유 설정 전체나 다른VMnet을 복원하는 승인을 뜻하지 않는다.

사용자의 Lab전용·재접속 가능 확인을 변경계획에 반영한다. 소켓 존재만으로 다른 소유자가 있다고 단정해 영구차단하거나, 모든socket을 능동세션으로 간주하지 않는다. 정확한adapter/IP 변경과 undo를 별도 단위로 다루며, IPv6·공유NAT/DHCP서비스·registry·공유설정은 해당 단위에서 바꾸지 않는 한 원복 작업도 하지 않는다.

netmap/dhcp/nat 공유파일을 통째로 되돌리면 다른 세그먼트의 후속 변경을 잃을 수 있다. IPv4차분을 되돌리는 데 공유3파일 전체나registry 일괄import를 사용하지 않는다. 이 파일/registry내용 자체를 바꾸는 별도 단위가 필요할 때 보존 근거로 사용하고, 현재 원복은 변경한 값에 한정한다.

## 6. 부분 실패와 복구 후 판정

사전해시/ACL/ID/체인이 다르면 변경하지 않고 차이를 기록한다. 접근 거부를 ACL완화로 해결하지 않고 필요한 읽기만 허용된 관리자 문맥에서 보완한다. I:사본 이상 시 사본/manifest를 유지하며 자동삭제·덮어쓰기·원본치환을 하지 않는다. 부분 사본을 복구 가능으로 표시하지 않는다.

향후 승인된 복원이 도중 실패하면 대상·완료한쓰기·남은파일·원래/새등록ID·실행상태를 기록하고 다른VM으로 작업을 넓히지 않는다. 사용 중 디스크·부모 불일치·ID중복 상태에서 재시도를 반복하지 않는다. 기존 사본을 성공시키려고 수정하지 않으며, 실행 전에 보존한 변경 후 상태와 정확한undo범위를 기준으로 다음 조치를 판단한다.

실제복원 PASS에는 복원한 동일VM ID/구성/전체체인/ACL 검증, 승인된Saved재개 또는 부팅시험, 실제게스트OS·필요디스크/파일 관측, 예상NIC/MAC·monitor무IP 확인, 전후 증거가 필요하다. Running 표시만으로 완료하지 않는다. 복원이 검증돼도 NET/MIRROR/IDS/SIEM을 자동PASS로 올리지 않고 Connectivity→Routing→Firewall→Mirroring→같은흐름tcpdump를 순서대로 검증한다.

## Phase Result

Phase: WP-04 복구 절차 확정·기존 파일 사전검증

Status: BLOCKED

### Completed

- 정확한32파일·4VM ID/체크포인트·C:원본/I:사본 대응과 ACL/부모해석 기준을 정의했다.
- 기존파일/해시/ACL/네트워크 보존 파일을 읽기 전용으로 재검증해8항목을 통과했다.
- 설정차분undo와 파일복원을 구분하고 부분실패·원본보존·복원PASS 조건을 정의했다.

### Runtime Values

원장의 관측시각과JSON 참조. 원본/사본32/32해시·길이·원본mtime, 원본ACL32/32일치 및 사본 보호ACL 유지를 확인했다. VM기동/등록변경은 하지 않았다.

21:19 관리자 관측에서4대 등록수·ID·Saved 상태 전후 동일. 사본VMCX4개의 Compare-VM은 동일ID 등록 예외로 BLOCKED이며 import/부팅 검증으로 승격하지 않았다.

### Tests

기존보존파일8항목 실측검증과 Compare-VM 후 동일8항목 재확인을 수행했다. ignored `recovery-precheck.json`, 새 `recovery-postcompare-check.json`, 읽기 전용 검증 코드의SHA-256을 원장에 기록한다. 최초 결과를 덮어쓰지 않았다. 실제복원·Saved재개·게스트부팅은 미시험이다.

### Evidence

[EV-HOST-006 복구 준비 원장](../../evidence/EV-HOST-006/recovery-readiness.json), EV-HOST-005 manifest/파일해시, ignored runtime 재확인 결과. SDDL·VM내용은 로컬 보호영역에만 둔다.

### Issues

Blocker: 실제복원·Saved재개·게스트부팅 미시험. 등록VM에 쓰는 복원 단위는 현재 실행 범위 밖이다.

Verified Cause: 이번 보존파일/ACL 재확인은 성공했다. 사본 존재·해시를 미확인으로 되돌리지 않는다.

Required Action: 호스트/firmware/구성호환성 읽기 관측, 한정P0 예산, 정확한 네트워크차분 계획을 통합하고 다음 실행 단위의 대상/영향/undo/판정을 확정한다.

### Changes

이runbook·원장JSON·ignored 읽기 검증메타데이터만 작성. VM상태/import/재개, C:/I:VM데이터 복사/덮어쓰기, IP/vSwitch/ACL/registry변경 없음.

### Git

Branch: main

Commit: 신규 커밋 없음

SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 미커밋 작업 유지.

### Gate

Gate: 기존복구파일 현재해시/ACL 사전검증

Result: PASS

Gate: 실제복원/Saved재개/게스트부팅

Result: BLOCKED

Gate: GATE-HOST-01 / GATE-NET-01

Result: BLOCKED

### Next Phase

호스트호환성·한정P0 예산·정확한네트워크변경단위의 읽기/계획을 통합한다. 이절차서를 실제복원 또는 네트워크적용의 실행기록으로 승격하지 않는다.
