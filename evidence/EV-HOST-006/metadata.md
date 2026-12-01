# EV-HOST-006 — 복구·VMnet10 전환 단위·한정 P0 준비

| Field | Value |
|---|---|
| Evidence ID | EV-HOST-006 |
| Requirement | 사용자 승인한 다음 실행 묶음1~3: 복구 절차·VMnet10 변경/원복 단위·한정 P0 공간 예산. AGENTS.md 4/5/7/8/9/17/18/25/27 |
| Design | 승인 Hyper-V4 VM·3 vSwitch·고정 CIDR/IP·무IP monitor·고정 IDS/SIEM 버전 유지 |
| Implementation Phase | 전환 전 준비. 원본 VM 재개/import·IP/스위치 변경 미실행 |
| Test | 사본/원본32파일·ACL 재확인, 관리자 자원/부팅/사본 구성 비교45조회, 네트워크 변경 조건·볼륨별 한정 예산 검증 |
| Scenario | 확보한 사본과 실제 자원값을 바탕으로 다음 변경의 대상·영향·원복·중단 조건 구체화 |
| Timestamp | 관리자 수집2026-11-23T21:19:16.8005059+09:00 ~ 21:19:24.8475832+09:00. 개별 조회/파일 검증 시각은 JSON 참조 |
| Component | Saved VM configuration/memory/firmware/DVD, copied VMCX, recovery files, VMnet10, C:/I: |
| Expected | 사용자 허용 범위·실측·계획 임계값·호환성/부팅 미검증을 구분 |
| Actual | 시작 메모리17GiB fixed; 호스트 free RAM36.3592GiB; C:free50.3273GiB/I:81.8439GiB; DVD장치0개/VM, network-first boot.45조회 중41성공·동일ID Compare-VM4건 BLOCKED. 사본/ACL8검사 전후 PASS |
| Result | BLOCKED — 준비 문서/검증과 실제 복원·기동·네트워크 게이트를 구분 |
| PCAP | 해당 없음 — 트래픽 생성/프로브/캡처 미실행 |
| Rule | IDS·방화벽 규칙 변경 없음 |
| Incident | 해당 없음 |
| ATT&CK | 해당 없음 — 인프라 준비를 공격 기법으로 매핑하지 않음 |
| Git Commit | 기반3db8b8af434e824f664f72f4a31957a8afa9f00d + 기존 미커밋 변경. 신규 커밋 없음 |

## 사용자 범위 확인

사용자는 VMnet10에 대해 **“Lab 전용이며 재연결 가능”**이라고 답했다. [scope-confirmation.json](scope-confirmation.json)에 USER_CONFIRMATION으로 보존했다. Lab 전용 사용과 확인된 Windows/앱 바인딩의 일시 재연결은 이번 변경 계획의 허용 범위로 반영한다. 같은 소유자 질문을 다시 blocker로 사용하지 않는다.

이는 허용 범위에 대한 사용자 확인이며 소켓/게스트가 없다는 런타임 관측이 아니다. 다른 VMnet·공용 NAT/DHCP 서비스·승인 아키텍처 변경까지 확대하지 않는다. 이번 실행 묶음은 준비1~3이며 실제 주소/어댑터/VM 상태 변경은 포함하지 않았다.

## 실제 자원·부팅 관측

| VM | Startup | Dynamic memory | vCPU | DVD 장치 | boot order 첫 항목 | 전후 상태 |
|---|---:|---|---:|---:|---|---|
| soc-attacker |4GiB|False|2|0|Network|Saved / Saved|
| soc-gateway |1GiB|False|1|0|Network|Saved / Saved|
| soc-victim |4GiB|False|2|0|Network|Saved / Saved|
| soc-sensor |8GiB|False|4|0|Network|Saved / Saved|

합계 Startup은17GiB다. Maximum1TiB 필드는 DynamicMemoryEnabled=False인 실제 VM의 현재 할당량이 아니다. 호스트 FreePhysicalMemory는38,125,412KiB=36.359226GiB, C:free54,038,552,576bytes=50.327324GiB, I:free87,879,233,536bytes=81.843914GiB다. 모두 수집 시각의 스냅샷이며 현재 기동 가능성을 보장하지 않는다.

4대 모두 부팅 순서에 Network가 먼저 있고 현재 연결 VHD가 뒤따른다. DVD 조회는 장치0개를 반환했다. 이 결과로 게스트 OS 미설치를 단정하지 않으며, 설치 여부·Saved 재개·실제 부팅은 NOT VERIFIED다. 기존 설치 ISO가 host에 있다는 사실과 VM에 연결됐다는 사실을 구분한다.

등록 VM 수4개, 각 ID/Saved 상태와 NIC/스위치 관측을 유지했다. 승인 스위치3개는 여전히 없고 Lab NIC7개는 SwitchName=null이다. 게스트 NIC 이름·monitor NO L3·라우팅/방화벽·동일 흐름 tcpdump는 미시험이다.

## 복구 절차와 호환성 한계

[복구 절차서](../../docs/04-deployment/RECOVERY_RESTORE_RUNBOOK_2026-11-23.md)와 [원장](recovery-readiness.json)에 원래 VM ID/체크포인트/C:경로·32파일·ACL·부모 해석·차분 원복·부분 실패 정책을 정의했다. 사본을 읽는 검사8개가 통과했고, Compare-VM 이후 같은8개를 한 번 더 확인했다. 최초 결과를 덮어쓰지 않았다.

사본의 현재 VM 구성 VMCX4개에 `Compare-VM -Path`만 실행했으나, 모두 **동일 VM ID가 이미 등록돼 있다는 VirtualizationException**을 반환했다.45조회 중41개는 PASS, 이4개는 BLOCKED다. 이는 사본 손상의 증거가 아니며 나머지 호환성이 모두 정상이라는 증거도 아니다. 원본 삭제·Import-VM·GenerateNewId·등록/복제 VM 생성은 하지 않았다. 실제 복원/부팅은 계속 BLOCKED다. 세부 원인은 [TRB-003](../../docs/09-troubleshooting/TRB-003-COMPARE-VM-REGISTERED-ID.md)에 기록했다.

## 다음 변경과 예산의 경계

- [VMnet10 변경 단위](../../docs/04-deployment/VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md), [계획 JSON](vmnet10-transition-plan.json): native 도구의 VMnet10 host attachment 처리와 Windows IPv4만 제거하는 임시 진단을 구분한다. GUI 실제 값·다른 세그먼트/공용 서비스 영향은 실행 직전 조건으로 남긴다. 승인 Lab CIDR/IP를 바꾸거나 임의 대체 CIDR·registry 직접 수정으로 해결하지 않는다.
- [한정 P0 예산](../../docs/04-deployment/BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md), [계산 JSON](p0-budget.json): 읽기 전용 준비·단일 gateway 관측·4VM 짧은 시험을 나누고, 실제 Startup/host free와 계획한 write/state/reserve/stop 여유를 계산한다. 모든 임계값은 한정 세션의 계획값이며 승인 아키텍처의 새 운영 최소값이나 이미 실행한 quota가 아니다. OS 설치·패키지 업데이트·IDS/SIEM 배포는 이 작은 시험 예산에 포함하지 않는다.

166/194/772GiB 모델을 일률적인 P0 합격선으로 쓰지 않는다. 반대로 작은 현재 VHDX 파일이나 현재 free만으로 운영 여유 PASS를 주지도 않는다. 한정 예산의 산술상 충족과 실제 stop 제어·부팅·가시성 게이트를 구분한다.

## Phase Result

Phase: 다음 실행 묶음1~3 — 복구·VMnet10 차분·한정 P0 자원 준비
Status: BLOCKED

### Completed

- 사용자 허용 범위를 기록해 소유/일시 재연결 조건을 해소했다.
- 복구 파일/ACL을 재검증하고 원래 경로·ID·체크포인트·정확한 원복 범위를 정리했다.
- 실제 VM memory/processor/firmware/DVD/등록 상태와 host free를 관측했다.
- VMnet10 변경 후보의 차이·영구설정/원복·중단 조건과 단계별 한정 예산을 구체화했다.

### Runtime Values

위 표와 [boot-resource-inventory.json](boot-resource-inventory.json) 참조. 실제 guest OS/부팅·복원·트래픽 가시성은 미검증.

### Tests

- 관리자45조회:41PASS /4BLOCKED(같은 ID 등록 예외).
- 사본·원본·ACL·네트워크 보존파일8항목 확인 후 Compare-VM 뒤 같은8항목 재검증 PASS.
- 임시 읽기 수집기 AST 구문/호출 범위 검토, 비관리자 exit2/provider조회0 차단 확인.
- 문서·산술·해시·링크 검증은 [validation-summary.json](validation-summary.json)과 각 원장/ignored 검증 기록 참조. 전체 앱 테스트나 실제 복원·네트워크 시험은 이번에 수행하지 않았다.

### Evidence

scope-confirmation.json, boot-resource-inventory.json, recovery-readiness.json, vmnet10-transition-plan.json, p0-budget.json, validation-summary.json 및 ignored 원문·실행 소스·전후 파일 검증과 SHA-256.

### Issues

Blocker: 실제 복원/부팅 미시험, native VMnet10 적용 전 조건 미관측,4VM 자원/중단 실행 조건과 승인망·가시성 미충족. 사용자 소유 범위 확인은 해소됐다.

Verified Cause: Compare-VM4건은 같은 ID가 이미 등록된 상태. DVD 장치0개·network-first 설정이며 guest OS는 미확인. 승인 vSwitch0개·Lab NIC7개 미연결.

Required Action: native 도구의 정확한 VMnet10 host attachment/공용 서비스 영향 사전조건을 확인하고 단일 변경의 undo와 자원/중단 조건을 만족한 범위에서 다음 적용 단위를 검토. 기동/OS설치/4VM 시험은 각각 별도 조건을 따른다.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED.

### Changes

계획·증거·읽기 수집/검증 메타데이터 작성. 원본/사본 VM 내용·ACL·VM ID/등록·Saved 상태·checkpoint·DVD/firmware·IP/adapter/route/registry/service/firewall/vSwitch 변경 없음. 기존 사용자 작업 보존.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 산출물 미커밋.

### Gate

Gate: 사본/원본 파일·ACL 사전검증
Result: PASS

Gate: Copied VMCX compatibility report / 실제 복원·부팅
Result: BLOCKED

Gate: GATE-HOST-01
Result: BLOCKED

Gate: GATE-MIRROR-01
Result: FAIL

Gate: GATE-NET-01
Result: BLOCKED

### Next Phase

위3개 절차서의 정확한 단위와 충족 조건을 바탕으로 다음 실제 적용 범위를 정한다. 승인 스위치/NIC 연결과 Connectivity→Routing→Firewall→Mirroring→같은 흐름 tcpdump 순서는 유지한다. 아직 실제 적용 또는 IDS/SIEM 배포 성공의 증거가 아니다. **IMPLEMENTATION BLOCKED**.
