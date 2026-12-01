# EV-HOST-007 — Native VMnet10 읽기 전용 사전 확인

Evidence ID: EV-HOST-007  
Requirement: AGENTS.md 4/5/7/9/17/18/27/28, 사용자 지시의 승인 아키텍처 유지·VMnet10 전환 준비  
Design: [VMnet10 전환 단위](../../docs/04-deployment/VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md), [승인 프로파일](../../docs/04-deployment/APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md)  
Implementation Phase: WP-04 사전 확인 / Phase0 Host Readiness  
Test: TEST-HOST-EDITOR-007 — native 현재값 관측과 제한된 전후 상태 비교  
Scenario: 편집기에서 VMnet10을 선택해 현재값만 확인하고 Cancel로 종료  
Timestamp: 2026-11-23 21:34~21:45 KST 전후 관측. GUI 원문 파일 저장시각21:42:07 KST. 복구 자료 재조회 시각은 JSON 참조  
Component: VMware Workstation17.5.2 build23775571 Virtual Network Editor / VMnet10  
Expected: 대상 현재값을 직접 확인하고 설정 적용 없이 종료. 향후 Apply 영향과 구분  
Actual: Host-only / host 연결 checked / local DHCP unchecked /10.77.10.0/255.255.255.0 / Apply disabled. 설정 미적용  
Result: BLOCKED — 현재값 관측 PASS, Apply 영향 범위 미검증  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 트래픽 생성·캡처·탐지·공격 매핑 미수행  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d. 신규 커밋 없음

## 관측과 한계

[editor-observation.json](editor-observation.json)에 대상 GUI 값·작업 이력·사용자 확인·화면/원문 SHA-256을 기록했다. 관리자 화면에서 VMnet10 행 선택, Host-only radio와 host 체크값·DHCP 해제값의 직접 근거는 실제 스크린샷이다. 접근성 트리에는 해당 라벨·subnet/mask·Apply disabled가 있으나 checked 값·상단 행 선택을 직접 노출하지 않는다. 비관리자 화면에서도 같은 대상값을 먼저 관측했다. 권한별 다른 네트워크 표시 차이를 실제 설정 변경으로 해석하지 않았다.

이번 읽기 화면에서는 pending 차분이나 다른 VMnet·공용 NAT/DHCP 영향 preview를 확인하지 못했다. 체크박스를 편집해 추가 화면을 유도하지 않았다. **현재 Apply disabled는 향후 한 항목 Apply의 격리·무재시작 보장이 아니다.** 모든 가능한 preview 기능이 없다는 결론도 아니다. 이 한계를 이유로 Apply는 실행하지 않았다.

## 사용자 조작과 Windows 권한 경계

[orca-computer-use SKILL.md](C:/Users/user/.agents/skills/computer-use/SKILL.md)와 설치 CLI의 버전 일치 가이드를 적용했다. 가이드의 “Never add `--restore-window` on your own.” 조건에 따라 관리자 화면 전면 읽기는 사용자 **“전면 확인 허용”** 이후에 수행했다.

관리자 행 선택 입력1회는 `permission_denied: target_elevated ... no input was sent`로 거부됐다. Windows의 관리자 입력 경계이며 자동 승인 심사의 거절이 아니다. 재시도·권한 우회·프로세스 강제 종료를 하지 않았다. 사용자의 **“VMnet10 선택 완료”** 후 root가 화면을 읽었다. 종료도 사용자의 **“Cancel로 닫기 완료”**와 별도로21:45:31 및21:45:57 KST `vmnetcfg` 프로세스0개를 관측했다. agent가 관리자 행 선택이나 Cancel 입력에 성공했다고 기록하지 않는다.

체크박스·OK·Apply·Restore Defaults·Import/Export를 조작하지 않았다. 사용자 확인은 USER_CONFIRMATION, GUI/프로세스/파일 값은 RUNTIME 근거로 분리한다. 기존 Lab 전용·일시 재연결 허용은 [EV-HOST-006](../EV-HOST-006/scope-confirmation.json)에 있으며 재확인을 요청하지 않는다.

## 전후 호스트·복구 자료 비교

[host-state-comparison.json](host-state-comparison.json)의 before21:34:32.957 / after21:45:37.335 KST 각12조회 중11개가 성공했고 성공 항목은 모두 같다. 비교 대상은 정확한 VMnet10 adapter GUID/MAC/index/상태, Active/Persistent IPv4, IPv6,8개 Active 경로,16바인딩, IP interface, 설정3개 SHA-256, 선택된 VMnet10 registry 값, 공용 NAT/DHCP 서비스 상태/PID와 명시한 원본10파일 SHA-256이다. NAT PID4664 / DHCP PID4980, 모두 Running으로 일치했다.

PersistentStore route1건은 두 번 같은 `CmdletizationQuery_NotFound_InterfaceIndex`이며 미검증으로 유지한다. 비교 PASS는 성공한 관측 범위에 한정한다. 연속 감시·전체 registry/다른 VMnet/모든 호스트 상태 불변의 증거가 아니다. 소스10파일 대조는 아래 문서 갱신 **이전** 스냅샷에 해당한다.

기존 네트워크 원본/사본4쌍의 길이·SHA-256, 보존 registry export·manifest의 SHA-256을 다시 읽어6검사가 통과했다. 저장된32개 VM 파일 전체·VHD 체인·VM runtime은 이번에 재검사하지 않았다. 사본에 쓰지 않았으며 import/복원/부팅은 계속 미시험이다. 사본은 같은 물리 Disk0의 I:에 있어 독립 재해복구가 아니다.

GUI 원문·화면은 `runtime/wp04-editor-precheck-2026-11-23/gui/`, 전후 원문은 같은 경로의 `baseline/`에 Git ignored로 보존했다. GUI 이미지에는 다른 네트워크 정보가 있어 repository에는 원본 이미지를 추가하지 않았다. 다른 창이 덮인 초기 캡처는 시각 근거로 사용하지 않았다. 관리자 VMnet10 화면 SHA-256은 `6839453b5df9e0594c87da345ad1bab22fb169518341b6a92872bd397674d7b1`이다.

## Phase Result

Phase: WP-04 native VMnet10 읽기 전용 사전 확인  
Status: BLOCKED

### Completed

- 관리자 GUI에서 정확한 VMnet10 현재값을 직접 확인했다.
- 설정 적용 없이 사용자 Cancel 종료와 프로세스 부재를 구분해 기록했다.
- 제한된 전후 상태·원본 파일 해시와 기존 네트워크 복구 자료를 비교했다.
- 현재값 확인 완료와 Apply 영향 미검증을 전환 문서에 반영했다.

### Runtime Values

VMnet10 Host-only, host 연결 checked, DHCP unchecked, subnet10.77.10.0 / mask255.255.255.0. Windows active10.77.10.1/24가 유지돼 승인 gateway 주소와의 점유 충돌은 해소되지 않았다. PID/식별자/바인딩·경로는 JSON 참조.

### Tests

- GUI 스크린샷·트리 직접 관측 및 독립 읽기 검토: 현재값 PASS.
- 전후 각12조회:11PASS /1BLOCKED. 성공11항목 동일, 차이0건.
- 기존 네트워크 보존 자료6개 검사: PASS.
- JSON·해시·문서 링크·범위 검증: [validation-summary.json](validation-summary.json).
- 읽기 전용 GUI/문서 작업이며 앱 전체 테스트·실제 네트워크 전환·VM 부팅·패킷 가시성 시험은 수행하지 않았다.

### Evidence

[editor-observation.json](editor-observation.json), [host-state-comparison.json](host-state-comparison.json), ignored GUI/호스트 원문과 스크린샷, [validation-summary.json](validation-summary.json).

### Issues

Blocker: 한 항목 Apply 영향 범위를 현재 읽기 화면으로 검증하지 못했다. 현재 Orca는 관리자 창 입력을 할 수 없다.

Verified Cause: `target_elevated` 입력 거부 / no input sent, 이번 읽기 화면에 영향 preview 미관측. 현재값이나 사용자 소유 범위 미확인이 아니다.

Required Action: 다음 편집 단위에서 지원되는 관리자 조작으로 VMnet10 host 연결 한 항목만 준비하고 Apply 전 차분·영향을 확인한다. 다른 VMnet·공용 NAT/DHCP 영향이 있거나 범위가 확인되지 않으면 적용하지 않는다. 사용자 조작 또는 명시적으로 허용된 관리자 세션이 필요하며 우회 입력을 사용하지 않는다.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED. MIRROR FAIL은 EV-HOST-003~006에서 관측한 미연결 구성에 대한 기존 결과로 이번에 재시험한 것이 아니다.

### Changes

신규 증거·로컬 읽기 산출물과 기존 전환/준비/계획 문서만 갱신했다. 네트워크 설정 적용·서비스 재시작·VM/디스크 변경·저장소 정리는 실행하지 않았다. 기존 사용자 변경을 보존했다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 산출물 미커밋

### Gate

| Gate | Result | 범위 |
|---|---|---|
| GUI 현재값 확인 | PASS | 보존 스크린샷·트리 |
| 조회 성공 항목 전후 일치 | PASS | 성공11항목, 실패 조회 제외 |
| 기존 네트워크 복구 자료 해시 | PASS |4쌍+export/manifest. 복원 미시험 |
| Apply 영향 범위 | BLOCKED | 이번 읽기 화면으로 미검증 |
| GATE-HOST-01 | BLOCKED | 실제 전환·준비 조건 잔여 |
| GATE-MIRROR-01 | FAIL | 기존 구성 결과 유지, 재시험 아님 |
| GATE-NET-01 | BLOCKED | 동일 흐름 tcpdump 미시험 |

### Next Phase

위 Apply 영향 사전조건을 해결한 뒤에만 실제 전환을 검토한다. 이후 승인 스위치/NIC와 Connectivity→Routing→Default Deny Firewall→Mirroring→Sensor tcpdump 순서를 유지한다. 자원/보존·복구 조건은 EV-HOST-006의 한정 P0 예산·복구 절차를 따른다. **IMPLEMENTATION BLOCKED**.
