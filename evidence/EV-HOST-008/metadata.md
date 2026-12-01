# EV-HOST-008 — VMnet10 미적용 편집과 Cancel 검증

Evidence ID: EV-HOST-008  
Requirement: AGENTS.md 4/5/7/9/17/18/25/27/28, 사용자 지시의 다음 전환 사전확인  
Design: [VMnet10 전환 단위](../../docs/04-deployment/VMNET10_IPV4_TRANSITION_UNIT_2026-11-23.md)  
Implementation Phase: WP-04 / Phase0 Host Readiness  
Test: TEST-HOST-EDITOR-008 — pending GUI·저장값 분리와 취소 후 비교  
Scenario: host 체크만 미적용 해제 → 화면/저장값 대조 → 영향 미검증으로 Cancel  
Timestamp: 2026-11-23 21:52:22 /21:54:55 /21:56:09 KST 세 스냅샷. 공용서비스 원문 완료21:56:55 KST  
Component: VMware Workstation17.5.2 build23775571 native Virtual Network Editor / VMnet10  
Expected: 한 항목 pending 차분·Apply 영향을 확인하고 범위 미검증 시 적용 보류  
Actual: host unchecked·Apply enabled·상단 Custom/하단 Host-only 선택. 영향 미검증으로 Cancel. 저장값은 세 시점 일치  
Result: BLOCKED — pending 관측·제한된 상태 비교 PASS, 실제 전환 미실행  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 트래픽/캡처/탐지/공격 매핑 미수행  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Pending과 저장값

[pending-edit-observation.json](pending-edit-observation.json)에 화면·행동·원문/PNG SHA-256을 보존했다. 사용자는 **“체크만 해제했고 적용 전”**, 이후 **“Cancel로 닫기 완료”**라고 확인했다. 관리자 선택·체크 해제·Cancel은 사용자 조작이며 root는 스크린샷/접근성 트리를 읽었다. 이번에는 관리자 입력을 다시 시도하지 않았다.

상단 Type=`Custom` / Host Connection=`-`와 하단 Host-only radio selected / host unchecked / DHCP unchecked가 동시에 관측됐다. subnet10.77.10.0 / mask255.255.255.0은 유지, Apply는 enabled였다. 행/radio/checked 값의 직접 근거는 PNG다. 트리는 이름·subnet/mask·활성 Apply를 보완한다. PNG SHA-256은 `1a41b94a9aa744cb16971db68cf3e4be299efab9b59a1122ef6401a4e7a04706`이다.

상단/하단 표시의 의미는 NOT VERIFIED다. 상단 Custom을 저장된 network mode 변경이나 승인 아키텍처 변경으로 해석하지 않는다. 기존 “network type 유지”가 충족됐다고 소급 판정하지 않는다. 이 화면에 Apply 영향 preview를 확인하지 못했으며 Apply를 눌러 preview를 유도하지 않았다. 전환 절차의 “필요한 범위를 확인할 수 없으면 … Apply를 보류” 조건에 따라 취소했다.

[host-state-comparison.json](host-state-comparison.json)의 before/pending/after는 각12조회 중11성공/1PersistentStore route NotFound다. 성공11항목 모두 같고 변화0건이다. 정확한 VMnet10 identity·IPv4 stores·IPv6·8경로·16바인딩·interface, 설정3파일 해시, 선택 registry, 공용 NAT/DHCP 상태/PID와 명시 원본10파일 해시를 비교했다. 편집 중에도10.77.10.1/24와 UseAdapter=1 / AdapterInstalled=1이 유지됐다. PID는 NAT4664 / DHCP4980, 모두 Running이었다.

21:56:04 KST 별도 프로세스 조회에서 vmnetcfg0개였다. 이는 사용자 Cancel 확인과 별개 실측이다. **Cancel은 pending 편집 폐기이며 실제 네트워크 rollback/restore 시험이 아니다.** 성공 범위 비교는 연속 감시·전체 호스트 불변이나 다른 모든 VMnet의 동일성 증명이 아니다. 원본10파일 대조는 이후 문서 갱신 이전 시점이다. EV-HOST-007의 비교 JSON과 참조 원문4개 해시는 보존됐다.

## 다음 변경 범위 준비

[shared-service-scope.json](shared-service-scope.json)의7조회 중3성공/4PID endpoint NotFound다. 현재 구성 참조는 NAT=VMnet8, DHCP=VMnet1/VMnet8이다. 과거 DHCP 등록11/12의 ListenTo=0은 역사값이며 현재 활성 소비자로 합산하지 않았다. 현재 사용자 vmrun list0대는 전체 미사용 증거가 아니다. 실제 Apply의 서비스 재시작 여부와 연결 영향은 NOT VERIFIED다.

같은 pending/Cancel을 반복하지 않도록 [별도 변경 검토안](../../docs/04-deployment/VMNET10_NATIVE_APPLY_CHANGE_REVIEW_2026-11-23.md)에 단일 체크 변경·잠재 공용서비스 영향·원복·판정·중단 기준을 구체화했다. 현재 미승인 제안이며 기존 VMnet10 재연결 허용을 공용서비스 허용으로 확장하지 않는다. 승인 Hyper-V baseline을 바꾸는 ADR이 아니다. 상세 한계는 [TRB-004](../../docs/09-troubleshooting/TRB-004-VMNET10-NATIVE-APPLY-SCOPE.md)에 기록했다.

## Phase Result

Phase: WP-04 native VMnet10 미적용 편집 사전확인  
Status: BLOCKED

### Completed

- 사용자 조작으로 host 연결 한 항목의 pending 상태를 관측했다.
- 영향 범위 미검증으로 Apply를 보류하고 Cancel 종료를 확인했다.
- 편집 전/중/취소 후 저장값·선택 source hash를 대조했다.
- 잠재 공용서비스 범위와 별도 검토 가능한 변경안을 준비했다.

### Runtime Values

위 GUI 표기와 JSON 참조. 실제 저장값10.77.10.1/24 및 UseAdapter=1 / AdapterInstalled=1이 유지됐다. 승인 gateway 주소 점유는 미해소다. 공용서비스는 Running / NAT4664 / DHCP4980.

### Tests

- 세 스냅샷 각12조회:11PASS /1BLOCKED, 성공11항목 모두 동일.
- pending 이미지/트리 독립 읽기 검토: PASS.
- 공용서비스 범위7조회:3PASS /4BLOCKED. configuration/사용 실측을 분리했다.
- JSON·SHA-256·링크·범위 검증: [validation-summary.json](validation-summary.json).
- 앱 전체 회귀·실제 Apply·원복·VM 재개/부팅·트래픽/가시성 시험은 이번 구간에서 미실행.

### Evidence

[pending-edit-observation.json](pending-edit-observation.json), [host-state-comparison.json](host-state-comparison.json), [shared-service-scope.json](shared-service-scope.json), ignored 원문/PNG·수집/검증 코드 및 [validation-summary.json](validation-summary.json).

### Issues

Blocker: Apply 영향과 상단/하단 유형 표시 해석 미검증. 기존 허용은 VMnet10 전용이며 잠재 공용서비스 재연결 범위는 별도 결정 필요.

Verified Cause: pending 화면에 영향 preview 미관측, 저장값은 동일. 공용서비스 현재 구성은 VMnet1/8을 참조한다. 실제 재시작은 아직 시험하지 않았다.

Required Action: 별도 변경안의 잠재 공용서비스 영향·UI 판정·undo 범위를 검토한다. 허용되지 않으면 공식 영향 근거를 확보하기 전 적용하지 않는다. 동일 GUI 사전확인 반복·Windows/registry 우회·수동 공용서비스 재시작을 추가하지 않는다.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED. MIRROR는 앞선 구성 결과를 유지하며 이번에 재시험한 결과가 아니다.

### Changes

문서·증거·읽기 수집 산출물만 갱신했다. GUI의 미적용 편집1회는 Cancel로 폐기했다. Apply/OK·네트워크/registry 설정 적용·서비스/VM/디스크 변경·저장소 정리는 실행하지 않았다. 기존 사용자 작업 보존.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 산출물 미커밋

### Gate

| Gate | Result | 범위 |
|---|---|---|
| 미적용 편집 관측 | PASS | 상단·하단 실제 표시 모두 보존 |
| 성공 조회 전/중/후 일치 | PASS | 성공11항목, 반복NotFound는 미검증 |
| 실제 Apply 영향 | BLOCKED | 미적용 |
| 실제 전환/undo | BLOCKED | 미실행 |
| GATE-HOST-01 | BLOCKED | 점유 충돌 잔여 |
| GATE-MIRROR-01 | FAIL | 앞선 구성 결과 유지 |
| GATE-NET-01 | BLOCKED | 동일 흐름 tcpdump 미시험 |

### Next Phase

별도 변경안의 범위 결정 후에만 Native Apply 단위를 진행할 수 있다. 승인 스위치/NIC·Connectivity→Routing→Default Deny Firewall→Mirroring→Sensor tcpdump 순서를 유지한다. 자원·복구 조건은 EV-HOST-006의 한정 P0 예산/복구 절차를 따른다. **IMPLEMENTATION BLOCKED**.
