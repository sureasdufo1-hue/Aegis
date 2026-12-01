# EV-HOST-009 — 직접 Windows Computer Use 실행과 입력 효과 미확인

Evidence ID: EV-HOST-009  
Requirement: AGENTS.md 4/5/7/9/17/18/25/27/28, 사용자 지시의 직접 컴퓨터 유즈 진행  
Design: [검토된 Native Apply 단위](../../docs/04-deployment/VMNET10_NATIVE_APPLY_CHANGE_REVIEW_2026-11-23.md), 승인 Hyper-V baseline 유지  
Implementation Phase: WP-04 / Phase0 Host Readiness  
Test: TEST-HOST-CU-009 — 직접 관리자 대상 선택 시도와 제한된 전후 값 비교  
Scenario: 공식 Windows Computer Use로 편집기 실행 → Change Settings → 새 관리자 창 읽기 → VMnet10 행 클릭1회 → 선택 효과 미확인으로 Apply 전 중단  
Timestamp: 전후22:23:32 /22:26:58 KST. 보존 파일 재확인22:30 KST (2026-11-23)  
Component: VMware Workstation17.5.2 build23775571 / Windows Computer Use `@oai/sky`  
Expected: 정확한 VMnet10 선택을 검증한 뒤 한 항목만 편집·Apply  
Actual: 관리자 화면의 VMnet0 선택이 입력 요청 뒤에도 유지. Checkbox/Apply/OK/닫기 미실행  
Result: BLOCKED — 입력 효과·원인 미확인, 실제 전환 미실행  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 트래픽/캡처/탐지/공격 매핑 미수행  
Git Commit: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## 사용자 지시와 권한

사용자는 직전 구체 변경안/잠재 공용서비스 재연결/동일 범위 native undo 제시 후 **“다음 작업을 진행한다. 사용자의 지시를 기다리지 말고, 컴퓨터 유즈 스킬을 사용해서 네가 직접 작업을 진행해”**라고 지시했다. 문맥상 제시한 단일 단위의 진행 권한으로 해석했고 같은 확인 질문을 반복하지 않았다.

이번 문장이 NAT/DHCP 명칭을 직접 반복한 명시적 답변이었다고 꾸미지 않는다. [computer-use-attempt.json](computer-use-attempt.json)의 USER_AUTHORIZATION_INTERPRETED_FROM_CONTEXT에 원문·해석·제외 범위를 분리했다. Windows 보안/UAC 변경·수동 공용서비스 재시작·다른 VMnet 설정·승인 아키텍처 변경으로 확대하지 않는다. EV-HOST-008의 미승인 원장은 당시 이력으로 보존한다.

## 실제 Computer Use와 한계

[Windows Computer Use SKILL.md](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1117.41037/skills/computer-use/SKILL.md), guidance/confirmations/API를 읽고 persistent node_repl에서 공식 `@oai/sky`를 초기화했다. 실제 반환 app/window를 선택해 설치된 vmnetcfg.exe를 실행했다. 관측한 medium 창의 Change Settings 한 번을 클릭했다.

직후 기존 창 상태 조회에서 `foreground window did not report a process id`가 반환됐다. 옛 상태를 폐기하고 list_apps/get_window의 새 반환 창으로 한 번 복구해 관리자 화면 읽기에 성공했다. 관리자 PID5296 / window30150770이었고 접근성은 root dialog/title만 노출했다.

최신 스크린샷에서 VMnet10 행 좌표(44,142) 한 번 클릭 후 즉시 다시 읽었지만 VMnet0 선택이 유지됐다. **입력 성공·전달 여부·원인은 NOT VERIFIED**다. 새 API는 명시적 권한 거부를 보고하지 않았으므로 이전 Orca의 confirmed `target_elevated` / no input sent를 이번 원인으로 단정하지 않는다. 모든 관리자 앱의 입력이 영구 불가능하다고 주장하지도 않는다.

실제 클릭 시각은 별도로 기록하지 않아 NOT VERIFIED다. 클릭 직후 새 상태의 로컬 기록 시각은22:25:37.814 KST로 after getter22:26:58보다 앞선다. `native-input-attempt.json`의 원래 observed_at22:27:40은 이후 설명 파일 생성 시각이며, 저장소 JSON에서는 recorded_at로 분리했다. 원문은 수정하지 않았고 이 시각을 실제 클릭 시각으로 사용하지 않는다.

Checkbox/Apply/OK/닫기 입력, 같은 행 중복 클릭, 대체 입력/권한 우회, 인증/보안 권한 요청 조작은 하지 않았다. 관리자 편집기는 마지막 독립 조회에서 열린 상태였다. 사용자에게 수동 작업을 요청하거나 같은 승인 질문을 반복하지 않았다.

[TRB-005](../../docs/09-troubleshooting/TRB-005-COMPUTER-USE-ADMIN-INPUT.md)에 실제 오류·관측·필요 환경 조건을 기록했다. 현재 blocker는 정확한 관리자 대상의 선택/입력 후 변화를 검증할 수 있는 지원 Computer Use 실행 문맥이다. 추가 사용자 허용을 받아야 한다는 문제가 아니다.

## 전후·보존 비교

[host-state-comparison.json](host-state-comparison.json)의 before/after는 각13조회 수집 PASS다. 실측12항목과 한정 SCM 이벤트 NO_MATCH1건이 동일하다. NO_MATCH는 정확한 조회가 반환한 부재이며 모든 재시작의 부재를 증명하지 않는다.

비교 범위는 정확한 VMnet10 adapter/IPv4 stores/IPv6/interface/bindings, 모든 호스트 인터페이스 중 정확한10.77.10.1 소유와10.77.10.0/24 route, VMnet0/1/2/8/10/11/12의 선택 registry 값, 기존 설정3파일 해시, 공용 NAT/DHCP 상태/PID다.10.77.10.1/24는 계속 VMnet10 소유이며 route도 남아 있다. NAT PID4664 / DHCP4980, 모두 Running으로 일치했다. 전환 성공이나 전체 호스트 불변을 뜻하지 않는다.

[network-recovery-readiness.json](network-recovery-readiness.json)은 기존 네트워크 source/copy4쌍 길이/SHA-256와 registry export/manifest SHA-256의6검사가 모두 PASS다. 원본 해시는 읽기 전후 같다. 실제 restore/import/undo는 BLOCKED이며 VM32파일·ACL/VHD 체인은 이번에 재검사하지 않았다. 같은 물리 Disk0 사본의 한계를 유지한다.

EV-HOST-008의 비교 JSON과 참조 원문6개 해시 보존을 확인했다. GUI 원문·이미지·정확한 버전/프로세스 기록은 Git ignored `runtime/wp04-vmnet10-native-apply-2026-11-23/`에 보존한다. 다른 VMnet 정보가 포함된 이미지를 repository에 추가하지 않는다.

## Phase Result

Phase: WP-04 직접 Windows Computer Use 실행 경로 확인  
Status: BLOCKED

### Completed

- 사용자 진행 지시를 기록하고 공식 Computer Use로 직접 편집기 실행·Change Settings·관리자 화면 읽기를 수행했다.
- 정확한 행 선택을 한 번 시도하고 효과 미확인 상태에서 Apply 전에 중단했다.
- 제한된 전후 상태·기존 네트워크 보존 자료 해시·이전 증거 보존을 확인했다.
- 현재 blocker를 사용자 허용 부족과 구분해 전환 문서·계획·TRB에 반영했다.

### Runtime Values

관리자 PID5296 / window30150770. 선택은 관측 시 VMnet0 유지. 실제 VMnet10 ifIndex10 / IPv4 10.77.10.1/24와 connected prefix가 남아 있다. 기타 값은 JSON 참조.

### Tests

- 직접 CU: medium 실행·관리자 화면 읽기 확인. VMnet10 선택 효과 미확인, 실제 설정 편집/Apply 미실행.
- 전후 각13조회 수집 PASS / 관측값 차이0건. 범위 밖 전체 네트워크 테스트 아님.
- 기존 네트워크 보존 파일6검사 PASS / 실제 restore/import/undo BLOCKED.
- 문서·JSON·해시·링크 검증: [validation-summary.json](validation-summary.json).
- 앱 회귀·VM 기동·실제 Native Apply·복원·패킷 가시성·IDS/SIEM 테스트는 이번에 수행하지 않았다.

### Evidence

[computer-use-attempt.json](computer-use-attempt.json), [host-state-comparison.json](host-state-comparison.json), [network-recovery-readiness.json](network-recovery-readiness.json), [validation-summary.json](validation-summary.json), ignored CU 원문/이미지·getter 원문·검증 코드/SHA-256.

### Issues

Blocker: 관리자 창에서 VMnet10 선택 효과를 검증하지 못해 실제 변경을 진행할 수 없음.

Verified Cause: 선택 전후 VMnet0 화면 유지. **근본 원인 NOT VERIFIED.** 새 도구에서 UIPI 오류를 직접 보고한 것은 아님.

Required Action: 관리자 대상 입력과 상태 변화를 검증할 수 있는 지원 Computer Use 실행 문맥 확보 후 최신 precheck와 같은 단일 변경안 재개. 같은 조건의 입력·허용 질문 반복이나 보안/UAC·대체 UI Automation 우회는 하지 않음.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED. MIRROR는 기존 구성 결과 유지이며 이번에 재시험한 것이 아님.

### Changes

직접 GUI 열기/Change Settings/행 선택 시도와 읽기 전용 비교·문서·증거 작성. Checkbox·Apply·OK·닫기·네트워크/registry 설정·서비스·VM·디스크·저장소 변경 없음. 기존 사용자 작업 보존.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d, 산출물 미커밋

### Gate

| Gate | Result | 범위 |
|---|---|---|
| 전후 관측 비교 | PASS | 각13조회 / 범위 내 차이0 |
| 네트워크 보존 자료 | PASS | 기존6검사 / 복원 미시험 |
| 관리자 VMnet10 선택 효과 | BLOCKED | 효과·원인 미확인 |
| 실제 Apply/undo | BLOCKED | 미실행 |
| GATE-HOST-01 | BLOCKED | 주소 점유 미해소 |
| GATE-MIRROR-01 | FAIL | 기존 구성 결과 유지 |
| GATE-NET-01 | BLOCKED | 동일 흐름 tcpdump 미시험 |

### Next Phase

위 지원 입력 기능이 제공되면 제시한 단일 Apply 단위를 이어간다. 이후에도 승인 스위치/NIC→Connectivity→Routing→Default Deny Firewall→Mirroring→Sensor tcpdump 선행 순서를 유지한다. **IMPLEMENTATION BLOCKED**.
