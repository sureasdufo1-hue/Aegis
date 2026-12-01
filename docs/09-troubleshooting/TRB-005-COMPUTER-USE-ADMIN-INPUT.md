# TRB-005 — 관리자 VMware 창의 직접 선택 효과 미확인

Phase: WP-04 / Host Readiness  
Status: BLOCKED

## Symptom / Environment

2026-11-23 후속 사용자 지시에 따라 공식 Windows Computer Use 스킬의 `@oai/sky`를 persistent node_repl에서 사용했다. 설치된 VMware17.5.2 편집기를 직접 실행하고 medium 창의 Change Settings를 클릭했다. 이후 반환된 관리자 창은 PID5296 / window30150770이었다.

기존 창 상태를 읽을 때 `foreground window did not report a process id`가 한 번 발생했다. 옛 상태를 폐기하고 list_apps/get_window의 새 반환 창으로 한 번 복구한 뒤 실제 스크린샷 읽기에 성공했다. 자동 인증/UAC 입력을 실행하지 않았다.

## Expected / Actual

- 기대: 실제 VMnet10 행을 선택한 상태를 확인한 뒤 host 체크 한 항목만 편집.
- 실제: 관리자 접근성 트리는 root dialog/title만 노출했다. 새 스크린샷의 VMnet10 행 좌표(44,142)를 한 번 클릭하고 즉시 읽었지만 VMnet0 선택이 유지됐다.
- 선택 성공·입력 전달 여부는 확인하지 못했다. Checkbox/Apply/OK/닫기 입력은0회다. 창은 마지막 독립 프로세스 조회에서 열려 있었다.
- 전후 read-only13조회에서12실측 항목과 한정 SCM 이벤트 NO_MATCH1건이 같다. 실제 주소 점유는 남아 있다.

## Root Cause

**NOT VERIFIED.** 새 도구의 클릭 호출은 명시적 권한 거부 없이 반환됐지만 관측된 선택 효과가 없었다. 이전 Orca의 `target_elevated` / no input sent는 과거 구간의 직접 오류이며 새 도구의 원인으로 확정하지 않는다. 모든 관리자 앱이 영구적으로 조작 불가능하다는 결론도 내리지 않는다.

## Resolution / Re-test

입력 성공을 가정하지 않고 Apply 전에 중단했다. 같은 조건의 클릭을 반복하거나 직접 PowerShell UI Automation·custom helper·Run dialog·보안/UAC 변경으로 우회하지 않았다. 현재 blocker는 지원 Computer Use 경로에서 관리자 대상의 입력 후 상태 변화를 검증할 수 있는 실행 문맥이다. 사용자 권한 확인의 반복 문제가 아니다.

[Windows Computer Use guidance](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1117.41037/docs/guidance.md)의 “Element indexes, screenshot IDs, and coordinates are valid only for the observation that produced them.”에 따라 새 반환 창·새 화면으로 복구했다. 같은 문서의 “Do not act on security or privacy permission requests.” 조건 때문에 보안 권한 요청을 자동 조작하는 해결책을 추가하지 않는다. 스킬이 모든 관리자 입력을 불가능하다고 명시한 것은 아니며, 현재 경로의 실제 선택 효과가 미검증인 것이다.

필요한 입력 기능이 제공되면 [검토된 단일 변경안](../04-deployment/VMNET10_NATIVE_APPLY_CHANGE_REVIEW_2026-11-23.md)의 최신 대상/보존 사전검사 후 재개한다. 입력 기능 확보 전 동일한 GUI 단계나 허용 질문을 반복하지 않는다. 실제 성공 증거가 생기기 전 전환/복구/전체 gate를 PASS로 올리지 않는다.

## Evidence

- [EV-HOST-009 Phase Result](../../evidence/EV-HOST-009/metadata.md)
- [직접 조작 기록](../../evidence/EV-HOST-009/computer-use-attempt.json): 사용자 지시·문맥 해석, API/실제 결과, GUI 원문/화면 SHA-256.
- [전후 비교](../../evidence/EV-HOST-009/host-state-comparison.json): 정확한 주소/route·선택 VMnet registry·3설정파일·2서비스.

Changes: 증거/문서·읽기 전용 조회만 보존. 실제 설정 Apply·서비스·VM·디스크 변경 없음. 관리자 편집기 종료를 수행했다고 기록하지 않는다.
