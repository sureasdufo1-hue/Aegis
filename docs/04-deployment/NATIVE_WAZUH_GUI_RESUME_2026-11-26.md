# 기존 Wazuh 5문서 native 화면 인수 재개

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**.

**로그인 후 후속 결과:** 사용자가 직접 로그인한 후 [실행 기록](NATIVE_WAZUH_GUI_EXECUTION_2026-11-26.md)·[SIEM005](../../evidence/EV-SIEM-005/metadata.md)에서 정확한5문서를 확인했다. 해당 보존5문서의 native GUI는 PASS이며 전체 gate는 유지한다. 아래0/5 BLOCKED는 로그인 전 최초 관측의 이력으로 보존한다.

## 최초 재개 Phase Result — 로그인 전 이력

Phase: Phase20, 기존 SYN1·진단3·웹1의 native Wazuh GUI 대조.
Status: **BLOCKED — 전용 브라우저 로그인 대기, 문서 대조0/5**.

### Completed

[SIEM004의 정확한5개 대상](../../evidence/EV-SIEM-004/targets.json)을 재사용한다. 새 collector·패킷·규칙·서비스 변경 없이 전용 IAB 탭을 열고 `https://10.77.10.10/app/login?`에서 username_input/password_input/basicauth_login_button을 실제 확인했다. 자격 값은 읽거나 입력하지 않았다. 브라우저 경고 통과·신뢰 저장소 변경도0이다.

### Runtime Values

Browser: ChatGPT in-app browser. Title: Wazuh. 새 탭의 로그인 화면을 유지한다. 처음 전체 inventory는 시간 초과였으나 직접 전용 탭 생성은 성공했다. Windows Chrome은 다른 작업의 입력이 감지돼 자동 입력이 제한됐다. 별도 Chrome process 실행은 자동 승인 검토의 `blocked by policy`로 거부됐고 실행하지 않았다.

### Tests

이번 단계는 native 화면 준비·관측만 수행했다. 문서 ID·SID/rev·Agent·flow·원천/Manager 시각·rule/level·timezone 대조는0/5, **NOT VERIFIED**다. 이전 API·TLS·자체 console 관측을 native GUI PASS로 대신하지 않는다. 코드/설정 변경이 없어 새 pytest·엔진 시험은 수행하지 않았다.

### Evidence

기존 [SIEM004](../../evidence/EV-SIEM-004/metadata.md)·[SIEM003](../../evidence/EV-SIEM-003/metadata.md)·[E2E006](../../evidence/EV-E2E-006/metadata.md), 이번 protected runtime의 `native-wazuh-gui-resume-2026-11-26/login-observation-01.private.json`과 대상 사본. 이번 관측은 로그인 화면의 accessibility text이며 실제 문서 화면 증거가 아니다.

### Issues

컴퓨터 유즈 [SKILL.md](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/skills/computer-use/SKILL.md)의 [Windows guidance](C:/Users/user/.codex/plugins/cache/openai-bundled/computer-use/26.1120.50957/docs/guidance.md)는 “Do not automate user authentication dialogs.”를 명시한다. 이 작업의 기존 직접 로그인 경계를 유지하고 사용자에게 로그인 단계만 넘긴다. 앞서 받은 조회·Wazuh 진단 권한을 다시 요청하는 것이 아니다.

### Changes

전용 탭·관측 기록만 추가했다. VMware·주소·서비스·방화벽·고정 버전·모델·기존 증거·원문·판정 변경 없음.

### Git

Branch: main. Commit: 이번 없음. SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. dirty 변경 보존, stage/commit/push 없음.

### Gate

이5개 문서의 native GUI: BLOCKED. 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 9 최소 PASS/5 BLOCKED 그대로다. 전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release 승격 없음.

### Next Phase

직접 로그인·제어 반환 후 같은 탭에서5개 원 문서를 대조한다. 실제 일치 항목만 새 증거로 기록한다. suricatasc 서비스 변경이나 이미 완료한 진단 튜닝을 이 화면 인수의 선행조건으로 추가하지 않는다.
