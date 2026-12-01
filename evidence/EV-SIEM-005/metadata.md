# EV-SIEM-005 — 보존5문서의 native Wazuh GUI

Evidence ID: EV-SIEM-005.
Requirement: AGENTS.md14/17/18/28 — 같은 실측 문서의 native Dashboard 표시.
Design: 승인 VMware/고정 IDS·Wazuh4.14.7 유지.
Implementation Phase: Phase20, 범위가 고정된5문서 표시.
Test: 실제 Table/JSON UI, source-field/full_log UTF8/packet hash 대조.
Scenario: SYN1·정상 진단3·웹1의 기존 정확한 문서.
Timestamp: JSON capture UTC2026-11-26 09:51:11.303–09:52:33.283; KST18:51:11.303–18:52:33.283.
Component: 실제 `https://10.77.10.10` Wazuh Discover, 사용자가 직접 로그인한 전용 IAB 탭.
Expected: 고정5문서의 index/doc/Manager/Agent/SIDrev/rulelevel/tuple/flow/시각과 기존 근거가 일치.
Actual: **5/5 일치**, rendered JSON의 decoded full_log UTF8 SHA5개와 packet SHA5개도 기존 자료와 동일.
Result: **PASS — 해당 보존5문서의 native GUI 표시·결속만**.
PCAP / Rule / Incident: [SIEM003](../EV-SIEM-003/metadata.md)·[E2E006](../EV-E2E-006/metadata.md)의 원 사건/규칙/PCAP을 그대로 연결. 새 탐지/PCAP/튜닝 실행 없음.
ATT&CK: SYN actual rule.mitre T1046, 진단3건 실제 필드 없음, 웹 actual metadata T1190. 웹 침해 성공/공식 행위 판정으로 승격하지 않음.
Git Commit: main, 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 이번 commit 없음.

## 관측과 근거

[선택 관측](selected-observations.json)·[artifact manifest](artifact-manifest.json)·[실행 기록](../../docs/04-deployment/NATIVE_WAZUH_GUI_EXECUTION_2026-11-26.md)에 정확한5개 문서와 SHA를 보존했다.

| 실제 화면 | 문서 | SID/rev | Wazuh rule/level |
|---|---|---|---|
| [SYN](syn-native.jpg) | `2mITDqIBdv-_rbnY2yEh` | 9000005/r1 | 100101/6 |
| [진단1](diagnostic-1-native.jpg) | `AWIXDqIBdv-_rbnYXSKV` | 9000020/r2 | 100121/3 |
| [진단2](diagnostic-2-native.jpg) | `BGIXDqIBdv-_rbnYYSJy` | 9000020/r2 | 100121/3 |
| [진단3](diagnostic-3-native.jpg) | `BWIXDqIBdv-_rbnYYSJy` | 9000020/r2 | 100121/3 |
| [웹](web-native.jpg) | `L2LEEqIBdv-_rbnYkCyK` | 9010001/r3 | 100102/10 |

각 스크린샷은 Table의 실제 viewport다. 모든 원천/분류 필드가 한 화면에 보인다고 주장하지 않는다. 정확한 rule/level·MITRE 필드 존재/부재·원문 결속은 별도로 보존한 native JSON UI 텍스트를 포함해 대조했다. 진단2·3의 선택 Table 기록에 없는 protocol/tuple은 해당 JSON에서 확인했다.

Table의 표시 offset은 UTC+09:00이며 source microseconds는 milliseconds까지만 표시한다. IANA timezone 이름은 NOT VERIFIED다. JSON UI 텍스트는 raw HTTP 응답이 아니며 decoded full_log hash를 EVE framing 포함 hash와 혼동하지 않는다.

## 보존한 한계

- 새 Lab 시험 송출·rule/VM/서비스 변경·모델 추론0. 정상 브라우저 HTTPS 조회는 수행했다. agent는 암호를 읽거나 입력하지 않았고 보안 경고를 우회하지 않았다.
- 실제 로그인·문서 화면 확인으로 [SIEM004의 GUI 대기](../EV-SIEM-004/metadata.md)를 후속 한정 인수했다. 그 당시 BLOCKED와 [로그인 전 재개 기록](../../docs/04-deployment/NATIVE_WAZUH_GUI_RESUME_2026-11-26.md)은 이력으로 보존한다.
- E2E005 UTF8 FAIL, 전체 원문 저장·현재 수집/새 탐지 미인수·전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release BLOCKED는 그대로다.
- 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, 9 최소 PASS/5 BLOCKED 유지. 새 gate PASS를 원장에 추가하지 않았다.
- raw JSON/full_log는 ignored private runtime에 보존하고 공개 기록에는 선택 필드·hash·검토한 Lab 화면만 넣었다.
