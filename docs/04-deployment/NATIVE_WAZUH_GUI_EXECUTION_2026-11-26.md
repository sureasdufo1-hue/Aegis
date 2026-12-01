# 기존 실측 5문서의 native Wazuh GUI 인수

Date: 2026-11-26 KST. **IMPLEMENTATION IN PROGRESS**.

## Phase Result

Phase: Phase20 — 기존 SYN1·정상 진단3·웹1의 native Dashboard 표시.
Status: **PASS — 정확한 보존5문서의 native GUI 표시·원천 결속만**.

### Completed

사용자가 직접 로그인한 같은 IAB Wazuh 탭에서 Discover의 단일 문서를 열었다. [SIEM004 대상](../../evidence/EV-SIEM-004/targets.json)의 concrete index/doc ID, Agent001/soc-sensor, Manager ID, SID/rev, Wazuh rule/level, tuple·flow·원천/Manager 시각이 모두 일치한다. 실제 Table 화면5개와 JSON 탭의 렌더링 텍스트·선택 필드를 보존했다.

| 사례 | Index 날짜 | 문서 ID | Suricata SID/rev | Wazuh rule/level | 실제 rule.mitre |
|---|---|---|---|---|---|
| SYN | 2026.11.24 | `2mITDqIBdv-_rbnY2yEh` | 9000005/r1 | 100101/6 | T1046 |
| 진단1 | 2026.11.24 | `AWIXDqIBdv-_rbnYXSKV` | 9000020/r2 | 100121/3 | 필드 없음 |
| 진단2 | 2026.11.24 | `BGIXDqIBdv-_rbnYYSJy` | 9000020/r2 | 100121/3 | 필드 없음 |
| 진단3 | 2026.11.24 | `BWIXDqIBdv-_rbnYYSJy` | 9000020/r2 | 100121/3 | 필드 없음 |
| 웹 | 2026.11.25 | `L2LEEqIBdv-_rbnYkCyK` | 9010001/r3 | 100102/10 | T1190 |

Index 접두사는 `wazuh-alerts-4.x-`다. 진단의 MITRE 부재는 표에서 숨겨진 것을 추측한 결과가 아니라 실제 JSON의 `rule` 객체를 확인한 것이다. 웹 T1190은 저장된 분류 메타데이터이며 무해 Lab 표식의 BENIGN 판정·침해 성공·공식 행위 판단을 바꾸지 않는다.

### Runtime Values

선택 JSON capture 시각은 UTC2026-11-26 09:51:11.303–09:52:33.283, KST18:51:11.303–18:52:33.283이다. 실제 표시 offset은 **UTC+09:00**이다. 예를 들어 SYN의 Manager UTC11-24 15:01:46.950은 화면11-25 00:01:46.950, 웹 UTC11-25 12:53:15.181은 화면21:53:15.181이었다. IANA timezone 이름은 읽지 않아 NOT VERIFIED다. 원천 microseconds는 Table에서 milliseconds까지만 표시되고 JSON의 원천값은 보존된다.

GUI의 flow 문자열 `.000000` 표시와 원 EVE의 정수를 Decimal로 대조했다. SYN484191221216108, 진단573389052515816, 웹785739221916646이 일치한다. 새 모델 추론·승인 Lab 시험 송출·rule/VM/NIC/서비스 변경0. 브라우저의 정상 HTTPS 조회는 수행했다. 암호값 읽기·입력과 인증서 경고 우회는 agent가 하지 않았다.

### Tests

새 소스/설정 변경 없이 실제 UI5문서의 관측과 좁은 파일 대조를 수행했다. 각 렌더링 JSON을 파싱해 선택 receipt·기존 대상과 대조하고, decoded `full_log` UTF-8 SHA5개 및 첨부 packet SHA5개가 [SIEM003](../../evidence/EV-SIEM-003/selected-documents.json)의4건/[E2E006](../../evidence/EV-E2E-006/chain-summary.json)의 웹1건과 같은 것을 확인했다. web full_log는1299B body hash이며 LF 포함1300B EVE 파일 hash와 구분한다.

서로 독립된 대조에서도 불일치0건이었다. 새 pytest·IDS 실행·패킷 송출·Wazuh rule test를 추가하지 않았다. 현재 데이터의 재수집이나 새 탐지 실증을 수행한 결과가 아니다.

### Evidence

[EV-SIEM-005](../../evidence/EV-SIEM-005/metadata.md)의 선택 관측·Table 화면5개·artifact manifest와 protected `runtime/native-wazuh-gui-resume-2026-11-26/`의 UI JSON 텍스트/receipt를 연결한다. 공개 결과에는 raw full_log·packet base64·인증 정보를 넣지 않았다. 원 화면 JSON은 raw HTTP 응답/원 네트워크 bytes라고 주장하지 않는다.

### Issues

진단2·3의 선택 Table 기록에는 protocol/tuple 행이 없으며 해당 값은 렌더링 JSON으로 확인했다. 모든 값이 한 스크린샷에 보인다고 주장하지 않는다. 현재 수집 reader 유효기간·음성 SIEM0건·전체 원문 저장·추가 coverage 등 기존 잔여 조건을 이5문서로 대신하지 않는다.

### Changes

증거와 현재 진입 문서만 추가/갱신했다. 갱신 전 README·현재 Core/계획·로그인 전 기록·gitattributes의5개 사본/SHA를 private preimages에 보존했다. 기존 [로그인 전 BLOCKED](NATIVE_WAZUH_GUI_RESUME_2026-11-26.md), SIEM004 BLOCKED와 E2E005 UTF8 FAIL을 지우거나 수정하지 않았다. 원장·승인 VMware/고정 버전·모델 변경 없음. 확인한 웹 문서 탭은 열어 두었다.

### Git

Branch: main. Commit: 이번 없음. SHA: 기존 `3db8b8af434e824f664f72f4a31957a8afa9f00d`. dirty 변경 보존, stage/commit/push 없음.

### Gate

이5개 문서의 Phase20 native GUI: **PASS**. 정식 `GATE-SIEM-01` 및 전체 SIEM/ANALYSIS/TUNE/E2E/AI/Release는 승격하지 않았다. 원장 SHA `82e249875f159adac7dd68c102d68bd83cf675141afddb34c66eba69f2f62d25`, **9 최소 PASS/5 BLOCKED** 그대로다.

### Next Phase

현재 수집 reader의 명시적 검토 범위·만료를 정리하고, 허용된 현재 경보1건의 PCAP/원 EVE/수신 시각/같은 문서 결속을 기존 조사 경로에 연결한다. reader의 기한·index 허용 범위를 자동 확대하지 않는다. ADR018 저장 활성화는 별도 결정이며 suricatasc 차단은 해당 서비스 전환에 한정한다.
