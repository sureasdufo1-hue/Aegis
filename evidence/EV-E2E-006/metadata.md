# EV-E2E-006 — 새 웹 두 사례와 같은 Wazuh 문서

Evidence ID: EV-E2E-006  
Requirement: 실제 PCAP→원 EVE→같은 SIEM 사건의 추적·잘못된 PASS 방지  
Design: ADR-013 / ADR-015 / ADR-016 / FRESH_WEB_CHAIN_REVIEW_2026-11-25  
Implementation Phase: 8/11/12/19의 제한된 무해 회귀, 자체 관제 화면과 결합  
Test: fresh-normal-20261125-02 / fresh-sql-20261125-02  
Scenario: 정적 HTTP endpoint의 정상 HEAD1회·UNION SELECT 표식 HEAD1회  
Timestamp: traffic21:52:54/21:53:14, 원 EVE 수신21:53:22, metadata조회21:57:43, Manager읽기22:03:54 KST, 2026-11-25  
Component: 기존4VM/3zone·Suricata8.0.6·Wazuh4.14.7  
Expected: READY→HEAD→drain→STOP·exact EVE·paired PCAP·exact native flow/문서  
Actual: PCAP4개·정상 대상SID0/SQL1·같은문서1건·ONLINE15 복원  
Result: PASS — 위 두 사례와 단일 사건의 기록된 연결 범위만  
PCAP: [EV-PCAP-005](../EV-PCAP-005/metadata.md)  
Rule: Suricata SID9010001 rev3, signature `SOC-ATTACK: Web SQL Injection - UNION SELECT Pattern Attempt`  
Incident: 새 full 조사·사건 등록 BLOCKED / verdict UNRESOLVED  
ATT&CK: 원천 rule의 T1190 metadata와 실제 기법 판정을 구분. 침해 성공을 인수하지 않음  
Git Commit: 미커밋, 기준 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

## 관측과 증거 연결

- Source는 `10.77.20.20:45130 → 10.77.30.20:80 TCP`, 발생 시각 `2026-11-25T12:53:14.710455Z`, 정확한 flow `785739221916646`이다. 원 EVE는 LF포함1,300B/SHA `b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804`이며 원 Sensor file offset310651046–310652346에서 읽었다.
- Root SSH 완료 수신 시각은 `2026-11-25T12:53:22.053727Z`다. source와의 약7.34초 차이로 ONLINE ±600초 조건을 만족한다. 이를 NTP 검증·전송 지연 측정·Wazuh 조회 시각으로 대체하지 않는다.
- EVE 첨부66B ACK/payload0는 Sensor record8/Victim ingress record4에 각1회 일치하며 Sensor 시각은 EVE와 정확히 같다. Victim 시각 `12:53:14.974364Z`는 별도로 보존한다. 원 ACK를 전체 HEAD 요청이라고 부르지 않으며 요청 내용은 전체 PCAP TCP stream 검증에 근거한다.
- 실제 CA/hostname/leaf pin·기존 최소권한 reader·authinfo·완결된32초 query에서2metadata 중 exact1문서를 선택했다. `wazuh-alerts-4.x-2026.11.25 / L2LEEqIBdv-_rbnYkCyK`, Manager ID `1795611195.462603`, Agent001/soc-sensor, 원천 경로 `/var/log/suricata/eve.json`과 같은 source 시각·tuple·native flow·SID/rev를 대조했다. 생성된 source manifest SHA는 `09e8d87e8e65c512256334d402f15db0cbb62cd60f1b131f4c651619dc2f840c`이다.
- SourceAdmission의 원문·paired PCAP 인수와 [자체 관제 화면](../EV-UI-003/metadata.md)의 표시를 연결했다. source detail의 Manager UTF8 항목은 그 builder가 측정하지 않아 `NOT VERIFIED` 그대로다. 아래 독립 native Manager 측정 영수증이 그 한 건에 대한 별도 근거이며 builder 출력을 소급 고치지 않는다.

## 새 한 건의 Manager 원문 비교

기존 고정 image의 실행 중 Manager를 전후 동일 container ID/image/PID/start로 확인했다. O_RDONLY stable FD·named inode·head anchor·고정820,430B 범위 이중 읽기에서 native ID 한 행만 선별했다. 원행3,428B SHA `ab617a95cd2744014a2642a7063b78422b7295a4d999800f866f18bc7cde779a`를 private 보존했다.

정확히 LF1개를 제외한 원 EVE 본문과 Manager `full_log` UTF8는 **각1,299B**, SHA `3ef9373708f0bb158342712cbbd8976ddd3ae3e6e914dcaee84ff5caeadd034b`로 동일하다. raw UTF8 비교 PASS, Decimal 의미 비교 PASS, flow 정수도 동일하다. **이번 단일 원문의 관측**이며 이전 [EV-E2E-005](../EV-E2E-005/metadata.md)의 숫자 표기 변화에 따른 UTF8 FAIL을 지우거나 전체 이벤트 원문 보존 문제를 해결했다고 판정하지 않는다. 실제 ECS `event.original` create/readback도 BLOCKED다.

첫 Manager 조회는 PowerShell이 따옴표 없는 숫자형 인수의 ID를 `1795611195.4626`으로 줄여 전달해 BLOCKED됐다. 원본·전후 container identity·stderr를 보존했다. 새 실행은 pin을 검증한 실제 metadata에서 원 ID 문자열을 읽고 Python의 argv list로 직접 전달했다. 잘린 ID 조회 실패를 실제 원문 손상 FAIL로 오기하지 않았다.

## 안전·복원과 한계

[독립 후검토](postjoin-review-pins.json)는 보존한 실제 receipt/source/stdout·정확 Manager 문자열 ID·full_log 원문·UI 자료를 대조하고, 새 보강 조회의 raw authinfo/search를 기존 strict validator로 로컬 재구성해 exact문서1/원 metadata SHA 동일성을 확인했다. 발생 후953.199985초의 현재 목록 제외도 확인했다. 이 검토 자체의 새 API/VM 호출은0이며 첫 원응답 미보존 한계와 과거 FAIL·전체 gate BLOCKED는 유지한다.

보강 조회는 원 사건이 이미 현재15분 구간을 지난 뒤 같은 시각 구간의 같은 index/document를 읽었다. 새 authinfo·검색 응답의 **전체 바이트**를 private 보존했고 selected metadata SHA `4cf8a55020ade242c0846b4b2b96622fa582f5d74d6b616f8baf5d4aab535bc3`는 첫 조회와 같다. 새 검색 응답 SHA는 `edc54b1c4e343226db75e2ba87c0515d702633b2a4c85de5c9ef2d2d56ece9de`다. `corroborating-requery.json`을 따르며 원 수신 시각/ONLINE 문맥을 바꾸거나 현재 사건으로 재승격하지 않았다. 첫 조회는 응답 hash와 선택 projection만 보존됐으며 **보강 조회로 첫 원응답 바이트를 재구성했다고 주장하지 않는다**.

사전 원 state 사본·자원 여유·full guard·endpoint/neighbor/listener와 각 ≥11.1초 target SYN quiet를 확인했다. 기존 controller는 nft syntax 검사를 수행하고 독립600초 rollback을 적용 전에 arm했다. VALIDATION14의4-role source-bound HTTPS 거부 및 counter proof 이후 finalized/unarmed에서 캡처했다. 실제 capture/probe의 설정 변경·재시도·repair는0이며 본인 child만 STOP/정리했다.

ONLINE15로 복원하고 네 역할 HTTPS200/TLS0·G/S finalized/unarmed·원 frozen guard/6check와 SSH38채널·4client 정리를 확인했다. source27pin·RPC38개/76raw stream·READY/GO/1.2초 drain·PCAP/EVE는 독립 로컬 검토로 대조했다. 이 출구 proof는 새 연결 범위이며 established-session 철회 재검증을 포함하지 않는다.

첫 driver 실행은 hostname 비교 오류로 읽기 전용7회 뒤 BLOCKED됐고 mode/HEAD 변경0이었다. 원본을 보존하고 exact observed hostname mapping을 사용한 별도 r02로 진행했다. VMware 토폴로지·IP·sensor 무L3·IDS/SIEM/ATT&CK 버전은 변경하지 않았다. Snort는 이번 새 PCAP으로 재실행하지 않았다. Wazuh native Dashboard GUI·새 조사·튜닝·전체 SIEM/E2E/Release·역사 원장9 PASS/5 BLOCKED는 승격하지 않는다.
