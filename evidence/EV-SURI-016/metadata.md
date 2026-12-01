# EV-SURI-016 — 전체 rule bundle의14개 합성 PCAP native 검증

Evidence ID: EV-SURI-016  
Requirement: 고정 입력·실제 원문·PCAP·보호 상태로 인수 범위 한정  
Design: ADR-013 / DESIGN-ISSUE-009 / 승인 VMware·고정 Suricata8.0.6 유지  
Implementation Phase: Phase10–12 인증 볼륨 후보의 제한 offline 검증  
Test: full-r04 / fresh namespace47–60 / frozen manifest14cases  
Scenario: SYNTHETIC14PCAP·643frames / full5rulefiles·52,602source SIDs  
Timestamp: 2026-11-25T18:07:24.015405+00:00–2026-11-25T18:41:05.544353+00:00 UTC  
Component: 실제 Suricata8.0.6 / 제한된 사례별 offline child  
Expected:42commands·84stdout/stderr·28full-load counters·14EVE·643decoded frames  
Actual: 위 원문·EOF·카운터와12개 고정 기대값 인수; 재전송2개는 관측만  
Result: PASS — native14작업과 고정12조건에 한정; 미정2행동·전체gate BLOCKED  
PCAP: SYNTHETIC / 각 원본SHA·전체EOF·IPv4/TCP checksum·frame ledger 재검증  
Rule: private9020001r3/9020010r3와 기존4파일; 운영 배포0  
Incident / ATT&CK: 실제 인증·침해 NOT ESTABLISHED / 기법 NOT VERIFIED  
Git Commit: 새 커밋 없음

최종 suite-terminal·SSH closed·14개 완료를 먼저 확인하고, 외부 prepared SHA와 source-pinned 독립 verifier03으로 실제 업로드 master/controller·원문 SSH 스트림·native -V/-T/-r·EVE·PCAP를 대조했다. 매 사례의 -T와-r은 실제5files/52,602loaded/failed0/skipped0다. 기존 rule 경고는 private 원문에 보존하며 무경고 PASS로 바꾸지 않는다.

|index|사례|decoder frames|9020001r3|9020010r3|다른 SID|조건 결과|
|---:|---|---:|---:|---:|---|---|
|0|syn-4-below|4|0|0|9000005:1:1|PASS|
|1|syn-5-threshold|5|1|0|2001219:20:1, 9000005:1:1|PASS|
|2|syn-split-source-3-2|5|0|0|9000005:1:1|PASS|
|3|synack-5|5|0|0|관측0|PASS|
|4|syn-other-port-5|5|0|0|관측0|PASS|
|5|syn-window-separated-4-1|5|0|0|2001219:20:1, 9000005:1:1|PASS|
|6|post-9-below|90|0|0|9000005:1:1|PASS|
|7|post-10-threshold|100|0|1|9000005:1:1|PASS|
|8|get-login-10|100|0|0|9000005:1:1|PASS|
|9|post-other-uri-10|100|0|0|9000005:1:1|PASS|
|10|post-window-separated-9-1|100|0|0|9000005:1:1|PASS|
|11|post-split-source-5-5|100|0|0|9000005:1:2|PASS|
|12|syn-retransmit-5-characterization|5|1|0|2001219:20:1, 9000005:1:1|BLOCKED|
|13|http-retransmit-10-characterization|19|0|0|관측0|BLOCKED|

합계 target 카운터는 {"9020001": 2, "9020010": 1}이며 다른 SID는 {"2001219:20": 3, "9000005:1": 12}다. 다른 SID를0으로 가정하거나 target0을 전체 경보0으로 해석하지 않는다. 명시된 UNKNOWN 재전송2개는 native 작업이 완료되어도 행동 PASS로 승격하지 않는다.

대상 auth 경보의 실제 EVE packet bytes·원천 시각·directional tuple은 원 PCAP의 정확한 한 프레임에 결속했다. HTTP 경보 packet이 payload0인 ACK여도 보존하며 EVE HTTP metadata와 같은 원 PCAP 흐름으로 구분한다. SYN packet 수는 단일5-tuple·SEQ의 재전송을 포함할 수 있고 고유 연결·로그인·인증 실패 수가 아니다. HTTP POST 요청 수 또한 인증 결과를 나타내지 않는다. 합성2020packet 시각을2026실행 시각으로 바꾸지 않았다.

source7/support2·source ancestor·primary PID/boot·cache/socket/PID·Snort·ONLINE15 guard는 사례당 저장된 가드 기록8개와14사례 전체에서 동일했다. 사례당 새 전체 조회는7회이며, collect.before 기록1개는 앞선 stage.after를 재사용한다(stage2·launch2·collect1·cleanup2). 실제 unit InvocationID/exit0, launch 제한·capless/private-network/RO inputs, child kernel/mount/OOM/source 전후 및 정확한 소유 unit 정리 not-found/MainPID0를 대조했다. raw cgroup.procs는 별도 수출되지 않아 actual terminal unit properties와 source-pinned 부모의 empty-cgroup gate가 근거다. reset-failed의 exact already-not-loaded exit1은 최종 not-found와 결합한 원 exit로 보존한다.

이 결과는 새 live 패킷·실제 로그인·후보 canonical 반영·운영 배포·Agent→Wazuh·native GUI·ATT&CK·튜닝·전체 SIEM/E2E/Release 인수가 아니다. 원장9개 최소PASS/5개BLOCKED는 유지한다. [SURI013](../EV-SURI-013/metadata.md)·[SURI014](../EV-SURI-014/metadata.md)·[SURI015](../EV-SURI-015/metadata.md)의 실패·부분 이력과 [HOST025](../EV-HOST-025/metadata.md)의 제한된 processor 관측은 그대로 보존하며 서로 다른 실행의 성공을 합치지 않았다. fresh checkout helper 패키징은 NOT VERIFIED다. 공개 파일에는 선택 메타데이터·hash만 포함하고 raw source·EVE·native 원문·PCAP body·비밀정보는 반출하지 않는다.

## Phase Result

Phase: 전체 rule bundle의 합성 offline native 검증. Status: PASS —14native/12fixed only.

Completed:42commands/84streams/28full-load counters/14EVE/643frames와 소유 정리·운영 보존.

Issues: UNKNOWN2·실제 인증·배포·SIEM/ANALYSIS/TUNE/E2E/Release BLOCKED.

Gate: 본 증거의 좁은 offline 범위만 PASS. 정식 runtime 원장·전체 gate 승격 없음.

Next Phase: 최신 사본·설정검사·원복·제한 변경 검토와 별도 실제 EVE/Wazuh 사건 검증.
