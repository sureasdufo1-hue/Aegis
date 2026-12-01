# EV-SURI-012 — AUTH_RULES_ONLY 합성 경계12사례의 native 인수

Evidence ID: EV-SURI-012  
Requirement: SYN 패킷·HTTP 요청 볼륨의 조건을 인증 결과와 분리하고 고정 기대값만 실제 원문으로 인수  
Design: ADR-013 / DESIGN-ISSUE-009 / AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26  
Implementation Phase: Phase10–12 제한 오프라인 후보 시험  
Test: 20261126-auth-suri-04 / AUTH_RULES_ONLY  
Scenario: SYNTHETIC14PCAP·643프레임, 기대값 고정12개·재전송 UNKNOWN2개  
Timestamp: 2026-11-25 16:33:37.522106–16:33:57.859966 UTC / 2026-11-26 01:33:37–01:33:57 KST  
Component: 실제 Suricata8.0.6 / candidate1파일·2규칙 / private 파생 offline YAML  
Expected: SYN4/5·출발지·flags·port·시간창, POST9/10·method·URI·출발지·시간창의 고정12개 기대값  
Actual: 16명령 exit0 / 실제32stdout·stderr / 15회1file·2loaded·failed0·skipped0 / 14EVE 최종decoder합643  
Result: PASS — AUTH_RULES_ONLY의 고정12사례에 한정; UNKNOWN2·전체ET interaction·전체 gate는 BLOCKED  
PCAP: 합성70,691B, 파일SHA·전체EOF·643프레임 IP/TCP checksum과 frame 원장 대조  
Rule: 1:9020001:3 / 1:9020010:3, 후보SHA4d98f57c88609aa1581225212e858b78786ce9b85fe4ecd5aa276b3a3b588469  
Incident: 없음; 실제 인증 요청·공격·운영 배포0  
ATT&CK: NOT VERIFIED  
Git Commit: 새 커밋 없음

독립 검토는 producer의 PASS만 읽지 않았다. 수집된99개 artifact의517,811B를 hash/byte 대조하고, 32개 native 원문에서8.0.6·설정 성공·각1파일/2규칙 로드/실패0/건너뜀0과14개 PCAP EOF/packet·byte 카운터를 읽었다. 14EVE의 실제 target SID/rev와 다른 SID를 다시 세었고, 최종 decoder packet 합은643이었다. native 실행 경고 line은0이었다. 이 profile에서 다른 SID 경보는 관측0이지만 관리 ET profile의 전체 경보0을 뜻하지 않는다.

고정12사례는 기대값과 일치했다. SYN5개에서9020001r3 한 건, POST /login10개에서9020010r3 한 건이며 나머지 고정 경계10개는 두 target SID가각0이었다. 정상적인 구조·체크섬·완결 HTTP flow를 가진 합성 입력의 rule predicate 시험이며 비밀번호 추측·인증 실패·계정 탈취의 증거가 아니다.

재전송은 결과를 관측해도 기대값을 사후 변경하지 않았다. 단일5-tuple·SEQ의 SYN패킷5개에서9020001 한 건을 관측했다. 이는 handshake나 established connection을 증명하지 않으며 JSON의 tuple 수는 주소·포트 조합의 cardinality만 뜻한다. HTTP 같은 SEQ 요청 바이트10회는 원 TCP flow/HTTP transaction1개이며 native HTTP event1개·9020010 경보0을 관측했다. 두 사례 모두 expected=null/UNKNOWN, 결과 BLOCKED를 유지한다. 이를 로그인·인증 시도 수로 해석하지 않는다.

세 target alert는 각각 원 PCAP의 정확한 `(timestamp, full packet SHA, tuple)`와 결속했다. POST 임계 alert는 원 record97의 TCP ACK/payload0에 붙었다. POST /login 요청은 같은 flow의 record94이고 EVE HTTP metadata도 POST /login이므로, alert.packet 안에 요청 본문이 있어야 한다고 강제하지 않았다. 2020년 합성 packet/event 시각을2026년 native 실행 시각으로 바꾸지 않는다. 원 packet·EVE·요청 본문은 공개 파일에 복사하지 않는다.

이 프로필은 candidate 한 파일만 로드한다. 원source7개는 REFERENCE_SNAPSHOT_NOT_EFFECTIVE_INPUT이며 전체ET 상호작용을 검증하지 않는다. [EV-SURI-011](../EV-SURI-011/metadata.md)의 전체5파일·52,602규칙 private -T PASS는 별도 범위이고 그03시도는 wall deadline으로 전체 BLOCKED였다. [EV-SURI-010](../EV-SURI-010/metadata.md)의01·02 자원 게이트 중단도 그대로 보존한다. 좁은 이번 결과로 과거 실패나 전체5파일14사례를 PASS로 덮어쓰지 않는다.

child 입력·읽을 수 있는 installed source 전후 및 privileged 부모 source7/support2/source ancestor/cache/socket/PID·Snort prefix/canonical·ONLINE15 guard가 기록 시점 간 동일했다. unit은 ExecMainStatus0/Result success/SubState exited, 소유 unit 정리 후 not-found/MainPID0이었다. 최종 ONLINE15/finalized/unarmed full guard와 SSH close도 PASS다. 운영 파일·정책·서비스·VM·버전 변경·source 삭제는0이다.

원장9PASS/5BLOCKED는 변경하지 않는다. 전체 분석·실제 인증 outcome·ET interaction·운영 배포·tuning/re-test/E2E/Release와 fresh checkout helper 패키징은 별도이며, 후자는 NOT VERIFIED다. 프로젝트는 IMPLEMENTATION IN PROGRESS다.
