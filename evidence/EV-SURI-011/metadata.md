# EV-SURI-011 — 전체 rule profile의 native 설정 통과와 PCAP 시간 상한 중단

Evidence ID: EV-SURI-011  
Requirement: 실제 native 출력으로 검증한 범위만 PASS, 실패·부분 실행 이력 보존  
Design: ADR-013 / DESIGN-ISSUE-009 / AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26  
Implementation Phase: Phase10–12 인증 볼륨 후보의 제한 오프라인 검증  
Test: 20261126-auth-suri-03  
Scenario: 합성14PCAP / 643프레임 / 전체5rule파일·후보 auth2개를 사용하는 private 파생 YAML  
Timestamp: 2026-11-25 16:24:02.836537–16:27:13.482844 UTC / 2026-11-26 01:24:02–01:27:13 KST  
Component: 실제 Suricata8.0.6 / VMware passive Sensor의 격리 offline child  
Expected: -V·-T 후14개 read, 기대값 고정12개·재전송 UNKNOWN2개 구분  
Actual: -V·-T·pcap-00은 각각 exit0, pcap-01은170초 job wall deadline에서 소유 종료·최종 -9; 나머지12개 미실행  
Result: BLOCKED — 전체14개 PCAP·탐지·튜닝 미완료  
PCAP: SYNTHETIC; pcap-00의4프레임 읽기만 완료; 실제 공격·인증 요청0  
Rule: private 후보9020001r3·9020010r3; 운영 파일·서비스 변경0  
Incident: 없음 / 인증 실패·계정 탈취 NOT ESTABLISHED  
ATT&CK: NOT VERIFIED  
Git Commit: 새 커밋 없음

실제 보존 stdout/stderr를 base64 해제해 byte/hash를 대조했다. 버전 원문은 Suricata8.0.6 RELEASE다. -T는59.057939초·exit0이며 성공 문구와 **5 rule files / 52,602 rules loaded / failed0 / skipped0**를 확인했다. pcap-00·중단된 pcap-01의 원문에도 같은 로드 카운터가 있다. `52,607 signatures processed`는 별도 native 카운터이며 source SID52,602개와 혼동하지 않는다. 이 PASS는 candidate를 포함한 전체5파일의 private 파생 offline 설정 검사 범위이며 운영 설치·전체 탐지 성공이 아니다.

기존 web SID9010001의 http_uri 중복 instance 경고와 기존 SYN SID9000005의 toclient 방향 비활성화 경고가 원문에 존재한다. 경고가 없었다고 주장하지 않으며 원문은 private runtime에 보존한다. -T에서 rule 실패·건너뜀은0이었다.

pcap-00(syn-4-below)은51.990837초 후 exit0·EOF를 확인했다. native 원문 `read1file/4packets/240bytes`, 원 PCAP 전체 EOF/4개 record의 captured bytes240, EVE 최종 decoder4를 독립 대조했다. target9020001/9020010은각0이지만 **다른 SID9000005r1 경보1건**이 있다. 따라서 전체 경보0이라고 쓰지 않는다. 해당 negative4패킷 읽기의 완료만 확인했으며 인증 볼륨 후보의 positive 탐지는 NOT VERIFIED다.

pcap-01(syn-5-threshold)은47.361473초 실행 후 JOB_WALL_DEADLINE으로 소유 프로세스 정리, 최종exit-9였다. 원문에는 rule-load 카운터까지만 있고 PCAP EOF·완전 packet count 증거가 없다. 그 EVE가0바이트라고 경보·패킷0 또는 미탐지 FAIL로 단정하지 않는다. 나머지12개는 시작하지 않았다. 전체14개/643프레임, 고정12개 positive/negative 검증과 재전송2개 characterization은 모두 BLOCKED다.

terminal unit은 ExecMainStatus2/Result exit-code/SubState failed를 유지했고 독립 인수는 native_pass_accepted=false였다. privileged 부모 before/after에서 production identity·source7·support2·source ancestor·전체 cache/socket/PID guard·Snort prefix/canonical·ONLINE15 상태를 대조해 동일함을 확인했다. 중단된 child의 전체 후처리가 끝났다고 주장하지 않는다. 정확한 소유 unit 정리 후 not-found/MainPID0, 최종 ONLINE15/finalized/unarmed full guard와 SSH close는 PASS였다. 운영 source 삭제·설정 변경·새 Lab 트래픽은0이다.

후속 AUTH_RULES_ONLY는 candidate 한 파일·두 규칙의 predicate를 따로 시험하는 좁은 profile이다. 그 결과는 전체ET interaction·전체5파일14case 검증을 대체하지 않는다. 본03 실패와 EV-SURI-010의01·02 실패는 보존한다. 원장9PASS/5BLOCKED·전체 분석/튜닝/E2E/Release는 변경하지 않는다. inherited helper의 fresh checkout 패키징·독립 실행은 NOT VERIFIED다. 공개 파일에는 원문 로그·PCAP·YAML·rule·binary·인증정보 본문을 복사하지 않는다.
