# EV-SURI-014 — 전체 rule bundle 두 번째 실행의3사례 통과와4번째 중단

Evidence ID: EV-SURI-014  
Requirement: 전체 원문·PCAP 대조, 부분 성공과 실패를 분리하고 전체14사례 미완료 보존  
Design: ADR-013 / DESIGN-ISSUE-009 / 승인 VMware·Suricata8.0.6 유지  
Implementation Phase: Phase10–12 인증 볼륨 후보의 합성 offline 검증  
Test: full-r02 / namespace19–32 / c00–c03  
Scenario: 고정14PCAP·643프레임, 전체5rule파일·52,602개 source SID  
Timestamp: 2026-11-25 17:06:59.524004–17:14:37.180234 UTC / 2026-11-26 02:06:59–02:14:37 KST  
Component: 실제 Suricata8.0.6 / 격리된 사례별 offline child  
Expected: 14개 사례의42명령·84원문 스트림·28로드 카운터·14EVE·643프레임 검증  
Actual: 앞3사례의9명령·18원문 스트림·6로드 카운터·3EVE·14프레임 완료; c03은 READY 전 native0 중단  
Result: BLOCKED — 전체14사례 미완료  
PCAP: SYNTHETIC / 완료된4+5+5프레임만 native 읽기·전체EOF 검증  
Rule: private 후보9020001r3·9020010r3 / 운영 배포0  
Incident: 없음 / 실제 인증 실패·계정 탈취 NOT ESTABLISHED  
ATT&CK: NOT VERIFIED  
Git Commit: 새 커밋 없음

실제 업로드 gzip·master/frozen matrix/prepared의 일치와 source-pinned acceptor를 재검증했다. 별도 saved-evidence 검증기로 실제 SSH stdout/stderr bin과 helper, native6스트림/사례, 실제3명령, EVE 원문, 원 PCAP의 SHA·전체EOF·IPv4/TCP checksum을 대조했다. -T와 선택 PCAP 원문 각각의5files/52,602loaded/failed0/skipped0를 확인해 **로드 카운터6세트**를 검증했다. 이는 별도 source SID inventory와 구분한 실제 native 로드 결과다. 기존 web URI/SYN 방향 경고는 원문에 보존되며 무경고 통과를 주장하지 않는다.

|사례|프레임|9020001r3|9020010r3|다른 SID|범위 결과|
|---|---:|---:|---:|---|---|
|syn-4-below|4|0|0|9000005r1:1|PASS|
|syn-5-threshold|5|1|0|9000005r1:1,2001219r20:1|PASS|
|syn-split-source-3-2|5|0|0|9000005r1:1|PASS|

세 완료 사례의 captured bytes는 합계840이며, 다른 SID 경보는 총4건(9000005r1:3,2001219r20:1)이다. target 경보0을 전체 IDS 경보0으로 확대하지 않는다. syn-5-threshold의 target 경보는 원 PCAP frame5,2020-09-14T02:25:04.000000+0000,10.77.20.20:45004→10.77.30.20:22와 packet SHA491b398464fc930435abc798c3b7b2c8ecc43bfe3d47f714dada579067dce9ec를 정확한 한 프레임으로 결속했다. 합성2020 발생 시각을2026 실행 시각으로 바꾸지 않는다. 이 SYN packet-count 결과는 인증 실패·고유 로그인 수·성공한 연결 수의 증거가 아니다.

네 번째 c03(synack-5,unit22)는 2026-11-25T17:14:29.419633+00:00에 MemAvailable **2,128,408,576B**를 관측했다. 요구2GiB(2,147,483,648B)보다 **19,075,072B 부족**해 INITIAL_MEMORY_RESERVE로 중단했다. 같은 표본 SwapTotal0,full PSI avg10=0.00,소유 memory.current65,970,176B·peak132,284,416B를 기록했다. ready.json·go.json·native 스트림은 없고 명령 배열은 비어 있다. 실제 unit InvocationID22e82457ac2b4d338d93d07fc434f93b,ExecMainStatus2/Result exit-code/SubState failed와 native_pass_accepted=false를 유지한다. 이 실행만으로 버퍼/RSS 인과관계가 입증되지는 않는다.

완료3사례 각각8개·실패 c03의6개, 총30개의 saved probe에서 source7·support2·source ancestor·primary PID/boot·cache/socket/PID·Snort prefix/canonical·ONLINE15 상태가 동일했다. 실제 launch unit-properties의 제한·capless/private-network·RO inputs와 child kernel/mount/OOM/source 전후 관측도 대조했다. socket/PID guard의 /run ancestor mtime/ctime만 기존 계약대로 제외했다. raw cgroup.procs는 별도 수출되지 않아 actual terminal unit properties와 source-pinned 부모의 empty-cgroup gate가 근거다.

소유 unit19·20·21·22 모두 not-found/MainPID0으로 정리했고 각 최종 ONLINE15/finalized/unarmed full guard는 PASS다. 성공 transient unit의 reset-failed가 exit1과 정확한 “unit not loaded” 원문을 반환한 사실도 보존했다. stop exit0·최종 not-found/MainPID0과 결합한 경우에만 already-unloaded로 인정했으며 원 exit1을0으로 바꾸지 않았다. SSH close는 통과했고 운영 파일·서비스 변경·source 삭제·새 Lab 트래픽은0이다.

나머지10개 사례는 시작하지 않았다. 전체14개·643프레임,고정12개 전체 행동 검증·재전송2개 characterization·튜닝·E2E는 BLOCKED다. [EV-SURI-013](../EV-SURI-013/metadata.md)의 첫 메모리 중단과 [EV-SURI-011](../EV-SURI-011/metadata.md)의 전체 profile 시간 중단을 유지한다. [EV-SURI-012](../EV-SURI-012/metadata.md)의 AUTH_RULES_ONLY는 별도 범위다. 후속33–46 실행은 작은 private child heap 수명 조정을 별도 pin으로 검증하고14개 모두 다시 실행한다. 기존3사례 이력을 새 실행 성공으로 채택하지 않는다. 원장9PASS/5BLOCKED는 변경하지 않으며 inherited helper의 fresh checkout 패키징은 NOT VERIFIED다. 공개 파일에는 hash·메타데이터만 포함하며 원문·PCAP·YAML·rule·binary·비밀정보 본문을 복사하지 않는다.
