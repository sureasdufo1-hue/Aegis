# EV-SURI-015 — 전체 rule bundle 세 번째 실행의1사례 통과와 메모리 중단

Evidence ID: EV-SURI-015  
Requirement: 실제 원문·PCAP 재대조, heap 관측과 자원 admission 분리, 실패 이력 보존  
Design: ADR-013 / DESIGN-ISSUE-009 / 승인 VMware·고정 Suricata8.0.6 유지  
Implementation Phase: Phase10–12 인증 볼륨 후보의 합성 offline 검증  
Test: full-r03 / namespace33–46 / c00–c01  
Scenario: 같은 고정14PCAP·643프레임 / 전체5rule파일·52,602규칙  
Timestamp: 2026-11-25 17:29:48.817768–17:32:47.205377 UTC / 2026-11-26 02:29:48–02:32:47 KST  
Component: 실제 Suricata8.0.6 / 격리된 사례별 offline child  
Expected: 14개 사례의42명령·84스트림·28로드 카운터·14EVE·643프레임  
Actual: c00의3명령·6스트림·2로드 카운터·1EVE·4프레임 완료; c01 READY 전 INITIAL_MEMORY_RESERVE·native0  
Result: BLOCKED — 전체14사례 미완료  
PCAP: SYNTHETIC / 완료된 syn-4-below4프레임만 native 읽기·EOF 확인  
Rule: private 후보9020001r3·9020010r3 / 운영 배포0  
Incident: 없음 / 실제 인증 실패·계정 탈취 NOT ESTABLISHED  
ATT&CK: NOT VERIFIED  
Git Commit: 새 커밋 없음

actual 업로드 gzip과 frozen master/prepared/matrix를 결속하고 source-pinned verifier02로 완료 c00의 원문 SSH 스트림·native -V/-T/-r·실제 EVE·원 PCAP을 재대조했다. 3명령 모두 exit0·소유 child reap,8.0.6 RELEASE,-T와-r 각각5files/52,602loaded/failed0/skipped0,원 PCAP SHA·전체EOF·IPv4/TCP checksum·4프레임/240captured bytes와 EVE decoder4를 확인했다. auth target9020001/9020010은 각0이며 **다른 SID9000005r1 경보1건**이 있다. 전체 IDS 경보0으로 쓰지 않는다. 기존 rule 경고도 원문에 보존한다. 이는 선택한 합성 negative 한 사례의 범위 PASS다.

작은 child 변경은 source 입력을 해제한 뒤 자기 프로세스에서 gc.collect와 process-local GNU malloc_trim(0)을 한 번 호출하고 기존 초기 표본·READY로 진행하는 것이다. 실제 child 관측에서 c00 RSS78,188,544→30,765,056B,c01 RSS76,931,072→29,507,584B로 각각 **47,423,488B 감소**했고 같은PID·반환1을 확인했다. 자기 heap 관측·해제 외에 다른 프로세스·서비스·시스템 캐시 조작은0이며2GiB·swap0·PSI·기존 한도를 유지했다. 이 RSS 감소를 시스템 전체 가용 메모리 보장이나 admission 성공으로 표현하지 않는다.

두 번째 c01(syn-5-threshold,unit34)은 2026-11-25T17:32:39.843609+00:00에 MemAvailable **2,139,557,888B**를 관측했다.2GiB(2,147,483,648B)보다 **7,925,760B 부족**해 INITIAL_MEMORY_RESERVE로 중단했다. 같은 표본 SwapTotal0,full PSI avg10=0.00,소유 memory.current18,923,520B·peak132,661,248B를 보존했다. ready.json·go.json·native 스트림이 없고 명령 배열이 비어 있다. unit InvocationID46a0f390f6e8409fb3cf20e404508c11,ExecMainStatus2/Result exit-code/SubState failed와 native_pass_accepted=false를 유지한다. heap 해제가 관측됐어도 자원 gate는 통과하지 않았다. 이 사례를 미탐지 FAIL 또는 경보0으로 판정하지 않는다.

완료 c00의8개·실패 c01의6개,총14개 saved probe에서 primary PID/boot·source7·support2·source ancestor·전체 cache/socket/PID·Snort prefix/canonical·ONLINE15 guard가 동일했다. 완료 c00의 actual launch 제한·capless/private-network·RO inputs와 child kernel/mount/OOM/source 전후를 대조했다. socket/PID guard의 /run ancestor mtime/ctime만 기존 계약대로 제외했다. raw cgroup.procs는 별도 수출되지 않아 actual terminal unit properties와 source-pinned 부모의 empty-cgroup gate가 근거다. unit33·34 정리 후 not-found/MainPID0,각 최종 ONLINE15/finalized/unarmed full guard와 SSH close는 PASS다. 성공 transient unit의 reset-failed exit1도 정확한 already-not-loaded 원문·최종 not-found에 결합해 원 exit를 보존했다.

나머지12사례는 시작하지 않았다. 전체14개·643프레임,고정12개 전체 조건·재전송2개 characterization·튜닝·E2E·운영 배포는 BLOCKED다. [EV-SURI-013](../EV-SURI-013/metadata.md)의 첫 자원 중단과 [EV-SURI-014](../EV-SURI-014/metadata.md)의 앞3사례 통과·c03 중단은 각각 유지한다. 서로 다른 실행 문맥의 성공 사례를 합쳐 새14개 성공으로 만들지 않는다. 이 증거는 추가 retry·기준 완화·실패 건너뛰기를 나타내지 않는다. 원장9PASS/5BLOCKED는 유지하며 inherited helper의 fresh checkout 패키징은 NOT VERIFIED다. 공개 파일에는 hash·메타데이터만 포함하고 원문·PCAP·YAML·rule·binary·비밀정보 본문은 private에 보존한다.
