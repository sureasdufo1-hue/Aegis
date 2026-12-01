# EV-SURI-013 — 전체14사례 첫 실행의 READY 전 메모리 중단

Evidence ID: EV-SURI-013  
Requirement: 실제 원문으로 확인한 범위만 PASS, 실패 이력과 보호 상태 보존  
Design: ADR-013 / DESIGN-ISSUE-009 / 승인된 VMware·Suricata8.0.6 유지  
Implementation Phase: Phase10–12 인증 볼륨 후보의 전체 rule bundle 오프라인 검증  
Test: full bundle 첫 시도 / c00 / soc-auth-suri-20261126-05.service  
Scenario: 고정 합성14PCAP·643프레임 중 첫 syn-4-below 사례  
Timestamp: 2026-11-25 16:59:20.817182–16:59:41.146753 UTC / 2026-11-26 01:59:20–01:59:41 KST  
Component: VMware Sensor의 제한된 offline child / 운영 IDS 변경 없음  
Expected: 사례별 -V·-T·선택 PCAP, 총42명령·84스트림·14사례 완료  
Actual: 첫 child INITIAL_MEMORY_RESERVE에서 READY 전에 종료; GO·native 명령0  
Result: BLOCKED — 전체14사례 미완료  
PCAP: SYNTHETIC / native 읽기0; 원래 입력은 보존  
Rule: private 후보9020001r3·9020010r3 / 운영 배포0  
Incident: 없음 / 실제 인증 실패·계정 탈취 NOT ESTABLISHED  
ATT&CK: NOT VERIFIED  
Git Commit: 새 커밋 없음

실제 보존된 result.json의 byte/hash와 부모 수집 결과를 대조했다. child는 2026-11-25T16:59:35.374309+00:00에 **MemAvailable2,133,594,112B**를 관측했다. 요구2GiB(2,147,483,648B)보다 **13,889,536B 부족**해 INITIAL_MEMORY_RESERVE로 중단됐다. 같은 표본의 SwapTotal0, full PSI avg10=0.00, 소유 cgroup memory.current65,933,312B·memory.peak132,247,552B를 보존했다. 이는 실제 가용 메모리 조건 실패의 증거다. 부모의 입력 버퍼 생존 기간이 원인이라는 가설이나 RSS 인과관계는 측정되지 않아 NOT VERIFIED다.

READY.json·GO.json과 native stdout/stderr는 생성되지 않았다. 명령 배열은 빈 배열이며 native 실행0이다. version8.0.6·전체5파일/52,602개는 이 시도의 native 측정 결과가 아니다. 5/52,602는 정적 source inventory이며 엔진 로드 PASS로 승격하지 않는다. 첫 사례도 native 완료되지 않았고 나머지13개는 시작하지 않았다. 고정12개 탐지 기대값·재전송2개 characterization·전체14사례는 BLOCKED다.

실제 업로드된 master-transfer gzip을 해제해 controller SHA4810f5f2…·child SHA3dd8ae40…와 master-template-02의 일치를 확인했다. frozen matrix02·prepared02·원 corpus manifest 핀을 기록했다. 실행 후 source를 바꿔 최초 실행의 핀으로 채택하지 않는다. 실제 terminal unit의 InvocationID196a7ce9a8df4e63ac5c676d30ecd3e4, ExecMainStatus2/Result exit-code/SubState failed와 native_pass_accepted=false를 유지한다.

stage before/after·collect before/after·cleanup before/after의6개 실제 관측에서 primary PID·boot·source7·support2·source ancestor·cache/socket/PID·Snort prefix/canonical·ONLINE15/finalized/unarmed를 대조해 동일함을 확인했다. socket/PID guard의 /run ancestor mtime/ctime만 기존 부모 계약대로 비교에서 제외했다. raw cgroup.procs는 별도 수집되지 않았고 terminal ControlGroup 빈 값과 source-pinned 부모의 terminal gate가 근거다. 정확한 소유 unit 정리는 not-found/MainPID0, 최종 ONLINE15 full guard의6개 조건과 SSH close는 PASS다. 운영 설정·source 삭제·새 Lab 트래픽은0이다.

후속 namespace19–32의 새 실행은 별도 이력으로 검증한다. 이05 실행을 재사용하거나 성공 이력으로 덮어쓰지 않는다. [EV-SURI-010](../EV-SURI-010/metadata.md)의 이전 자원 중단2회, [EV-SURI-011](../EV-SURI-011/metadata.md)의 전체 profile 시간 상한 중단, [EV-SURI-012](../EV-SURI-012/metadata.md)의 AUTH_RULES_ONLY 범위 결과를 유지한다. 전체ET interaction·실제 인증·ATT&CK·튜닝·E2E·Release는 이 증거로 PASS가 되지 않는다. 원장9PASS/5BLOCKED는 변경하지 않는다. inherited helper의 fresh checkout 패키징은 NOT VERIFIED다. 공개 파일은 hash·상태·카운터만 포함하며 원문 로그·PCAP·YAML·rule·binary·인증정보 본문은 private에 보존한다.
