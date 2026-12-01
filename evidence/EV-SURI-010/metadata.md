# EV-SURI-010 — 인증 볼륨 후보 native 검증 전 자원 게이트 중단 01·02

Evidence ID: EV-SURI-010  
Requirement: 합성·실측 구분, native 실행 전 자원 조건, 실패 이력과 원상태 보존  
Design: ADR-013 / DESIGN-ISSUE-009 / AUTH_CANDIDATE_NATIVE_VALIDATION_2026-11-26  
Implementation Phase: Phase10–12 인증 볼륨 후보의 제한된 오프라인 검증 준비  
Test: 20261126-auth-suri-01·02 / 각 private run의 native-execution-01  
Scenario: 무해 합성 PCAP 14개를 준비했으나 GO 전에 중단; 실제 인증·패킷 송신 없음  
Timestamp: 01 = 2026-11-25 16:11:20.244507–16:12:41.565765 UTC; 02 = 16:16:46.247293–16:18:04.337390 UTC / KST는 각각 다음 날 01:11–01:12·01:16–01:18  
Component: Suricata 8.0.6 대상 private 후보·격리 Python child·부모 자원 게이트  
Expected: 자원·격리·source 검증 후 단일 GO, native 버전·설정 검사 후 PCAP 읽기  
Actual: child READY 이후 부모 RESOURCE_ADMISSION 중단, GO 없음, IDS native 명령 0개; child READY_GO_DEADLINE / exit2  
Result: BLOCKED — native 탐지·rule-load·튜닝은 실행되지 않음  
PCAP: SYNTHETIC 14개 / 70,691B / 643프레임; 기대값 고정 12개와 재전송 UNKNOWN 2개  
Rule: private 후보 9020001r3 / 9020010r3; 운영 배포 없음  
Incident: 없음 — 인증 실패·계정 탈취를 검증한 시험 아님  
ATT&CK: NOT VERIFIED; SYN/POST 볼륨을 인증 결과 또는 T1110/T1078 확정으로 승격하지 않음  
Git Commit: 이번 작업의 커밋 없음; 관측 HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

부모의 즉시 GO 전 자원 조건은 `MemAvailable >= 2,147,483,648B`, `SwapTotal == 0`, guest 디스크 여유 `>= 1,082,130,432B`다. 실제 반환된 실패 사유는 `RESOURCE_ADMISSION`이다. 부모는 그 실패 시점의 정확한 자원 표본을 보고서에 남기지 않았으므로 **실패한 개별 조건과 정확한 bad MemAvailable 값은 NOT VERIFIED**다. 앞선 child 초기 관측은 `MemAvailable=2,160,992,256B`, owned memory `131,039,232B`, swap0이며 초기 조건을 통과했다. 이 앞선 값을 부모 실패 시점 값으로 바꾸지 않는다.

child는 READY를 게시했지만 GO를 받지 못해 2026-11-25 16:12:35.382054 UTC에 `READY_GO_DEADLINE`으로 종료했다. 수집된 `commands`는 빈 배열이고 `go.json`과 native stdout/stderr는 없다. `native-job.claim`은 Python child의 단일 실행 소유권 파일이며 Suricata 엔진 실행 증거가 아니다. transient unit 실행과 제어·조회 작업은 있었으며, `suricata -V`, `-T`, `-r` 실행은 없었다.

5개 rule file / 52,602개 SID와 inventory SHA `48e48fae61093429bf0e95fb14625974ce7328a0d2d8b3e388e00f0629146dbe`는 복사된 private 입력을 읽은 **정적 inventory**다. native 로드 수·버전 명령·설정 검사·14개 탐지 결과의 PASS가 아니다. SYN·HTTP 재전송 2개는 계속 UNKNOWN/BLOCKED다. 다른 SID 전체가 0이라고 주장하지 않는다.

terminal 수집은 `MainPID=0`, `ExecMainStatus=2`, `Result=exit-code`, `SubState=failed`를 보존했다. 독립 acceptance는 `native_pass_accepted=false`다. 정확한 소유 unit 정리 후 `LoadState=not-found`, `MainPID=0`이며, 부모의 전후 source/cache/socket/PID/support guard와 최종 ONLINE generation15/finalized/unarmed full guard는 PASS였다. SSH close 오류는 없었다. 운영 설정·서비스·VM·망·고정 버전·방화벽은 변경하지 않았고 source 삭제는 0건이다.

원본 private 실행·전송·stage·launch·terminal 수집·cleanup·최종 guard는 변경하지 않고 보존한다. 실제 사용된 부모 SHA `d51dde93bc6a9f1f369bd817186abd054ffbc296595d7dddd5af58df6b135ce9`는 보존된 SFTP payload의 controller와 bundle 양쪽에서 확인했다. 초기 준비 목록의 오래된 부모 핀을 실제 실행 핀으로 대신 쓰지 않았다. 공개 파일에는 메타데이터·해시만 두며 YAML/rule/binary/원본 로그·인증정보 본문은 복사하지 않는다.

01 뒤의 r02 보완은 READY 전에 불필요한 입력 바이트 객체의 수명을 끝내고 PCAP을 안정적으로 재읽는 작은 변경이다. 두 번째 실제 결과와 초기 메모리 관측은 다음 문단에 별도로 기록한다. reserve 개선의 인과·해결 성공은 **NOT VERIFIED**이며 01 실패를 성공으로 덮어쓰지 않는다. inherited runtime helper의 새 checkout 독립 실행·패키징도 **NOT VERIFIED**다.

두 번째 실제 시도 `20261126-auth-suri-02`도 2026-11-25 16:16:46.247293–16:18:04.337390 UTC에 동일한 부모 `RESOURCE_ADMISSION`으로 BLOCKED였다. child는 16:16:58.630785 UTC에 READY 전 `MemAvailable=2,179,010,560B`, owned memory `64,864,256B`를 관측했지만 GO를 받지 못해 16:17:58.761573 UTC에 READY_GO_DEADLINE / exit2로 종료했다. native 명령은 다시 0개이며 01과 동일한 다섯 artifact만 수집했다. 정확한 실패 시점의 부모 표본·실패한 개별 조건은 두 번째 시도에서도 NOT VERIFIED다. 소유 unit은 정리 후 not-found/MainPID0, 최종 ONLINE15 full guard와 SSH close는 PASS다.

두 번째 child의 초기 owned memory는 첫 번째 `131,039,232B`보다 낮게 관측됐다. 부모 stage-after MemAvailable은 01의 `2,165,649,408B`, 02의 `2,208,559,104B`였다. 관측 시각과 실행 문맥이 서로 다르므로 시스템 reserve의 차이를 해당 수정만의 인과 효과로 단정하지 않는다. **02도 GO 전 중단되어 reserve 해결·native 검증 성공은 아니다.** 실제 전송에서 확인한 02 부모 SHA는 `46bc1b5fdb5494f497c3984f80bae9fe4105bd80b9aba414f02f0814f98e62d6`, child SHA는 `3c8106f044222a9b384f08e068d40a386af132c8d4025d943066ef1485877a19`다. source 7개·support 2개·후보·corpus 해시는 두 시도에서 동일했다. 01 이력은 별도로 그대로 남기고 두 번째 관측을 추가했다.

이 증거는 기존 원장 **9 PASS / 5 BLOCKED**를 변경하지 않는다. GATE-TUNE-01, 전체 분석·E2E·Portfolio·Release 인수는 계속 별도이며 프로젝트는 IMPLEMENTATION IN PROGRESS다.
