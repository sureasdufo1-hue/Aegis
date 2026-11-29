# EV-TUNE-003 — C2 문자열 방향의 두 엔진 교정

Evidence ID: EV-TUNE-003  
Requirement: 근거 있는 방향 판정·정상/표식 대조·동일 PCAP 비교·고정 버전·복구 사본  
Design: 승인 VMware/passive Suricata·보조 offline Snort; DESIGN-ISSUE-016의 규칙 구현 수정  
Implementation Phase: 두 SID r2→r3, 실제 두 엔진 offline 대조, Snort 운영 기본 rule 한 파일 반영  
Test: 44 passed/별도9 subtests passed·auth source 영향4 passed; native baseline12·후보12·canonical6 명령 exit0. 초기 준비 FAIL2개 PCAP0 보존  
Scenario: SYNTHETIC 정상/문자열 × Victim/Attacker 연결 시작 방향4개, 실제 shell/송신0  
Timestamp: 2026-11-29 UTC06:31:35–06:37:57의 처리·배포·사후 조회. PCAP2020시각은 fixture 값  
Component: Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·SID9030010/9100030  
Expected: 내부 initiator의 외부 고포트 문자열1·정상 및 반대 역할0  
Actual: 두 엔진 r2는 outbound 표식0/inbound 표식1, r3은1/0. 정상 둘은0 유지. Snort canonical r3도0/1/0/0, 모든 입력10records 처리  
Result: **PASS — 고정4합성 입력의 방향 교정·Snort canonical 한 파일만**  
PCAP: 각853B·10records·SHA는 [입력 목록](inputs.json); provenance SYNTHETIC  
Rule: Suricata9030010/r3·Snort9100030/r3. 다른 active row6/13개 동일. 원 r2/초기 FAIL 보존  
Incident / ATT&CK: literal만 관측, 실제 C2/실행/침해·기법 수행 NOT VERIFIED. 운영 조치0  
Git Commit: 이 기록을 포함한 실제 전달 commit/SHA는 Git 이력 참조

[실행 기록](../../docs/04-deployment/C2_DIRECTION_EXECUTION_2026-11-29.md)·[before/after](summary.json)·[native 선택 metadata](native-selected.json)·[source 해시](source-hashes.json)·[private 영수증 해시](private-artifact-manifest.json)를 참조한다. 선택 metadata는 실제 명령·PID·종료코드·출력 hash·SID/rev·packet 수를 포함하며 민감 원문을 복제하지 않는다.

Snort canonical 현재3837B/SHA `1002abc7449571775d5c9281dec79c8741720c142c0cdbd70953a5cc74e7d076`, root:root0644다. 원3828B/SHA `5de51d0b79f1c8ff9cada2bff4cd3a91d01ce8c663c496473c482d7622ce683b`와 source/defaults·권한 사본을 보존했다. 복구 파일/디렉터리 fsync 후 교체·canonical `-T`·동일4개 무rule-override readback을 확인했다. 실제 rollback은 미실행이다.

해당 Suricata custom 파일은 live 배포하지 않았다. 이번 경보를 실제 Agent/Indexer/대시보드 경보나 C2 침해로 표시하지 않는다. 사전/사후 frozen guard6개 PASS·ONLINE23·STATE·PID1605 identity·기존11보호파일/24행 journal·보고서는 그대로다. SSH close error0, 서비스/VM/NFT/모델 변경0이다. 공식 **10 PASS / 4 BLOCKED**와 이전 FAIL을 유지한다.
