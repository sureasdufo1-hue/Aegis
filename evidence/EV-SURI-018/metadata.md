# EV-SURI-018 — C2 custom source·YAML 운영 반영과 단회 재로드

Evidence ID: EV-SURI-018  
Requirement: 승인 Primary IDS의 검토 source 반영·구성 검사·복구 사본·동일 primary 관측  
Design: ADR-013·AGENTS §12/17/25/27, 기존 passive AF_PACKET·고정 버전  
Implementation Phase: Phase10의 한정 운영 배포  
Test: 전체6파일 native -T exit0·단회 pidfd SIGUSR2·동일 primary/socket·원래6조건 guard  
Scenario: C2-LIVE-DEPLOYMENT-20261129-01; 새 트래픽·shell 실행 없음  
Timestamp: 구성07:04:21.591716Z–07:05:27.328462Z, 적용07:08:27.934092Z–07:09:40.588171Z, 후행 guard07:09:52.920437Z–07:09:53.351393Z (2026-11-29 UTC)  
Component: Suricata8.0.6·기존 PID1605·AF_PACKET_DEV/workers/ens38  
Expected: 사본/핀·전체 구성 검사 후 C2 source1개와 YAML 한 항목만 반영하고 동일 primary 재로드  
Actual: 2649B C2·11458→11502B YAML, 단회 신호,52602→52609/failed0/skipped0·6guard·SSH6개 exit0/close_errors=[]  
Result: **PASS — source/YAML 배포·동일 primary 재로드만**  
PCAP: 이번 배포의 새 PCAP 없음. 앞선 네 방향 fixture는 SYNTHETIC으로 별도 보존  
Rule: Suricata9030010 rev3 포함 custom C2 파일; 실제 대상 SID 양성은 NOT VERIFIED  
Incident / ATT&CK: 새 실제 실행/침해·기법 매핑·원천 승인·조치 승인 없음  
Git Commit: 이 증거를 포함한 전달 commit은 Git 이력 참조

[실행 기록](../../docs/04-deployment/C2_LIVE_DEPLOYMENT_EXECUTION_2026-11-29.md)·[공개 선택 metadata](native-selected.json)·[private 원본 SHA index](source-index.json)를 따른다. 전체 YAML/STATE·raw stdout/log·encoded helper snapshot은 공개하지 않는다. native-selected는 원 transport의 allowlist 재직렬화이며 전체 원본 bytes가 아니다.

apply02의 사전 입력 경로 대조 BLOCKED는 C2 생성·YAML 교체·신호0으로 보존했다. 실제 config01은 PASS이며 prepare 실패를 만들지 않는다. 별도 apply03만 효과가 있었다. SQL http_uri·9000005 및 cache overwrite 경고, 모든 이전 FAIL을 유지한다. rollback은 미실행이다.

현재 C2 대상 양성·동일 EVE→Wazuh·전체 catalogue/E2E/Release는 NOT VERIFIED다. 실제 배포를 탐지 성공으로 승격하거나 앞선 합성 PCAP를 실전송으로 바꾸지 않는다. 정식 원장10 PASS/4 BLOCKED·SHA a719ee5b…는 그대로다. 코드/원장/stage 수정은 이 문서화 범위에 없다.
