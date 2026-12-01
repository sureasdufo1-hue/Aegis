# Master gate 상태 — 2026-11-25 최소조건 정식 원장

> **후행 현황:** [2026-11-29 현재 상태](MASTER_GATE_STATUS_2026-11-29.md)는 동일4문서의 native GUI 실측을 반영해10 PASS/4 BLOCKED다. 아래9/5와 당시 차단 사유는 이력으로 보존한다.

**IMPLEMENTATION IN PROGRESS / 전체 Release BLOCKED.** [정식 원장](../../evidence/runtime-gates.json)에 기존 실측으로 입증한9개 최소조건을 등록했다. [등록·평가 기록](MASTER_GATE_REVIEW_2026-11-25.json)의 결과는 **9 PASS / 0 FAIL / 5 BLOCKED**다. 각 PASS는 아래 수락 범위에 한정하며 전체 요구사항·성능·catalogue·AI·최종 release 인수가 아니다. 원래 관측 시각과 원장 발행 시각은 각 JSON에서 구분한다.

**후속 실측 — 원장 승격 없음:** [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)는 새 Suricata PID25207/52,601룰·실제 HEAD2회/4PCAP·정상 대상SID0/SQL표식1·같은 Manager 사건과 두API의 문서1건·ONLINE13/정리를 확인했다. 원 EVE와 Manager full_log의 숫자 표현이 달라 UTF-8 일치 기준은 **FAIL**이고 [event.original 실제 인수](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)는 BLOCKED다. 아래9개 PASS는 등록 당시 원본·설정·시각의 한정 결과다. 새 PID에서 옛 canary/전체 catalogue를 재현했다고 주장하지 않으며 같은 사건 필드 진단·API 일치로 전체SIEM/E2E·원문보존을 승격하지 않는다. 정식 JSON 원장·등록 평가와 기존 sealed 증거는 변경하지 않았다.

**추가 한정 검증 — 원장 변경 없음:** [REPO018](../../evidence/EV-REPO-018/metadata.md)은 Snort ID·선택 소비자232개 로컬 회귀, [SNORT007](../../evidence/EV-SNORT-007/metadata.md)은 같은 실제 웹 Sensor2원본의 기존 r3 0/0 FAIL 보존과 raw=false URI r4 정상0/SQL1 PASS를 기록한다. 75B 헤더 부분·같은 TCP 흐름/시각을 대조했으며 pkt_num을 원본 프레임 ordinal로 보지 않는다. 일반 설정·나머지 사례·새 SIEM/GUI·전체 엔진 동등성의 인수가 아니며 아래 원장9/5는 그대로다.

**일반 Snort·웹 후속 — 정식 원장 변경 없음:** [SNORT008](../../evidence/EV-SNORT-008/metadata.md)의 일반 구성 `-T`와 실제2/합성25의27flow·278record·선택11경보 및 오탐1→0은 한정 PASS다. native659개는12text+647builtin이며 기존 구성/규칙 실패·CSV 보호 중단을 보존했다. 같은 bytes를 저장소에 반영했으나 private 규칙 경로 override 시험과 운영 기본 경로 설치는 구분한다. 다른 프로토콜·전체 catalogue/SIEM/E2E·release를 승격하지 않으며 기존 최소 SNORT PASS 및 아래9/5는 유지한다.

**기본 경로 배포 후속 — 정식 원장 변경 없음:** [SNORT009](../../evidence/EV-SNORT-009/metadata.md)은 미설치 상태와3원본 복구사본·파일 복원 해시를 보존한 후 canonical config/defaults/rules3개 root0644를 설치했다. override 없는 기본 경로 -T659·같은4PCAP/27flow/선택11·이전경보JSON bytes일치·소유 unit 정리가 한정 PASS다. 전체 protocol/catalogue·실제 운영 원복/독립DR·전체 SIEM/E2E/Release 인수를 대체하지 않으며 기존9개 최소조건 PASS/5개 BLOCKED는 그대로다.

[AGENTS](../../AGENTS.md)·[ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)·[ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)·[최신 실행계획](../04-deployment/NEXT_EXECUTION_PLAN_2026-11-25.md)을 따른다. VMware/passive/무L3, attacker20.20→victim30.20, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2를 유지한다.

| Gate | 한정 판정 | 실제 최소조건 수락 범위 | 미인수 |
|---|---|---|---|
| HOST | PASS | [HOST019](../../evidence/EV-HOST-019/metadata.md)의 OS/VMware/WSL2/localDocker·기존4VM/4GiB2vCPU·canonical3·자원/MGMT/listener | 독립물리DR·전체OS/VM복구·다음대형/모델작업 자원 |
| FW | PASS | [NET010](../../evidence/EV-NET-010/metadata.md)의선정7관리거부/허용과syntax·[NET011](../../evidence/EV-NET-011/metadata.md)의모드시험·[E2E004](../../evidence/EV-E2E-004/metadata.md)의동일SHA/gen11가드 | 최신창전port재시험·모든session·자동만료·전체matrix |
| MIRROR | PASS | [PCAP004](../../evidence/EV-PCAP-004/metadata.md)의같은제3자victim unicast·ens38무L3·요청전체frame 일치 | promiscuous설정만의인수·전traffic/장기무손실 |
| NET | PASS | canonical20.20→30.20의SYN2/SYN3/ICMP3가sensor tcpdump에동일관측,Sensor20/Victim ingress12 | FR-NET100%/≤1ms·guestclock차를지연으로사용 |
| SURI | PASS | [SURI003](../../evidence/EV-SURI-003/metadata.md)의실제옛-T와현동일config/rule/binary·native8.0.6AF_PACKET/ens38·[SURI004](../../evidence/EV-SURI-004/metadata.md)live선택EVE | 새-T·모든52593SID/rev의실측탐지·전체corpus |
| DETECT | PASS | 같은PID/config/rule의선택9000005rev1 SYN2=0/SYN3=1,9000020rev2ICMP3=3·4exactpacket/EVE | 전체alert/SIEM0·침해/도구식별·web/auth·전체catalogue/AI |
| PCAP | PASS | 원본6개2990B/32record SHA·EOF·모든checksum·방향전체frame·scenario/alert연결 | 수리/재구성·전체망무손실·PCAPNG/APIcarving일반인수 |
| SNORT | PASS | [SNORT004](../../evidence/EV-SNORT-004/metadata.md)의native고정버전/-T/44exit0·같은Sensor3PCAP20records/0·1·3/4selectedjoin | Primary승격·모든룰/threshold/source일반동등성 |
| WAZUH | PASS | [WAZUH005](../../evidence/EV-WAZUH-005/metadata.md)의기존001/002CA·key·loaded/nativeAgent·Sensor자동시작,현canonical3/노출·실제비기본TLS API | 새등록·VictimCA후추가reboot·전체SIEM복원·AI최소권한/livequery·새browser |
| SIEM | BLOCKED | [SIEM003](../../evidence/EV-SIEM-003/metadata.md)의새4건exactEVE→Manager→Indexer/Dashboard검색API까지실측 | 사용자로그인후새4문서browser/API대조. 과거3GUI재사용금지 |
| ANALYSIS | BLOCKED | [ANALYSIS003](../../evidence/EV-ANALYSIS-003/metadata.md)단일정찰14단계/ATT&CK19.2/T1046/authorizedBENIGN·진단FP판단보존 | SIEM선행·web/auth추가coverage·전체수락/소스정합화 |
| TUNE | BLOCKED | [TUNE002](../../evidence/EV-TUNE-002/metadata.md)FP3→0/info3→3/SYN1→1과fresh재확인보존 | ANALYSIS선행·목적별실제commit·전체coverage |
| E2E | BLOCKED | E2E004의한정CA/Sensor재부팅·새0/1/3·4API·ONLINE/HTTPS/타이머/소유터널종료 | 새GUI·coverage·commit·소스충돌·전체인수 |
| PORTFOLIO | BLOCKED | 최근scope와근거진입점정합화중. [과거COMPLETE정정](../../evidence/EV-PORTFOLIO-001/metadata.md) | E2E·corpus/문서·최종secret·전체인수 |

근거 조립·원문 선별과5개 ignored source의 공개 remap은 [EV-REPO-011](../../evidence/EV-REPO-011/metadata.md)을 따른다. Root와 독립 검토자가 원본·선별 JSON의 충분성을 대조했고 새 path와 새 SHA를 함께 반영했다. 정식 원장의 고유 artifact46개는 모두 공개 evidence 경로다. 원장 발행을 위해 새 탐지 트래픽을 만들지 않았다. offline verifier는 schema/hash/PCAP 구조/의존성을 검사하며 traffic·GUI·조사 내용을 자동 인증하지 않는다. collector의 global_gates BLOCKED는 해당 helper의 범위 한계이며 각 gate의 충분한 실측 최소조건과 구분한다.

역사자료는원래관측시각·config/rule/sourceSHA를유지한다. 옛PID/maintenance disconnected/armed상태를현재값으로바꾸지않고,등록시gen11/새Sensorboot·readiness및후속EV-E2E-005의gen13과분리한다. 초기자동시작FAIL/부팅55초BLOCKED도보존한다. 어떤새프로젝트단계도계획·합성단위시험·manifest만으로PASS라하지않는다.

## Phase Result

Phase: Master gate 최소조건 정식 등록과 미완료 목록

Status: PASS — 문서·기존근거정합화범위. 공식전체Release BLOCKED.

Completed:9개 최소조건 등록/5개 미인수·출처·한계·역사 COMPLETE 정정 연결. 공개 artifact46개의 경로·SHA와 선별 원본 필드를 대조했다.

Runtime Values:표의값은기존source관측시각에한정. 이번작성의새remote/traffic/native/service/model행동0.

Tests:EV-REPO-011의 원본32record/4join 대조에 이어 공개 remap 후보와 정식 원장 각각의 offline 평가를 실행했다. 두 결과는 동일한9PASS/0FAIL/5BLOCKED이며 전체BLOCKED다. 새 runtime 탐지 실험은 아니다.

Evidence:정식 원장·등록/평가 JSON·EV-REPO-011 및 각 행의 기존 sealed 실측. 초기 private 후보와 문서 preimage는 보존한다.

Issues:기존4+새웹1문서GUI·원문UTF-8FAIL/event.original미인수·실제웹PCAP의Snort·auth안전조건/추가coverage·실제commit·상위source충돌·liveAI·최종인수미완료.

Changes:정식 원장과 평가 기록, 이 상태 문서와 최신 진입점. 승인 architecture/버전/망·기존 sealed 증거 불변.

Git:main,새stage/commit/push없음.

Gate:9개는 명시한 최소 scope에서 PASS. 후속5개와 E2E/Portfolio/Release는 BLOCKED.

Next Phase:원문보존 매핑 경계와 같은실측PCAP의Snort HTTP검증·새5문서GUI를 최신계획대로 확인한다. 실제웹2사례는한정결과로보존하고인증은안전조건전BLOCKED다. 진단·조회PASS로원문FAIL이나종속gate를생략하지않는다.
