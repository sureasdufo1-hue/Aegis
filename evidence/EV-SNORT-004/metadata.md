# EV-SNORT-004 — 새 세 원본의 pinned native Snort 교차 검증

Evidence ID: EV-SNORT-004  
Requirement: AGENTS.md §13/17/18; 같은 원본·실제 pinned Secondary engine·설정 검사  
Implementation Phase: 13–14; 제한된 fresh 원본3개 오프라인 검증  
Test: pinned manifest/ELF·native3.12.2.0/libDAQ3.0.27·pcap DAQ·실제 `-T`·전체20records 처리·선택 packet join  
Component: soc-sensor native prefix `/opt/soc-lab/snort-3.12.2.0`; Suricata는 Primary IDS 유지  
Expected: SID9100023/rev1 SYN2=0·SYN3=1; SID9100001/rev2 ICMP3=3  
Actual:0/1/3, 각각6/8/6 원본 전체 records 처리. native 명령44개 exit0, 각 case 새 offline process  
Result: **PASS — 실제 native 버전·구성·같은 원본3개/규칙2개의 분석과 정확 packet join만**  
PCAP: [SYN2](../EV-PCAP-004/syn-negative-sensor.pcap), [SYN3](../EV-PCAP-004/syn-positive-sensor.pcap), [ICMP3](../EV-PCAP-004/diagnostic-sensor.pcap)  
Rule: [실제 독립 Lua](snort-recon.lua), [선택 두 규칙](selected-rules.rules), [원본 case-plan](case-plan.json)  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [사례 검증 계획](../../docs/05-testing/RECON_CASE_VALIDATION_PLAN_2026-11-24.md)  
Scenario: Sensor CA 적용·정상 재부팅 후 새 SYN2 / SYN3 / ICMP3; source `10.77.20.20`, destination `10.77.30.20`  
Timestamp: 실제 Sensor 캡처 UTC — syn-negative: 2026-11-24T14:54:03.578393+00:00 → 2026-11-24T14:54:05.420186+00:00; syn-positive: 2026-11-24T15:01:44.228602+00:00 → 2026-11-24T15:01:46.304081+00:00; diagnostic: 2026-11-24T15:05:37.774024+00:00 → 2026-11-24T15:05:41.323884+00:00. native 분석 시각은 native-validation commands의 epoch이며 패킷 시각과 구분한다.  
Incident / Verdict: **BENIGN** — 승인 Lab의 제한된 패턴·진단. 특정 도구·악성 의도·열린 서비스·침해 성공을 주장하지 않는다.  
ATT&CK: SYN3의 관측된 다중 포트 패턴만 T1046 / Discovery (기준19.2)에 대응하며 진단 ICMP에는 매핑하지 않는다. 엔진 실행 자체의 ATT&CK를 만들지 않는다.  
Git Commit: 신규 stage/commit/push 없음. Branch `main`; 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`는 이번 변경의 새 commit이 아니다.

[native-validation.json](native-validation.json)은 실제 helper stdout bytes 그대로이며 [pcap-eve-snort-join.json](pcap-eve-snort-join.json)은 모든 원본 record의 SHA·정수 시각과 선택 EVE/Snort packet을 독립 대조한 로컬 결과다. [선택 경보](alerts-selected.json)는 실제 경보 객체의 선택 JSON으로, 원본 alert_json.txt bytes라고 표시하지 않는다. 원본 PCAP 보정·교체·재주입은 없다. native 설정 SHA `76221dee855a4fca1de45257f0b57c77b1f30c5dc3e85a6fa627577e31441fd2`, build manifest SHA `5f21c86f3e7136176b2304816e50cd0f5ebc04864b6649ad52b9e0c2c6316997`을 유지했다.

[실제 버전 stdout](version.stdout.txt), [libDAQ API](daq-api.stdout.txt), [DAQ 목록](daq-list.stdout.txt), [native -T stdout](config-test.stdout.txt), [음성 처리 stdout](syn-negative.stdout.txt), [SYN 처리 stdout](syn-positive.stdout.txt), [진단 처리 stdout](diagnostic.stdout.txt)을 읽기 전용으로 별도 반출해 원본 길이·SHA·FD/path metadata를 검증했다. [native-output-index.json](native-output-index.json)의14개 stdout/stderr·총10744bytes는 실제 bytes이며 해시로 재구성하지 않았다. 빈 stderr도 실제 관측한0bytes다. 음성0에서도 received/analyzed=6을 확인해 미처리를 성공으로 취급하지 않았다.

두 엔진의 선택 결과가 일치한 것은 이 세 입력뿐이다. 시간 경계·네 번째 이후·다른 포트·동시 출처·전체 룰 catalogue·일반 동등성·운영 탐지 성능은 NOT VERIFIED다. 데이터 입력은 실제 runtime captures이며 준비용 합성 fixture 결과를 쓰지 않았다. 이 공개 작업은 native Snort를 다시 실행하지 않았다.

## Phase Result

Phase: 위 세 사례에 대한 이미 완료된 실측의 선별 증거 발행

Status: PASS — 이 문서의 Result 범위만 인수한다.

### Completed

정확한 원본·선택 이벤트·관측 결과와 source-index를 새 증거 ID에 연결했다. 합성 fixture와 과거 성공을 이번 runtime 결과로 사용하지 않았다.

### Runtime Values

위 Actual과 JSON 원본 참조를 따른다. 공개 작업 중 VM·패킷·서비스의 새 관측이나 변경을 수행하지 않았다.

### Tests

원본 SHA/길이·정수 시각·선택 패킷 연결·source index·공개 비밀정보·로컬 링크를 검토하고 artifact manifest를 별도 봉인한다. 기존 native 시험을 재실행하지 않았다.

### Evidence

[summary.json](summary.json), [source-index.json](source-index.json), [간격 증거](cooldown-proof.json), [artifact-manifest.json](artifact-manifest.json).

### Issues

실패 이력은 [부모 운영 실행 기록](../../docs/04-deployment/OPERATIONS_VALIDATION_EXECUTION_2026-11-24.md), [부팅 후 실행 기록](../../docs/04-deployment/OPERATIONS_VALIDATION_POSTBOOT_EXECUTION_2026-11-24.md)과 source-index로 연결한다. 기존 Sensor 초기 FAIL, 첫 부팅55.45초의 socket/iface **BLOCKED**, 과거 송신 checksum 모호성에 의한 캡처 중단을 지우거나 소급 PASS로 바꾸지 않았다. 이번 캡처는 별도의 준비 관측 후 수행한 새 run이다.

### Changes

새 선별 증거 파일과 작은 PCAP의 정확한 .gitignore 예외만 추가한다. 기존 봉인 증거·원본·아키텍처·고정 버전·정책·서비스는 유지한다.

### Git

Branch: main. Commit: NOT CREATED. 기존 HEAD는 상단 참조. stage/push 없음.

### Gate

Result: PASS — 상단 한정 범위. 전체 catalogue·SIEM·조사·튜닝·운영 종료·E2E·Release는 이 증거로 승격하지 않는다.

### Next Phase

부모 실행 기록에서 동시기 SIEM·운영 종료·요구사항/gate 인수와 최종 비밀정보 검토를 별도로 연결한다.
