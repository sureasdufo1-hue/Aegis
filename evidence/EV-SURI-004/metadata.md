# EV-SURI-004 — 재부팅 후 새 live AF_PACKET 세 사례의 EVE 연결

Evidence ID: EV-SURI-004  
Requirement: AGENTS.md §7/12/17/18; [출처·검증 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md)  
Implementation Phase: 10–12 및 제한된 fresh 재현 시험  
Test: 각 새 EVE checkpoint·완전한 LF 범위·동일 engine/source·SID/rev·원본 whole-frame/정수 timestamp 연결  
Component: 실제 Suricata8.0.6/AF_PACKET, PID1312/start_ticks1872, sole ens38  
Expected: SID9000005/rev1 SYN2=0·SYN3=세 번째 primary1; SID9000020/rev2 ICMP3=3  
Actual:0/1/3. 같은 engine/config/rules와 각 신규 관측 범위 및 양단 원본에 대조  
Result: **PASS — 새 세 사례의 지정 SID와 보존된 EVE/원본 연결 범위만**  
PCAP: [여섯 원본·capture proof](../EV-PCAP-004/metadata.md)  
Rule: [runtime-recon.rules](runtime-recon.rules), SHA `5e2492619ad01db86be8ec23c62fa224b26c3edbec4689a9c174e5ff31a6e070`; config SHA `5cad159728ae2788313973366d14c65ef517f02b79d0c7f300c3d0cbe8426020`  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [사례 검증 계획](../../docs/05-testing/RECON_CASE_VALIDATION_PLAN_2026-11-24.md)  
Scenario: Sensor CA 적용·정상 재부팅 후 새 SYN2 / SYN3 / ICMP3; source `10.77.20.20`, destination `10.77.30.20`  
Timestamp: 실제 Sensor 캡처 UTC — syn-negative: 2026-11-24T14:54:03.578393+00:00 → 2026-11-24T14:54:05.420186+00:00; syn-positive: 2026-11-24T15:01:44.228602+00:00 → 2026-11-24T15:01:46.304081+00:00; diagnostic: 2026-11-24T15:05:37.774024+00:00 → 2026-11-24T15:05:41.323884+00:00. native 분석 시각은 native-validation commands의 epoch이며 패킷 시각과 구분한다.  
Incident / Verdict: **BENIGN** — 승인 Lab의 제한된 패턴·진단. 특정 도구·악성 의도·열린 서비스·침해 성공을 주장하지 않는다.  
ATT&CK: SYN3의 관측된 다중 포트 패턴만 T1046 / Discovery (기준19.2)에 대응하며 진단 ICMP에는 매핑하지 않는다. 엔진 실행 자체의 ATT&CK를 만들지 않는다.  
Git Commit: 신규 stage/commit/push 없음. Branch `main`; 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`는 이번 변경의 새 commit이 아니다.

[SYN2 연결](syn-negative-correlation.json), [SYN3 연결](syn-positive-correlation.json), [진단 연결](diagnostic-correlation.json)을 각 eve-observation/checkpoint에 대조한다. [SYN 실제1줄](eve-syn-positive.jsonl)과 [진단 실제3줄](eve-diagnostic.jsonl)은 LF 포함 원본 bytes이며 재직렬화 예시가 아니다. 음성은 신규 범위의 지정 SID0만 의미한다. 빈 JSONL 파일을 음성 증거로 만들지 않았다. 전체 EVE 경보0·전체 Manager0·일반 업무 무오탐은 주장하지 않는다.

선택 관측 창의 complete/foreign 수는 각각25/25,15/14,19/16이다. foreign EVE 원문은 반출하지 않았으며 전체 append 범위 SHA는 collector 관측값이다. 호스트에서 그 전체 범위 SHA를 독립 재계산했다고 주장하지 않는다. 선택 원문4줄과 각 packet bytes는 공개 PCAP과 정확히 대조했다. 이번 창에서는 Suricata `-T`나 규칙 변경을 새로 수행하지 않았다. 기존 구성 검사 이력과 동일한 config/rule SHA·실제 live 결과를 구분한다.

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
