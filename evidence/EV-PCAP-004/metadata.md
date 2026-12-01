# EV-PCAP-004 — 정비 후 새 세 사례의 작은 원본 PCAP

Evidence ID: EV-PCAP-004  
Requirement: AGENTS.md §7/9/17/18; [출처·PCAP 계약](../../docs/05-testing/EVIDENCE_VALIDATION_CONTRACT.md)  
Implementation Phase: 8/12 및 제한된 후속 재현 시험의 원본 무결성·방향별 가시성  
Test: 양단 원본 전체 EOF/record/checksum/SHA, READY→GO→STOP, Victim ingress와 Sensor 요청 부분집합의 전체 프레임 대조  
Component: soc-sensor ens38 (무IPv4/IPv6·forwarding0) / soc-victim ens33; VMware 피해 구간의 제3자 unicast  
Expected: Victim 전체 ingress가 Sensor 요청 방향과 같고 모든 저장 레코드가 유효하며 변경되지 않음  
Actual: 원본6개·2990bytes. Sensor6/8/6 =20records; Victim4/5/3 =12ingress records. 모든 원본의 checksum·EOF·SHA·요청 whole-frame 대조 통과  
Result: **PASS — 아래 여섯 원본의 무결성과 세 제한된 흐름의 방향별 가시성만**  
PCAP: [SYN2 Sensor](syn-negative-sensor.pcap), [Victim](syn-negative-victim.pcap); [SYN3 Sensor](syn-positive-sensor.pcap), [Victim](syn-positive-victim.pcap); [ICMP Sensor](diagnostic-sensor.pcap), [Victim](diagnostic-victim.pcap)  
Rule: [Suricata 실제 규칙 파일](../EV-SURI-004/runtime-recon.rules), [Snort 독립 구성](../EV-SNORT-004/snort-recon.lua)  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [사례 검증 계획](../../docs/05-testing/RECON_CASE_VALIDATION_PLAN_2026-11-24.md)  
Scenario: Sensor CA 적용·정상 재부팅 후 새 SYN2 / SYN3 / ICMP3; source `10.77.20.20`, destination `10.77.30.20`  
Timestamp: 실제 Sensor 캡처 UTC — syn-negative: 2026-11-24T14:54:03.578393+00:00 → 2026-11-24T14:54:05.420186+00:00; syn-positive: 2026-11-24T15:01:44.228602+00:00 → 2026-11-24T15:01:46.304081+00:00; diagnostic: 2026-11-24T15:05:37.774024+00:00 → 2026-11-24T15:05:41.323884+00:00. native 분석 시각은 native-validation commands의 epoch이며 패킷 시각과 구분한다.  
Incident / Verdict: **BENIGN** — 승인 Lab의 제한된 패턴·진단. 특정 도구·악성 의도·열린 서비스·침해 성공을 주장하지 않는다.  
ATT&CK: SYN3의 관측된 다중 포트 패턴만 T1046 / Discovery (기준19.2)에 대응하며 진단 ICMP에는 매핑하지 않는다. 엔진 실행 자체의 ATT&CK를 만들지 않는다.  
Git Commit: 신규 stage/commit/push 없음. Branch `main`; 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`는 이번 변경의 새 commit이 아니다.

| 사례 | primary | Sensor 전체 | Victim ingress | 지정 EVE |
|---|---:|---:|---:|---:|
| syn-negative | 2 | 6 | 4 | 0 |
| syn-positive | 3 | 8 | 5 | 1 |
| diagnostic | 3 | 6 | 3 | 3 |

세 capture-proof, supervision-proof, ready-proof와 network-observations JSON이 실제 수집 경위와 무L3 monitor 역할을 연결한다. 저장 PCAP은 수집 JSON의 원본 bytes를 정확히 복원했으며 카빙·checksum 보정·재생·대체 표본을 사용하지 않았다. Victim은 `-p -Q in`, Sensor는 양방향이다. 응답과 source kernel RST도 검사하며 총 record 수의 차이를 손실로 해석하지 않는다. NIC 전체 트래픽·일반 무손실·포괄적 VMware 미러링 보장은 NOT VERIFIED다.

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
