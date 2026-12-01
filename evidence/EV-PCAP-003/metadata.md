# EV-PCAP-003 — 실제 SYN·진단 ICMP의 원본과 새 재시험 원본

Evidence ID: EV-PCAP-003  
Requirement: AGENTS §7/9/17/18 — 원본 출처·전체 EOF·checksum·SHA·동일 패킷의 가시성  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)  
Implementation Phase: 8/12 및 제한된 Phase21/26 시험의 원본 보존  
Test: 방향별 양단 원본의 전체 레코드·tuple·READY/STOP·신규 EVE 연결  
Scenario: baseline SYN2/SYN3/ICMP3, 별도 새 SYN3/ICMP3 재시험  
Timestamp: 2026-11-24 UTC. 각 capture-proof의 실제 시작/종료·프레임 시각 참조  
Component: soc-sensor ens38 무L3 / soc-victim ens33, `10.77.20.20↔10.77.30.20`  
Expected: Victim 전체 ingress가 Sensor의 정확한 요청 방향 부분집합과 같고 모든 저장 레코드의 구조·checksum·SHA가 유효  
Actual: baseline Sensor6/8/6·Victim4/5/3, 새 재시험 Sensor8/6·Victim5/3. 모든 원본 검사와 요청 프레임 대조 통과  
Result: **PASS — 아래10개·5172bytes 원본의 무결성과 방향별 가시성 범위 한정**  
PCAP: 아래10개, 원본 bytes·시각·Ethernet padding 수정 없음  
Rule: [EV-SURI-003](../EV-SURI-003/metadata.md)의9000005/rev1 및9000020/rev2  
Incident / Verdict: **BENIGN** — 승인된 통제 시험. 패턴 적중과 실제 악성 의도·침해 성공을 구분  
ATT&CK: 원본 보존 검사 자체에는 매핑하지 않음; SYN 사건의 해석은 별도 조사 기록  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

| 사례 | Sensor 원본 | Victim ingress 원본 |
|---|---|---|
| SYN2 baseline | [480bytes/6records](syn-negative-sensor.pcap) | [328bytes/4records](syn-negative-victim.pcap) |
| SYN3 baseline | [632bytes/8records](syn-positive-sensor.pcap) | [404bytes/5records](syn-positive-victim.pcap) |
| ICMP3 baseline | [756bytes/6records](diagnostic-sensor.pcap) | [390bytes/3records](diagnostic-victim.pcap) |
| 새 SYN3 재시험 | [632bytes/8records](syn-retest-sensor.pcap) | [404bytes/5records](syn-retest-victim.pcap) |
| 새 ICMP3 재시험 | [756bytes/6records](diagnostic-retest-sensor.pcap) | [390bytes/3records](diagnostic-retest-victim.pcap) |

모든 파일의 SHA256은 [artifact-manifest.json](artifact-manifest.json)과 사례별 capture-proof에 기록했다. 각 source VM·원본 guest 경로·시각·통계·프레임 SHA는 [baseline](summary.json)과 [새 재시험](retest-summary.json)에 연결한다.

## Phase Result

Phase: 원본 PCAP·패시브 가시성의 제한된 검증과 재시험
Status: PASS

### Completed

원본을 guest SHA·수신 bytes·공개본 SHA로 대조했다. Sensor는 양방향 전체, Victim은 `-p -Q in`의 전체 ingress다. Victim ingress는 source kernel RST까지 Sensor 요청 방향 부분집합과 정확히 같다. Sensor 응답도 삭제·합성하지 않고 보존했다.

### Runtime Values

각 captured/filter/drop·프레임별 SHA·포트·flags·시각은 `*-capture-proof.json`5개에 있다. 총 패킷 수의 비대칭은 명시한 capture 방향 때문이다. **전체 망 손실률은 NOT VERIFIED**다. kernel drop0을 장기·전체 무손실로 확대하지 않는다.

### Tests

Classic Ethernet PCAP 전역 header와 모든 record를 EOF까지 검사했다. caplen/origlen·IPv4/TCP/ICMP checksum·fragment·padding·probe tuple을 확인했다. 두 capture READY 후 probe가 시작되고 종료 뒤2초 이내 STOP이 전달된 실제 기록도 대조했다. 합성 fixture는 runtime PASS에 사용하지 않았다.

### Evidence

원본10개, capture-proof5개, baseline/retest summary, [초기 실패](initial-capture-failure.json), [artifact-manifest.json](artifact-manifest.json).

### Issues

첫 `recon-syn-neg-20261124-01`은 Victim TX checksum/offload ambiguity로 **BLOCKED**였고 원본·실패 결과를 private runtime에 유지했다. NIC offload 설정을 직접 실측했다고 단정하지 않는다. 새 R02는 Victim ingress만 별도 캡처하며 모든 저장 레코드의 checksum 요건을 유지했다. PCAP 수리·checksum 재작성·NIC 설정 변경은 없었다.

### Changes

공개 원본10개만 정확한 `.gitignore` 예외로 허용한다. 실패 원본·전체 로그·다른 PCAP·private runtime의 기본 제외는 유지한다. 공개 과정에서 새 guest 명령·트래픽·구성 변경은 없다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 위 실제 원본10개의 무결성·방향별 가시성  
Result: PASS

전체 공격 커버리지·사건 조사·튜닝·SIEM·E2E·최종 릴리스는 별도 게이트다.

### Next Phase

동일 사건의 SIEM 분류·조사와 재시험 결과를 해당 별도 증거로 인수한다.
