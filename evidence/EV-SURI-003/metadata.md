# EV-SURI-003 — 실제 SYN 경계·진단 ICMP의 live EVE와 새 재시험

Evidence ID: EV-SURI-003  
Requirement: AGENTS §7/12/17/18 — pinned passive IDS·실제 구성·신규 EVE·원본 패킷 연결  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)  
Implementation Phase: 10–12 및 제한된 Phase21/26 시험  
Test: 실제 설정 검사·AF_PACKET 프로세스·신규 EVE barrier·양단 packet bytes와 시각 대조  
Scenario: baseline SYN2/SYN3/진단 ICMP3 및 별도 새 SYN3/ICMP3  
Timestamp: 2026-11-24 UTC. baseline SYN `10:33:50.653596`, 진단10:37:54–56. 새 재시험 시각은 별도 retest-summary 참조  
Component: 시험 당시 Suricata8.0.6 RELEASE / PID121429 / AF_PACKET ens38  
Expected:9000005/rev1 SYN2=0·SYN3=1,9000020/rev2 ICMP3=3. 새 SYN/ICMP도 각각1/3  
Actual: baseline0/1/3, 새 재시험1/3. raw line·packet SHA·양단 원본·정수 시각 일치  
Result: **PASS — 명시한 실측 사례·지정 SID의 live 탐지와 원본 연결 한정**  
PCAP: [EV-PCAP-003](../EV-PCAP-003/metadata.md)의 실제10개 원본  
Rule: [recon-baseline.rules](recon-baseline.rules), 실제 subset9000001/rev1·9000005/rev1·9000020/rev2  
Incident / Verdict: **BENIGN** — 승인 Lab 시험. SYN 패턴 적중은 실제 악성 침해를 뜻하지 않음  
ATT&CK: 관측한 SYN 포트 탐색은19.2 T1046/Discovery 조사 대상. 진단 ICMP 매핑 없음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## Phase Result

Phase: live Suricata EVE·원본 연결의 baseline 및 새 재시험
Status: PASS

### Completed

승인 HOME_NET `10.77.30.0/24`·EXTERNAL_NET `!$HOME_NET`·무L3 ens38·고정8.0.6을 유지했다. managed/canary 소스를 보존하고 전용 규칙 파일 한 개만 추가했다. 후보·실제 구성의 `-T --init-errors-fatal` 이후 새 프로세스와 ens38 단일 SC 응답을 확인했다. 전체 repository 규칙 배포를 뜻하지 않는다.

### Runtime Values

당시 구성 SHA `5cad159728ae2788313973366d14c65ef517f02b79d0c7f300c3d0cbe8426020`, 전용 규칙 SHA `5e2492619ad01db86be8ec23c62fa224b26c3edbec4689a9c174e5ff31a6e070`, PID121429. SYN 규칙은 source별 count3/10초·대상22/80/443이다. raw stdlib probe이며 Nmap 실행·침해 성공의 증거가 아니다. NULL 규칙의 실제 탐지는 NOT VERIFIED다.

### Tests

SYN2 지정 경보0, SYN3 지정 경보1은 세 번째 primary 패킷으로 확인했다. ICMP3의 진단 원문도 양단 프레임과 일대일 대조했다. 새 SYN/ICMP 재시험에서도 각각1/3을 같은 방식으로 확인했다. 음성0은 지정 SID·신규 관측 창에 한정하며 전체 경보0·무오탐을 뜻하지 않는다. SYN2는 임계치 미달 대조이며 일반 정상 업무 대표셋이 아니다. baseline 두 SYN 시험 간 실제 간격은195.447203초다.

### Evidence

- Baseline: [SYN2](syn-negative-correlation.json), [SYN3](syn-positive-correlation.json), [진단](diagnostic-correlation.json), [양성 원문1줄](eve-syn-positive.jsonl), [진단 원문3줄](eve-diagnostic.jsonl), [summary.json](summary.json).
- 새 재시험: [SYN](syn-retest-correlation.json), [진단](diagnostic-retest-correlation.json), [SYN 원문1줄](eve-syn-retest.jsonl), [진단 원문3줄](eve-diagnostic-retest.jsonl), [retest-summary.json](retest-summary.json).
- [구성 증거](configuration-proof.json), [간격 증거](cooldown-proof.json), [artifact-manifest.json](artifact-manifest.json).

JSONL은 원본 LF bytes 그대로이며 재직렬화 예시가 아니다. 기존 EVE를 재주입하여 새 검증으로 취급하지 않았다.

### Issues

baseline 신규 범위25/22/27줄 중 지정 SID는0/1/3줄이다. foreign25/21/24줄은 내보내지 않았다. 새 재시험의 foreign 수는 별도 range_summary에 남긴다. 전체 append 범위 SHA는 collector 관측값이며 호스트 독립 재산출로 주장하지 않는다. 선택 원문·PCAP bytes는 독립 대조했다. 최초 캡처와 초기 managed 경로 guard의 중단은 실패로 보존했다.

### Changes

고정 버전·주소·VM 역할·망 분리·패시브 구조를 유지했다. 규칙 수를 커버리지 완료로 사용하지 않는다. 이 공개 작업에서 새 트래픽·서비스 변경은 없다. SIEM 진단 분류의 수정·튜닝 결과는 별도 증거다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 위 구성·실측 사례의 지정 SID live EVE·원본 연결  
Result: PASS

전체 탐지 카탈로그·사건 조사·튜닝·SIEM·E2E·최종 릴리스로 확대하지 않는다.

### Next Phase

동일 사건의 SIEM 분류·조사 및 수정 후 재시험을 해당 증거로 별도 인수한다.
