# EV-SNORT-003 — 같은 실측 Sensor PCAP3개의 native Snort 검증

Evidence ID: EV-SNORT-003  
Requirement: AGENTS §13/17/18 — pinned Secondary IDS·실제 설정 검사·같은 원본 교차 검증  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [EV-SURI-003](../EV-SURI-003/metadata.md)  
Implementation Phase: 13–14 — 제한된 baseline3사례 오프라인 분석  
Test: native loader34개·libDAQ API·버전·pcap DAQ·event_filter·실제 `-T`·경보/원본 대조  
Scenario: `recon-snort-20261124-01`; baseline SYN2/SYN3/ICMP3  
Timestamp: native 실행·완료 시각은 native-validation와 summary 참조. 경보10:33/10:37 UTC는 분석 시각이 아닌 원본 PCAP 시각  
Component: soc-sensor Snort3.12.2.0 / libDAQ3.0.27 / glibc2.39·libc6 `2.39-0ubuntu8.12`  
Expected: SYN2=0·SYN3=1(SID9100023/rev1), 진단3(SID9100001/rev2)  
Actual:0/1/3. Sensor 원본6/8/6records를 각각 새 offline process로 분석하고 pkt_num·시각·IP ID·TCP/ICMP 필드·payload를 대조  
Result: **PASS — 실제 native 버전·구성·baseline 원본3개/규칙2개의 분석 범위 한정**  
PCAP: [SYN2](../EV-PCAP-003/syn-negative-sensor.pcap), [SYN3](../EV-PCAP-003/syn-positive-sensor.pcap), [진단](../EV-PCAP-003/diagnostic-sensor.pcap)  
Rule: [실제 Lua](snort-recon.lua), [규칙 부분집합](recon.rules), [원본 case-plan](case-plan.json)  
Incident / Verdict: **BENIGN** — 승인 Lab 패턴·진단 시험; 실제 침해를 주장하지 않음  
ATT&CK: offline engine 검사 자체에는 매핑하지 않음. SYN 사건의 해석은 별도 조사 기록  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## Phase Result

Phase: pinned native Snort의 동일 baseline 원본3개 교차 검증
Status: PASS

### Completed

전용 prefix `/opt/soc-lab/snort-3.12.2.0`를 유지하고 manifest·모든 파일·ELF loader·libDAQ3.0.27·버전과 실제 설정 검사를 확인했다. 규칙2개와 source별 event_filter count3/10초를 실행했다. case마다 새 프로세스를 사용하여 offline 임계치 상태를 공유하지 않았다.

### Runtime Values

실제 Lua SHA `76221dee855a4fca1de45257f0b57c77b1f30c5dc3e85a6fa627577e31441fd2`, runtime build manifest SHA `5f21c86f3e7136176b2304816e50cd0f5ebc04864b6649ad52b9e0c2c6316997`. 입력은 Sensor의 양방향 wire 원본이다. Victim ingress-only 사본은 방향별 가시성 근거로 연결한다.

### Tests

native 명령44개가 exit0이며 loader34개·`-T`·pcap 분석을 포함한다. SYN3 경보는 Sensor record7의 세 번째 primary SYN, 진단 경보는 record1/3/5와 일치한다. 원본 SHA는 live Suricata에 연결한 같은 Sensor PCAP과 같다. Snort의 offline Secondary 역할을 유지했다.

### Evidence

[native-validation.json](native-validation.json)은 실제 helper stdout bytes 그대로다. [alerts-parsed.json](alerts-parsed.json)은 실제 보고서에서 선택한 경보 객체이며 원본 alert_json.txt의 byte 복사본으로 표시하지 않는다. guest 원본 경보 파일 SHA는 actual report에 있다. [snort-recon.lua](snort-recon.lua)는 pinned validator가 실제 사용한 동일 상수이고 actual config SHA와 일치한다. [case-plan.json](case-plan.json), [summary.json](summary.json), [artifact-manifest.json](artifact-manifest.json)으로 연결한다.

### Issues

두 규칙의 일반적인 완전 동등성은 NOT VERIFIED다. Suricata SYN 규칙은22/80/443 범위이고 Snort의 port 조건은 any이며, 이번에는 고정3포트만 검증했다. 타 포트·도구 식별·공격 성공·전체 규칙·성능으로 확대하지 않는다. 준비 fixture/self-test는 native runtime PASS 근거로 사용하지 않았다. 새 PCAP의 native 재시험은 아래 별도 실제 결과로 인수했다.

### Changes

새 private offline 파일·제한된 child process와 선택 증거를 생성했다. package·prefix·서비스·network·firewall·Agent·원본 PCAP 변경은 없다. 최초 실패 캡처는 EV-PCAP-003과 private runtime에 보존했다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 이 native 버전·구성·동일 baseline3개 원본의 offline 분석  
Result: PASS

전체 규칙 커버리지·사건 조사·튜닝·SIEM·E2E·최종 릴리스로 확대하지 않는다.

### Next Phase

새 재시험 원본의 native 분석과 같은 사건의 SIEM 분류·조사를 별도 실제 증거로 연결한다.

## Phase Result — 새 원본의 native 재시험

Phase: 26 — 같은 음성 원본·새 SYN·새 진단 PCAP의 native 분석  
Status: PASS

### Completed

`recon-snort-20261124-02`에서 baseline 음성 원본과 새 SYN/ICMP 원본을 분석했다. 각 case는 별도 새 Snort 프로세스로 실행했다. baseline 원본·보고서는 수정하지 않았다.

### Runtime Values

Snort3.12.2.0/libDAQ3.0.27과 같은 Lua 구성 SHA를 유지했다. 실제 새 [SYN 원본](../EV-PCAP-003/syn-retest-sensor.pcap)과 [진단 원본](../EV-PCAP-003/diagnostic-retest-sensor.pcap)은 [retest-case-plan.json](retest-case-plan.json)의 guest 경로·SHA와 일치한다.

### Tests

실제 재시험도0/1/3건이며 원본6/8/6records와 대조했다. 새 SYN의 세 번째 primary frame과 진단 요청3개의 pkt_num·시각·패킷 필드·payload가 일치했다. native 명령44개는 모두 exit0다. 이 결과를 SIEM 튜닝·전체 E2E 인수로 대신하지 않는다.

### Evidence

[native-retest-validation.json](native-retest-validation.json)은 실제 helper stdout bytes 그대로이며 SHA `94e75c3caa14629dbae91879db35e10a684658fe8c4a8938541baf9a30f3af1a`다. [retest-summary.json](retest-summary.json), [retest-case-plan.json](retest-case-plan.json), [선택 경보 객체](alerts-retest-parsed.json)로 새 원본을 연결했다. 선택 경보 객체는 원본 alert_json.txt의 byte 사본으로 표시하지 않는다.

### Issues

일반 규칙 동등성·타 포트·카탈로그 전체·성능·실제 침해는 NOT VERIFIED다. 준비 fixture는 이 runtime PASS의 근거가 아니다.

### Changes

실제 새 보고서와 선택 자료를 추가했다. 기존 원본·baseline 보고서·고정 버전·VM·network·firewall·서비스는 변경하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 이 native 버전과 명시한 원본3개의 재시험  
Result: PASS

### Next Phase

같은 사건의 SIEM 분류·조사·튜닝 결과를 해당 별도 증거로 인수한다.
