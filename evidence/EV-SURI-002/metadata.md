# EV-SURI-002 — 실제 AF_PACKET benign canary 탐지와 EVE·PCAP 연결

Evidence ID: EV-SURI-002  
Requirement: AGENTS §7/12/17/18의 패킷 선행 검증, pinned Primary IDS·실제 EVE·원본 PCAP 연결  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [EV-MIRROR-001](../EV-MIRROR-001/metadata.md)  
Implementation Phase: Suricata 구성 복원 및 실제 benign canary 검증. Wazuh 연계 완료 단계 아님  
Test: 실제 양성/음성 각 ICMP3왕복·양단 PCAP, SID9039001 신규 원문3줄, EVE packet↔실제 request frame SHA 대조  
Scenario: `suri-pos-20261124-01` / `suri-neg-20261124-01`  
Timestamp: 2026-11-24 UTC — checkpoint07:32:36.478648, 실제 target EVE07:34:02.545040 / 03.547241 / 04.549399, 수집07:35:35.863951; KST는 UTC+9  
Component: soc-sensor Suricata8.0.6 RELEASE / PID110414 / AF_PACKET ens38 / canonical attacker·victim  
Expected: 정확한 TEST marker 요청3개에서 해당 SID3건, NOPE marker 요청3개에서는 해당 SID0건  
Actual: 양성3·음성0, rev1·canonical tuple·ICMP49330/seq1~3·raw EVE line SHA·packet frame SHA가 실제 PCAP 요청3개와 일치  
Result: **PASS — 이 구성·시각의 benign canary live 탐지→EVE→PCAP 연결 한정**. 전체 공격 탐지·튜닝·Wazuh/E2E 완료 아님  
PCAP: [EV-PCAP-002](../EV-PCAP-002/metadata.md)의 실제 양성/음성4개 원본  
Rule: [canary.rules](canary.rules), SID9039001/rev1, SHA `ef1904db6b0b027c09f3d229f4bfb75e74df2a1a06a9ad8d1943839661b74f64`  
Incident / Verdict: 해당 없음 / **BENIGN** — 의도한 연결 시험의 진단 경보  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 실제 구성과 원문 연결

실제 R03 적용 원문은 active/running PID110414와 SC `OK / count1 / ens38`을 확인했다. HOME_NET은 `[10.77.30.0/24]`, EXTERNAL_NET은 `!$HOME_NET`이며 ens38 cluster78의 기존 매개변수를 유지했다. ens37 캡처를 제거하고 EVE alert packet·community ID를 활성화했다. 설정 SHA는 `a42523530b941c8da9afb9a542863ee0fe04a7e54c136d3161cdf46ad9b95d3c`다.

현재 managed `suricata.rules`와 absolute canary 파일만 로드한다. 비승인 custom SID의 기존 managed `local.rules`는 로드 대상에서만 제외했고 파일 bytes·metadata·backup은 보존했다. 새 설정의 private 검증과 실제 경로 검증 모두 `-T --init-errors-fatal`을 거친 뒤 재시작했다. 전체 repository 룰25개를 배포·검증했다는 주장은 아니다.

[eve-canary.jsonl](eve-canary.jsonl)은 검토한 **실제 canary3줄만 선택한 공개본**이다. 필드를 재작성하지 않고 원본 LF bytes를 그대로 복사했다. 파일2858bytes, SHA `c3778ba9d3e1fbd100d76aae15a61ce265c4806212e573be27ee4bb73dc413ca`다. 전체 EVE나 다른28줄은 공개하지 않았다. [summary.json](summary.json)에 원문 경로·SHA, 각 line SHA/offset 및 PCAP frame 연결을 담았다.

| ICMP seq | 실제 EVE 원문 line SHA256 |
|---|---|
| 1 | `5c28e314128ff3378745e4ff5c6c3a8b3a4025d8292436aa88b45e1df9344f31` |
| 2 | `89e46211d2dd8a022f1e3c629a5a4301da35c9dcf6c39c1d258f4eeaec3d821b` |
| 3 | `f0503d7f0c660f7cf699c78d8408ef0ae08c9cfe192c55606cade55118420e5e` |

관측 flow_id는 세 건 모두 `537180257785178`, community_id는 `1:jqOZkaSGLwEMOUMQgesVUcybB3E=`다. EVE의 `pkt_src=wire/pcap` 문자열만으로 live를 판정하지 않았다. 실제 `--af-packet` 프로세스·SC·고정 config/rule SHA·새 byte barrier·실제 packet bytes를 함께 대조했으며 offline replay 이벤트를 live로 바꾸지 않았다.

## 수집·실패 보존 경계

기존 EVE inode82/device64512의 완전한 줄 offset200944013에서 시작해201142504까지198491bytes·31개 완전한 새 줄을 관측했다. 그중 해당 SID3줄만 보존했다. 전체 범위 SHA는 수집기 관측값이며 다른28줄을 받지 않았으므로 호스트에서 독립 재산출한 것으로 표시하지 않는다. 기존 대형 로그를 truncate·rotate·재작성하지 않았다.

최초 `live-correlation.json`의 **FAIL**은 그대로다. PowerShell JSON roundtrip이 checkpoint의 UTC 문자열을 같은 시각의 KST 표현으로 바꿔 원문 동등성 검사가 실패했다. **숫자 정밀도 손실은 확인되지 않았다.** 원문 B64·실패 파생본을 보존하고 Python exact 추출을 별도 파일로 검증했다. 검사 조건을 낮추거나 실제 이벤트를 고친 것이 아니다.

초기 Suricata 적용의 SC 소켓 준비 실패와 원본 설정/프로세스 복원도 별도 원문으로 보존한다. 그 복원은 engine ready PASS가 아니었다. 성공한 R03 적용과 실제 EVE3/0은 이를 덮어쓰지 않는다.

## Gate / 다음 단계

구성·AF_PACKET ens38·해당 canary live EVE 검증은 위 범위에서 PASS다. **전체 GATE-DETECT-01, 공격 시나리오·오탐/튜닝, Snort, Wazuh/SIEM/E2E는 BLOCKED**다. 음성0은 이 관측 창의 해당 marker SID에 한정하며 모든 경보0·무기한 무오탐·장기 무손실을 뜻하지 않는다. 다음은 같은 실제 PCAP의 pinned Snort 오프라인 교차 검증과 같은 이벤트의 Agent→Manager→Indexer→Dashboard 추적을 승인된 순서·별도 근거로 검증하는 것이다.
