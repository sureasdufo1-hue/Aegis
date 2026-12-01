# EV-MIRROR-001 — Canonical ICMP 3왕복의 패시브 유니캐스트 가시성

Evidence ID: EV-MIRROR-001  
Requirement: AGENTS §7/8/9/17/18의 packet-before-IDS, canonical `10.77.20.20→10.77.30.20` 동일 흐름·원본 PCAP·SHA 검증  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [canonical 실행서](../../docs/04-deployment/VMWARE_CANONICAL_NETWORK_CHANGE_2026-11-24.md)  
Implementation Phase: Phase7/8 — VMware BLUE LAN segment의 실제 패시브 전달·sensor tcpdump  
Test: 실제 양단 원본 전체 PCAP, ICMP ID/seq/payload, Ethernet MAC, checksum, capture 통계·종료·SHA와 supervisor 순서 대조  
Scenario: `net20261124-02`, 승인 Lab의 무해한 ICMP echo3회/응답3회  
Timestamp: 2026-11-24 UTC — victim06:05:11.111631~06:05:14.770031, sensor06:05:11.122439~06:05:14.767019; KST는 UTC+9  
Component: soc-attacker eth0 / soc-gateway BLUE / soc-victim ens33 / soc-sensor ens38  
Expected: 무L3·forwarding0 monitor가 자신을 Ethernet endpoint로 사용하지 않는 canonical victim 유니캐스트6개를 관측  
Actual: 양쪽756bytes·완전한6records, seq1~3의 요청/응답·전체64byte payload·marker·Ethernet frame SHA·IPv4/ICMP checksum 일치, 중복0, captured/filter/drop 각각6/6/0  
Result: **PASS — 이 시점·프로파일의 canonical ICMP 3왕복 패시브 가시성 한정**. GATE-NET-01/GATE-MIRROR-01은 아래 결합 근거로 이 범위에서 PASS  
PCAP: [sensor-canonical-icmp.pcap](sensor-canonical-icmp.pcap), [victim-canonical-icmp.pcap](victim-canonical-icmp.pcap); 원본 embedded bytes를 수정 없이 복사  
Rule: 해당 없음 — IDS rule/EVE 시험 아님  
Incident: 해당 없음 / BENIGN — 승인된 연결 시험  
ATT&CK: 매핑하지 않음  
Git Commit: 이 작업에서 신규 커밋 없음. main 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 원본과 해시

출처는 **RUNTIME / CONTROLLED_LAB_ICMP**다. 합성 fixture·기존 `.50→.100` router PCAP을 재사용하지 않았다. [summary.json](summary.json)은 sanitized frame/명령·시각·통계와 ignored 원문23개의 SHA/bytes를 연결한다. 공개 PCAP은 폐쇄된 원격 파일의 보고 SHA, 수신 JSON의 embedded bytes, 공개 사본의 SHA가 모두 같다.

| PCAP ID / 파일 | bytes / records | SHA256 |
|---|---|---|
| PCAP-20261124-MIRROR-001-SENSOR / `sensor-canonical-icmp.pcap` | 756 / 6 | `b68b883216b68ebb63230c11d0c9c8a0f5dd015dad8925ffee359d975babfbd1` |
| PCAP-20261124-MIRROR-001-VICTIM / `victim-canonical-icmp.pcap` | 756 / 6 | `4679652700c709c4813ef03308ab74720efb27e50e51dea86f483ffa4e85c16f` |

양 guest의 원본은 `/var/lib/soc-lab-visibility/net20261124-02/capture.pcap`이다. 실제 수신 원문은 `runtime/visibility-2026-11-24/net20261124-02/{sensor,victim,probe,supervisor,comparison}.json`에 보존했다. 실행한 고정 coordinator의 배포/exec 경로는 각 guest의 `/var/lib/soc-lab-visibility/net20261124-02-tools/guest-capture.py`와 attacker의 `guest-probe.py`다. 소스·parser·verifier pin은 summary에 연결한다. 공개 작성 중 새 guest/host/network 명령은 실행하지 않았다.

## 제한된 PASS의 결합 근거

- 수집 당시 모드는 **VALIDATION**이다. `capture-prerequisites.json` SHA `c3003ef8c88436f1ea9ff69ce2a5302a1a7def38e0172ad3075eb53b7fe0e1a3`의 원문5개 SHA/bytes를 재대조했다. 양쪽 정책 finalized/current=validation/armed=false, 실제 canonical 방화벽·관리 경로, BLUE PVN 대응을 root가 별도 인수했다.
- 실제 두 READY 수신 뒤 probe GO를 보냈다. FINISHED 후1.2초 drain을 두고 STOP까지 sensor1.2008219초/victim1.2009829초로2초 이내였다. ping은 실제3송신/3수신/exit0이다.
- ICMP ID49320, seq1~3, 공개 marker `52d7c1c869f348e198e0db404b667a9f`와 payload SHA를 대조했다. 요청 L2는 gateway BLUE `00:0c:29:1f:df:5a`→victim `00:0c:29:92:fa:65`, 응답은 반대다. monitor MAC `00:0c:29:20:2a:b7`는 어느 frame의 src/dst도 아니다.
- sensor ens38은 전/중/후 IPv4·IPv6·link-local이 없고 forwarding4/6=0이다. promisc reference는 **2→3→2**였으며 기존2개의 소유 원인을 규명하거나0으로 지운 시험이 아니다. 소유 tcpdump 종료·SSH exit0·forced=false와 전후 보존을 확인했다.
- 전체 strict parser로 EOF·record 경계·caplen/origlen을 검사하고 원본을 다시 검산했다. 양쪽6개 protocol/payload key와 frame SHA가 같다. guest clock 차이는 summary에 기록했으며 이 차이를 전달 지연으로 해석하지 않는다.

Helper의 자체 global gates는 BLOCKED를 유지한다. 여기의 두 gate PASS는 위 외부 선행 근거와 실제 supervisor·PCAP을 **함께** 검토한 인수 결과다. Workstation의 일반적 port-mirroring 기능이나 모든 트래픽 전달을 입증한 것이 아니다.

## 첫 실행 실패 보존

`net20261124-01/comparison.json`은 **FAIL**, supervisor는 **BLOCKED** 그대로다. 양쪽 PCAP은 seq1/2의4records·captured4/filter6/drop0이고 ping은3/3이었다. 즉시 STOP한 뒤 마지막2개가 수집되지 않은 관측을 보존했다. 불완전 victim PCAP만으로 sensor 전용 전달 손실을 단정하지 않았다.

재시험은 coordinator의 STOP 전1.2초 drain만 변경했다. guest capture/probe·parser·verifier·6record 인수 조건은 바꾸지 않았다. 뒤의6/6 결과는 수집 drain 문제라는 해석을 뒷받침하지만 libpcap/kernel 내부 타이밍을 별도 추적한 시험은 아니다. 실패 원문·SHA는 summary의 별도 이력에 있으며 부족한 패킷을 생성·카빙·수정해 보충하지 않았다.

## Gate / 다음 단계

| Gate | Result | 범위 |
|---|---|---|
| GATE-NET-01 / GATE-MIRROR-01 | PASS | 위 canonical benign ICMP3왕복·시점·프로파일만 |
| Suricata / Detection / 전체 PCAP 시나리오 / Snort / Wazuh / SIEM / E2E | BLOCKED | 탐지→EVE→SIEM·조사·튜닝 증거는 별도 |

장기 무손실·부하·다른 프로토콜·IDS 탐지 성공은 주장하지 않는다. 수집 뒤 ONLINE 복원은 [별도 웹 실행 기록](../../docs/04-deployment/CONTROLLED_WEB_EGRESS_EXECUTION_2026-11-24.md)을 따른다. 이 증거의 수집 시점을 ONLINE으로 바꾸지 않는다. 다음은 적용 모드와 새 runtime 값을 확인한 뒤 pinned Suricata/AF_PACKET의 구문·캡처·탐지 검증이며, 기존 합성·legacy EVE를 실측 성공으로 승계하지 않는다.
