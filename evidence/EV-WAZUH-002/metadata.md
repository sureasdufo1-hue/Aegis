# EV-WAZUH-002 — 실제 새 EVE3건의 Agent→Manager 전달

Evidence ID: EV-WAZUH-002  
Requirement: AGENTS §7/14/17/18 — 선행 패킷·탐지 검증 후 동일 실제 EVE의 Wazuh 전달 증명  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [Suricata 실측](../EV-SURI-002/metadata.md), [Snort 교차 검증](../EV-SNORT-002/metadata.md)  
Implementation Phase: Phase17–19 — Sensor Agent 설치, Victim Agent 연결 변경, 새 실제 EVE 연계  
Test: 새 양성/음성 ICMP 각3왕복·양단 PCAP·EVE3/0·Manager 원문3줄·동일 Indexer/Dashboard API 문서 연결  
Scenario: `siem-pos-20261124-01` / `siem-neg-20261124-01`; Manager 관측 `siem-live-20261124-02`  
Timestamp: 실제 양성 패킷 2026-11-24T08:59:09–11 UTC, 음성09:00:43–45, Manager 수집09:02:05.952645; API Agent 스냅샷08:50:26.907490 및09:13:58.717490  
Component: Suricata8.0.6 AF_PACKET ens38 → Sensor Agent4.14.7 → Wazuh Manager4.14.7  
Expected: TEST marker 요청3개의 새 EVE가 Sensor001을 통해 Manager rule100120/level3 경보3건으로 연결; NOPE marker는 대상 EVE0건  
Actual: 정확히3/0, Manager 새 대상 경보3건·추가 대상0건. `full_log`의 UTF-8 bytes가 실제 EVE 원문에서 LF 하나만 뺀 bytes와 세 건 모두 일치  
Result: **PASS — 이 새 정상 마커 세 이벤트의 실제 전달·검색 연결 범위**  
PCAP: 아래 실제 원본4개, 각756bytes·완전한6프레임·tcpdump captured6/filter6/drop0  
Rule: [Suricata9039001/rev1](../../suricata/rules/9039-lab-validation.rules) → [Wazuh100120/level3](../../wazuh/rules/local_rules.xml), 진단용 BENIGN 분류  
Incident / Verdict: 해당 없음 / **BENIGN**  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 원문과 패킷 연결

[eve-canary.jsonl](eve-canary.jsonl)은 실제 새 EVE3줄만 선택한2861bytes이며 SHA는 `d641c99c3182c341a584cad2ac0b3e5b78c2fd70b375440cf0bcf9ea9dcce947`다. [manager-canary.jsonl](manager-canary.jsonl)은 대응하는 Manager 원문3줄7660bytes이며 SHA는 `04ea5a162ded71d7b15f36dcbb3955fc709b12b463ce327070e18e07baadcd96`다. 두 파일 모두 필드를 재작성하지 않고 원본 LF bytes를 보존했다.

[pipeline-correlation.json](pipeline-correlation.json)에 각 ICMP49330/seq1–3의 frame SHA→EVE line SHA→Manager raw line SHA/alert ID→동일 검색 문서 ID를 기록했다. [EV-SIEM-001](../EV-SIEM-001/metadata.md)은 실제 Indexer와 Dashboard HTTPS 검색 API의 동일3문서 검증을 연결한다. 브라우저 화면을 관측했다는 의미는 아니다.

| 실제 공개 PCAP | SHA256 |
|---|---|
| [positive-sensor.pcap](positive-sensor.pcap) | `3d971026b7d31ceb17f36798b08a2db3dee5ca679b40f371dbb8ff0114d9d31f` |
| [positive-victim.pcap](positive-victim.pcap) | `260b7339b1ea11a9fff56d78ea3c603f3a0a7df5e1840d46cb21bee589307554` |
| [negative-sensor.pcap](negative-sensor.pcap) | `6f6e5a6df3994c5189eba2064eb54d21242f300c940844c802d364a50838fb44` |
| [negative-victim.pcap](negative-victim.pcap) | `ea1fbc55cd831f276d7d0203f90d0613e82269a4cc0c0a2da19e4df5371c21c9` |

PCAP은 원격 원문 envelope의 base64를 그대로 복원했다. remote/local/public SHA, strict record·EOF·checksum, gateway BLUE↔victim의 제3자 unicast L2, payload·seq를 대조했다. 양쪽 READY 후 probe GO, FINISHED 뒤1.2초 drain 후2초 이내 STOP도 실제 supervisor에서 확인했다. 가공·수리·합성 PCAP이 아니다.

## Agent와 수집 경계

[agent-preparation.json](agent-preparation.json)은 Sensor의 정확한4.14.7-1 신규 설치와 Victim의 기존 Agent 재설치 없이 `10.77.10.30`→`10.77.10.10` 연결 변경을 구분한다. private 설정·등록 키 백업, 구성 검증, 소유 Agent 재시작, 원래 IP/route·센서 무L3/forward0 보존을 확인했다. 키나 비밀번호는 공개하지 않는다.

[agent-status.json](agent-status.json)의08:50 API 스냅샷과 [agent-status-final.json](agent-status-final.json)의09:13 스냅샷에서 Sensor001=`10.77.10.20`, Victim002=`10.77.30.20`이 각각 Wazuh4.14.7 Active였다. 연속 무중단·미래 상태를 주장하지 않는다. 서비스의 MainPID0만으로 실행 여부를 추정하지 않고 실제 agentd/logcollector PID와 별도 Manager API를 사용했다.

Sensor는 JSON localfile과 `only-future-events=yes`를 사용한다. 앞선 EV-SURI-002의 옛 이벤트를 재전송하지 않고 Agent 기동 후 새 트래픽과 byte checkpoint로 시험했다. EVE383115bytes·50개 새 줄 중3줄만, Manager60087bytes·51개 새 줄 중3줄만 공개했다. 나머지47/48줄은 제외했으므로 전체 append 범위 SHA를 호스트에서 독립 재계산했다고 주장하지 않는다.

Manager의 실제 `alerts.json`과 날짜별 alias는 동일 device/inode의 정상적인 두 hardlink였다. 처음 한 링크만 허용하던 수집기는 BLOCKED로 보존했고, R02는 정확한 날짜 alias·두 링크·동일 identity를 읽기 전후 검증했다. 임의 hardlink를 허용하거나 원본 로그를 변경한 것이 아니다.

등록 시1515 서버 인증서 검증은 별도 **NOT VERIFIED**다. 새 API CA가 다른 등록 서비스의 인증서까지 검증한다고 간주하지 않는다. 실제 전달·Manager 확인 결과와 이 보안 범위를 분리한다.

## Gate / 다음 단계

GATE-WAZUH-01의 두 Agent Active 스냅샷과 동일 새 EVE→Manager 전달은 위 범위에서 PASS다. GATE-SIEM-01의 API 검색 범위는 다음 증거에 분리했다. **브라우저 UI 시각 확인, 실제 공격 시나리오·조사·ATT&CK·오탐/튜닝·GATE-E2E-01 및 전체 완료는 BLOCKED**다. 캡처 당시 VALIDATION 인수와 이후 ONLINE 복구는 별도 시점의 근거로 구분한다. [summary.json](summary.json)과 [artifact-manifest.json](artifact-manifest.json)에 원문 참조와 SHA를 보존했다.
