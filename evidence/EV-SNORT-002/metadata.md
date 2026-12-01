# EV-SNORT-002 — 동일 실측 PCAP의 센서 native Snort 오프라인 교차 검증

Evidence ID: EV-SNORT-002  
Requirement: AGENTS §13/17/18 — pinned Secondary IDS, 구성 검증, 동일 PCAP·경보·규칙 연결  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [실제 Suricata EVE](../EV-SURI-002/metadata.md), [원본 PCAP](../EV-PCAP-002/metadata.md)  
Implementation Phase: Phase13–14의 센서 native 배치 및 오프라인 canary 검증  
Test: native loader·libDAQ API·버전·pcap DAQ·`-T` 후 동일 양성/음성 PCAP 각6프레임 분석 및 원문 경보 대조  
Scenario: `snort-offline-20261124-01`; 입력 `suri-pos-20261124-01` / `suri-neg-20261124-01`  
Timestamp: 실제 분석 2026-11-24T08:19:04.660211–08:19:07.452343 UTC; 경보의 07:34:02–04는 앞서 수집한 PCAP의 시각  
Component: soc-sensor native Snort3.12.2.0 / libDAQ3.0.27 / glibc2.39, libc6 `2.39-0ubuntu8.12`  
Expected: TEST marker echo 요청3개는 SID9199001/rev1 경보3건, NOPE marker 대조군은 해당 경보0건  
Actual: 양성3·음성0. 양쪽 실제 입력 모두 received6/analyzed6이며 ICMP49330/seq1–3·pkt_num1/3/5·timestamp second·64바이트 payload가 원본 PCAP과 일치  
Result: **PASS — 이 native 버전·단일 정상 마커 규칙·동일 실측 PCAP 두 개의 교차 검증 한정**  
PCAP: [양성 sensor 원본](../EV-PCAP-002/positive-sensor.pcap), [음성 sensor 원본](../EV-PCAP-002/negative-sensor.pcap); 새 PCAP이나 합성 이벤트를 만들지 않음  
Rule: [repository source](../../snort/rules/9199-lab-validation.rules), [동일 공개 사본](canary.rules), 실제 [inline Lua 구성](snort-canary.lua); SID9199001/rev1  
Incident / Verdict: 해당 없음 / **BENIGN** — 승인된 Lab 연결 시험 마커  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

## 실제 실행 근거

빌드 컨테이너에서 실행된 smoke 결과와 센서 실행을 구분했다. 센서의 새 전용 prefix `/opt/soc-lab/snort-3.12.2.0`에서 **34개 ELF의 native loader 해석**과 libDAQ API3.0.27, Snort3.12.2.0, pcap readback DAQ를 확인했다. 실제 구성 검증은 규칙1개·경고0건으로 성공했다. 42개 native 명령은 모두 exit0이며 [native-validation.json](native-validation.json)에 실제 argv·출력 SHA·판정을 보존했다.

아래는 센서에서 읽어 온 **원본 bytes**다. 재직렬화한 예시나 생성한 터미널 화면이 아니다. 선택 수집기의 bytes/SHA 및 최초 native 보고서의 출력 SHA를 각각 대조했다.

| 원본 공개본 | 확인 내용 |
|---|---|
| [version.txt](version.txt), [daq-api.txt](daq-api.txt), [daq-list.txt](daq-list.txt) | 정확한 버전과 pcap readback 지원 |
| [config-test.txt](config-test.txt), [snort-canary.lua](snort-canary.lua) | 실제 `-T` 성공과 정확한 분석 구성 |
| [positive.txt](positive.txt), [negative.txt](negative.txt) | 양쪽 received6/analyzed6, 양성 alerts3 |
| [alerts-canary.jsonl](alerts-canary.jsonl) | 양성 경보 원문3줄, 1350bytes, SHA `75cd6d3fdd3ae941883a1a3acc5ee6b5a03c5a7e08a7c9b8bd401556ccb4dadc` |

[summary.json](summary.json)은 Snort 원문 각 줄→동일 ICMP payload→실제 PCAP frame→Suricata EVE 원문을 연결한다. Suricata9039001은 실제 AF_PACKET live 탐지3/0이고, Snort9199001은 **그때 보존한 PCAP의 오프라인 분석3/0**이다. Snort를 실시간 Primary IDS로 바꾸거나 새 트래픽을 발생시킨 시험이 아니다.

| 입력 | SHA256 | Suricata 대상 SID | Snort 대상 SID |
|---|---|---|---|
| 양성756bytes·6프레임 | `97c7bdf69d53842b51acc6499b01a9007f547f763e70d429c86871ab33b348da` | 3 | 3 |
| 음성756bytes·6프레임 | `ea0f8dcc0869d5916c675c7afcbd44813bfbe6885d64c471372faaedbb6f5577` | 0 | 0 |

실제 Lua SHA는 `48aa7f1d316d31c34f5bd37240c4556e3ff7c52dfd13142cc38f7e26cde77d45`다. 원래 inline RULE 문자열 SHA는 `2fde08d8dc2e437562ce288acfe45ad59016cc72f56f7f37bdf3ec8735c788eb`이며, repository/public `.rules`는 **동일 ASCII 문자열 뒤 LF 하나만 추가**하여 SHA `10dde327cf72836f7e64cae8dae6dc130ff9899b17d1386e5052fe227a9cd25c`다. 탐지 조건을 바꾼 것이 아니다. canonical Snort 소스11개/고유 SID11개/ERROR0을 확인했다.

## 빌드·배치와 실패 기록

성공한 compile02의 컨테이너 exit0/OOMKilled=false 및 별도 host 번들 검증을 먼저 확인했다. archive는10253030bytes, SHA `939f7ad49809a3e0bda9049b9ff92685d53978d146bf12509259dcc9cdde4412`, manifest SHA는 `5f21c86f3e7136176b2304816e50cd0f5ebc04864b6649ad52b9e0c2c6316997`다. 그 자체를 센서 실행 PASS로 삼지 않았고 위 native 시험을 별도로 거쳤다.

첫 compile01은 `snort-configure`에서 `LIBLZMA_LIBRARY-NOTFOUND`로 exit1, 기록상 **BLOCKED**다. builder에 필요한 정확한 liblzma-dev 의존성만 보완했으며 이 Snort 배치에서 센서에 빌드 도구나 APT 변경을 적용하지 않았다.

첫 native 배치도 **BLOCKED**로 보존했다. `tarfile.data_filter`가 `bin/appid_detector_builder.sh`의0555를0755로 바꿔 엄격한 mode 검사가 중단됐다. bytes/hash는 같았고 final prefix는 생성되지 않았다. 새 R03 배치기는 경로·링크·소유권 필터를 유지하면서 사전 검증한 원래 mode만 복원했다. 기존 실패 stage/report와 원래 배치기 SHA `04e39de8…`를 지우거나 PASS로 바꾸지 않았다. 성공한 새 배치기의 SHA는 `340285668422b13e94968b6039cf6a7ae944b7c7db13de8b056282d0b4d48858`다.

원본 실행·선택 수집·실패 자료는 ignored `runtime/snort-build-2026-11-24/` 및 `runtime/suricata-integration-2026-11-24/snort-native-selected-files.json`에 남기고, 공개본과 연결되는 전체 파일 SHA를 summary에 기록했다. full archive·라이브러리·빌드 로그 전체는 공개하지 않았다.

## Gate / 다음 단계

GATE-SNORT-01의 pinned native 버전·DAQ·구성·동일 PCAP canary 교차 검증은 위 범위에서 PASS다. 전체 repository 규칙, 공격 시나리오·오탐/튜닝·성능 검증으로 확대하지 않는다. **Wazuh/SIEM/E2E와 전체 프로젝트 완료는 BLOCKED**다. 다음은 이미 보존한 같은 Suricata 이벤트의 Agent→Manager→Indexer→Dashboard 연결을 별도 실제 증거로 검증하는 단계다.
