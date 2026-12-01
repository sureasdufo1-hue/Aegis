# EV-SIEM-003 — 재기동 후 새 정찰·정상 진단의 동일 SIEM 이벤트 검증

Evidence ID: EV-SIEM-003
Requirement: AGENTS.md14·17·18·28; 같은 실제 EVE가 Agent→Manager→Indexer→Dashboard 검색 API에 이어지는지 확인.
Design: 승인 ADR-013·ADR-014, passive VMware sensor/AF_PACKET, 고정 Suricata8.0.6·Wazuh4.14.7. 아키텍처·버전 변경 없음.
Implementation Phase: 운영 검증 후속, Phase19의 새 사례 연동과 Phase20 검색 API 범위.
Test: fresh recon-ops-syn-pos-20261124-01, recon-ops-diag-20261124-01.
Scenario: 승인 Lab10.77.20.20→10.77.30.20의 제한 SYN·정상 ICMP 대조군. 프로그램으로 만든 무해한 test 입력을 실제 망·센서로 관측했으며 JSON 주입·replay를 수행하지 않음.
Timestamp: 원본 양성 EVE2026-11-24T15:01:45.047198+0000; Manager2026-11-24T15:01:46.950+0000. 진단의 각 원본 시각·수집 시각은 correlation/source-windows에 보존. Publication 2026-11-24T15:24:04.074516+00:00; UTC를 기준으로 기록하며 KST 날짜는 다음 날일 수 있음.
Component: Sensorens38/Agent001 soc-sensor, canonical Wazuh Manager·Indexer·실제 Dashboard 검색 API.
Expected: SYN1건100101/level6/T1046, 정상 진단3건100121/level3/실제 MITRE 필드 없음; 같은 원문·packet·flow·경보/문서 ID.
Actual: 새 양성1·진단3건에서 위 일치와 실제 MITRE 상태, 전후 Manager daemon 연속성을 확인.
Result: PASS — 명시한4건의 동일 이벤트 및 API 검색 검증 범위.
PCAP: 별도 부모 소유의 실제 PCAP→EVE correlation 전체 SHA를 source-index에 참조. 이 폴더는 PCAP·carving·native Snort·ONLINE 복원을 새로 실행하거나 인수하지 않음.
Rule: Suricata9000005/rev1·9000020/rev2, Wazuh100101/level6·100121/level3. 이번 발행/observer는 규칙을 수정하지 않음.
Incident / Verdict: 허가된 Lab 검증; SYN은 의도한 정찰 탐지, 정상 ICMP는 BENIGN 정보 이벤트. 실제 침해 주장 없음.
ATT&CK: SYN T1046; 정상 진단은 매핑하지 않음.
Git Commit: 새 commit 없음. 원본 자료의 hash로 식별.

## Phase Result

Phase: 새 SYN1·정상 진단3의 EVE→Manager→Indexer→Dashboard 검색 API 대조

Status: PASS

### Completed

- 새 부팅·Agent CA 적용 뒤 만든 fresh checkpoint를 사용했다. 실제 EVE raw line의 UTF-8 bytes에서 마지막 LF 한 바이트만 제외한 값이 Manager full_log와 정확히 같다. Manager 원문 line과 packet SHA·정수 flow ID도 대조했다.
- [4개 실제 문서](selected-documents.json)의 인덱스·문서 ID·Manager alert ID와 원문이 Indexer 및 Dashboard 검색 API 양쪽에서 일치했다. full CA·hostname·leaf와 기본값이 아닌 인증을 확인한 원본 결과를 참조한다. 새 문서의 브라우저 화면은 NOT VERIFIED다.
- [실제 MITRE 별도 조회](explicit-mitre.json)는 rule.mitre를 양쪽 API에 명시적으로 요청했다. 양성은 T1046, 진단3개는 실제 필드 부재다. 원래 projection이 해당 필드를 생략했다는 이유로 부재를 추정하지 않았다.
- [Manager 연속성](manager-continuity.json)은 전체 before/after identity가 같다. container·PID/start ticks·boot·UID·comm·argv0·cgroup·설치 binary·설정/규칙 bytes가 연속임을 확인했다. 커널 /proc/PID/exe 포인터는 PermissionError13으로 NOT VERIFIED이며 argv0를 exe 증명으로 바꾸지 않았다.

### Runtime Values

| 사례 | 관측 건수 | Suricata | Wazuh | 실제 저장 MITRE |
|---|---:|---|---|---|
| SYN 양성 | 1 | 9000005/rev1 | 100101/level6 | T1046 |
| 정상 ICMP 진단 | 3 | 9000020/rev2 | 100121/level3 | 필드 없음 |

센서의 당시 실제 Suricata PID1312/ens38과 config·rule hash는 [source windows](source-windows.json)에 기록했다. Manager continuity의 guest uid는 proc directory owner이고 실제 process UID는 독립 Docker-top 값이다.

### Tests

[correlation.json](correlation.json)은 각 raw line·full_log·packet·flow·문서를 일대일로 연결한다. 선택 원본 [SYN EVE](syn-eve.ndjson)·[SYN Manager](syn-manager.ndjson), [진단 EVE](diagnostic-eve.ndjson)·[진단 Manager](diagnostic-manager.ndjson)는 재직렬화하지 않은 실제 bytes다. 합성 회귀 fixture를 runtime PASS로 사용하지 않았다.

전체 혼합 append range에는 공개하지 않은 다른 line이 있다. 원 수집기의 range hash/EOF/identity guard와 선택 line hash를 구분한다. 이 발행이 전체 EVE·Manager 로그 범위를 독립 재해시하거나 분석했다고 주장하지 않는다.

### Evidence

[Source index](source-index.json)는 기존8개 실제 원본과 별도 EVE·fresh checkpoint·상위 PCAP correlation을 전체 SHA로 연결한다. [Manifest](artifact-manifest.json)는 공개 파일 전체 bytes·SHA를 기록한다. [Agent CA·자동 시작](../EV-WAZUH-005/metadata.md)과 [당시 중간 서버 CA](../EV-WAZUH-004/metadata.md)는 봉인 그대로 유지했다.

### Issues

새 문서의 browser rendering, negative Manager/Indexer0건, 커널 executable 포인터 attestation은 NOT VERIFIED다. 음성 사례의 PCAP/EVE0은 부모의 별도 증거이며 SIEM0으로 확대하지 않는다. 기존 [브라우저 검증002](../EV-SIEM-002/metadata.md)의 과거3건을 새4건의 UI 증거로 재사용하지 않는다.

### Changes

선택 공개 증거만 새 폴더에 기록했다. 원격 조회·패킷·이벤트 재전송·service/policy/VM·capability·namespace 변경 없음. 일반 workload·전체 rule catalogue·전체 E2E·release를 인수하지 않는다.

### Git

Branch: 기존 작업 환경 유지. Commit: 새 commit 없음. SHA: 원본/공개 artifact hash로 식별.

### Gate

Gate: 새1+3건 동일 SIEM 이벤트와 Dashboard 검색 API.
Result: PASS. 전체 GATE-SIEM-01·GATE-E2E-01·Final Release는 이 선택 증거 하나로 승격하지 않음.

### Next Phase

부모가 소유한 ONLINE·운영 복원·전체 검토와 별도로 필요한 새4건 browser 검증을 수행한다.
