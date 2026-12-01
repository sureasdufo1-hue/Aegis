# Suricata → EVE → Wazuh 실측 검증 기록

기준일: 2026-11-24, Asia/Seoul. 상태: **IMPLEMENTATION IN PROGRESS**.
승인 [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)·[ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)와 고정 버전을 유지한다. 무해한 canary의 연결 증명과 전체 공격 탐지·튜닝·E2E 인수를 구분한다.

## Phase Result

Phase: 9–12, Suricata 구성·benign canary live 탐지·EVE·원본 PCAP
Status: **PASS — 아래 시험 범위 한정**

### Completed

- Sensor의 Suricata **8.0.6**을 유지하고 HOME_NET을 `10.77.30.0/24`, AF_PACKET을 무L3 `ens38` 하나로 정합화했다.
- managed rules와 승인 SID `9039001/rev1`의 canary를 로드했다. 기존 legacy custom 파일은 보존하고 로드 대상에서만 제외했다.
- 설정 검사를 통과한 뒤 재시작했다. 실제 SC 응답에서 `ens38` 한 개와 새 프로세스를 확인했다.
- 실제 양성·음성 ICMP 각3왕복을 victim/sensor 양단에서 캡처하고 원본4개 SHA·전체 record·checksum을 검증했다.
- 신규 EVE 원문3줄의 packet bytes를 실제 양성 요청3개와 일대일 대조했다. 음성 요청의 해당 SID 경보는 관측 창에서0건이다.

### Runtime Values

- 실제 탐지 프로세스 PID: `110414`; 실제 설정 SHA: `a42523530b941c8da9afb9a542863ee0fe04a7e54c136d3161cdf46ad9b95d3c`.
- 경로: `/var/log/suricata/eve.json`, inode82/device64512; 신규 범위200944013–201142504, 198491bytes/31개 완전한 줄.
- 공개 범위는 해당 canary3줄/2858bytes와 PCAP4개/3024bytes다. 다른28줄과 전체 대형 EVE는 공개하지 않았다.
- 모니터 NIC는 IP 없이 유지한다. 실제 source/destination은 `10.77.20.20`/`10.77.30.20`이다.

### Tests

- 실제 Suricata `-T --init-errors-fatal`: PASS.
- 실제 AF_PACKET/SC 인터페이스 확인: PASS.
- 양성 SID9039001 3건·음성0건, 실제 frame/ICMP ID/sequence/SID/rev 대조: PASS.
- 각 PCAP6records/756bytes, captured/filter/drop=6/6/0: PASS.
- 일반 웹 접속 복귀 후4대의 HTTPS200 및 TLS 검증 결과0 확인: PASS. 양쪽 ONLINE finalized/armed=false를 확인했다.

### Evidence

- [EV-SURI-002](../../evidence/EV-SURI-002/metadata.md): 실제 canary 원문·구성·EVE/packet 연결.
- [EV-PCAP-002](../../evidence/EV-PCAP-002/metadata.md): 실제 양성/음성 원본4개와 SHA.
- 상세 private runtime 원문은 `runtime/suricata-integration-2026-11-24/`에 보존하며 Git에 포함하지 않는다.

### Issues

- 초기 적용의 SC 소켓 권한 문제는 원복 뒤 제한된 `/run/suricata` tmpfiles 설정으로 보완했다. 재부팅 후 동작은 NOT VERIFIED다.
- 최초 파생 JSON 검증 FAIL은 PowerShell의 날짜 문자열 정규화로 발생했다. 원문/실패를 보존하고 Python exact 추출을 별도로 검증했다. 숫자 손실은 확인되지 않았다.
- 전체 EVE 범위 SHA는 수집기 관측값이다. 미공개28줄을 받지 않았으므로 호스트에서 전체 범위 SHA를 독립 재산출했다고 주장하지 않는다.

### Changes

승인된 주소·VM 역할·패시브 IDS 구조·고정 버전은 유지했다. 새 repo 룰은 `suricata/rules/9039-lab-validation.rules`이며 공격·ATT&CK 기법을 의미하지 않는다.

### Git

Branch: main
Commit: 신규 커밋 없음; 기존 작업 트리 변경 보존
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: Suricata 구성/해당 benign canary 탐지→EVE→PCAP 연결
Result: PASS

전체 GATE-DETECT-01·공격 커버리지·튜닝·Wazuh/SIEM/E2E는 이 결과로 승격하지 않는다.

### Next Phase

같은 실제 PCAP을 Sensor의 Snort3.12.2.0/libDAQ3.0.27에서 오프라인 검증한 뒤, Wazuh4.14.7의 Agent→Manager→Indexer→Dashboard에서 같은 신규 이벤트를 추적한다.

## Phase Result — Snort native 오프라인 검증

Phase: 13–14
Status: **PASS — 동일 실측 PCAP 두 개의 단일 canary 검증 한정**

### Completed

호스트의 별도 빌드 환경에서 고정 소스를 빌드한 뒤 Sensor의 새 전용 경로에 배포했다. 실제 Sensor에서 native loader·DAQ API·버전·설정 검사를 실행하고, 앞선 Suricata 시험과 같은 원본 PCAP을 분석했다. Sensor에는 빌드 도구나 OS 업그레이드를 배포하지 않았다.

### Runtime Values

Snort3.12.2.0 / libDAQ3.0.27, `/opt/soc-lab/snort-3.12.2.0`, 실제 guest glibc2.39. 시험 시각은08:19:04–07 UTC다.

### Tests

34개 ELF의 native loader 검사, libDAQ API3.0.27, Snort 버전, pcap DAQ, `-T`, 양성3/음성0 및 각 received6/analyzed6를 확인했다. SID9199001/rev1의 경보 원문과 동일 PCAP의 요청·payload가 일치한다.

### Evidence

[EV-SNORT-002](../../evidence/EV-SNORT-002/metadata.md)에 실제 native 명령·경보·구성·PCAP 연결을 보존했다.

### Issues

최초 빌드 의존성 누락과 tar 해제기의0555→0755 권한 변경으로 중단된 시도는 보존했다. 빌드 환경에만 필요한 개발 패키지를 추가하고, 안전한 tar 필터와 검증된 원래 권한을 함께 유지한 새 경로에서 재검증했다. 메모리 부족 시 소유 빌드만 정지하고 clean WSL 캐시 회수·예산 확인 후 재개했다.

### Changes

Secondary IDS의 오프라인 역할과 고정 버전을 유지했다. 실시간 Snort 캡처나 시스템 라이브러리 교체는 수행하지 않았다.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 위 기반 HEAD와 동일

### Gate

Gate: 이 두 PCAP과 한 규칙의 Snort native 인수
Result: PASS

### Next Phase

이후 Wazuh를 구성하고 **새로 발생시킨** Suricata 이벤트로 연동을 검증했다. 아래 시험은 기존 EVE를 재주입하지 않았다.

## Phase Result — Wazuh와 새 이벤트 추적

Phase: 15–20
Status: **PASS — 무해한 새 시험 이벤트3건의 연동과 Dashboard 검색 API 한정**

### Completed

- 기존 Wazuh 컨테이너3개를 정지 상태로 보존하고 자동 재시작을 해제했다. 기존10개 데이터 볼륨을 유지하면서 승인된 이름·포트·TLS·비기본 자격증명으로 새4.14.7 프로파일을 기동했다.
- 공식 서명 key→InRelease→Packages→DEB 해시 체인을 검증한 Sensor Agent4.14.7-1을 설치·고정했다. Victim의 같은 버전 Agent는 기존 `10.77.10.30`에서 승인 Manager `10.77.10.10`으로 정합화했다. 설정·키 사본과 네트워크 역할을 보존했다.
- 새 실제 패킷의 EVE3건을 Agent001→Manager 경보100120/level3→Indexer 문서→실제 Dashboard console proxy 검색 API에서 같은 원문·패킷·경보 ID·문서 ID로 확인했다.

### Runtime Values

| 항목 | 실측 값 |
|---|---|
| Wazuh Manager/API·Sensor/Victim Agent | 4.14.7 |
| Manager·Indexer·Dashboard 이미지 | 모두4.14.7, 보존한 immutable image ID와 일치 |
| Sensor / Victim | Agent001 / 002, `10.77.10.20` / `10.77.30.20`, Active |
| Windows 실제 수신 소켓 | `10.77.10.10:1514,1515,443`; `127.0.0.1:55000,9200` |
| 새 시험 | 양성08:59:09–11 UTC, 음성09:00:43–45 UTC |
| SIEM 검색 인수 | 09:05:13 UTC, 동일 문서3개 |
| 최종 Agent 재확인 | 09:13:58 UTC, 두 Agent Active·4.14.7 |

Indexer의 엔진 응답은 실제 node API에서2.19.5다. root API의7.10.2는 활성 호환 응답값이며 Wazuh 이미지 버전 drift로 사용하지 않는다.

### Tests

| 실제 검사 | 결과와 범위 |
|---|---|
| Compose 모델·바인딩·이미지·볼륨 검증 | PASS; 기동 성공으로 연동을 대신하지 않음 |
| Manager 설정 검사·실제 EVE의 룰 시험 | PASS; 후자는 historical logtest replay이며 live 수집 증거와 구분 |
| Indexer·Dashboard 상태 및 CA/hostname 검증 | PASS; green, 새 인증서와 비기본 암호 확인 |
| 기존 암호 거부·새 사용자 인증 | PASS; 비밀과 JWT는 공개·저장소에 넣지 않음 |
| Filebeat 설정·TLS 출력 연결 | PASS |
| 새 live EVE·PCAP 대조 | PASS; SID9039001 양성3·음성0 |
| Manager 경보 | PASS; 같은 새 EVE3건·Agent001·rule100120/level3·ATT&CK 매핑 없음 |
| Indexer와 실제 Dashboard 검색 | PASS; 같은3개 `_index`/`_id`/`full_log`/packet/flow |

### Evidence

- [EV-WAZUH-002](../../evidence/EV-WAZUH-002/metadata.md): 새 EVE3줄·Manager3줄·실제 PCAP4개·Agent 상태.
- [EV-SIEM-001](../../evidence/EV-SIEM-001/metadata.md): Indexer와 실제 Dashboard 검색 API의 동일 문서3개.
- 기존 raw/helper 결과의 `global_gates: BLOCKED`는 독립 도구의 검사 범위 밖 인수를 뜻하며 수정하지 않았다. 위 PASS는 원문 참조와 동일 이벤트 대조를 결합한 **명시된 시험 범위**의 인수다.

### Issues

- Dashboard 브라우저 화면의 시각 검증은 NOT VERIFIED다. 검색 API 결과를 화면 확인으로 표현하지 않는다.
- 1515 Agent 등록의 서버 CA 검증과 전체 복구 시험은 NOT VERIFIED다. API·Indexer·Dashboard의 CA 검증과 혼동하지 않는다.
- Wazuh가 flow ID를 `정수.000000` 문자열로 저장했다. 원본 정수와 무손실 동등함을 float 없이 확인하고 관측 문자열을 보존했다. 최초 문자열 비교 BLOCKED를 숫자 손실로 과장하지 않는다.
- Wazuh의 현재/날짜별 경보 로그는 같은 inode의 정상 hardlink2개다. 확인한 날짜별 경로·inode·link count를 함께 검증했으며 최초 단일-link 가정의 BLOCKED를 보존했다.
- 기존 큰 vulnerability feed의 전체 queue 사본은 용량 상한에서 BLOCKED다. 원본 볼륨은 유지했고 API·etc·Indexer 데이터·Filebeat/설정 및 queue DB/rids의 범위를 명시한 사본을 확보했다. partial 사본은 `I:/SOC-Lab-Recovery/Wazuh-20261124-01/`에 보존하며 전체 복구 사본으로 사용하지 않는다.

### Changes

승인 VM·주소·망 분리·패시브 센서와 고정 버전을 유지했다. Manager의 선택적 취약점 feed와 해당 자산용 indexer connector를 비활성화해 추가 feed 변경을 억제했다. **Filebeat의 경보→Indexer 연동은 별도로 유지·실측했다.** TLS·암호·등록 키는 private ACL 아래에만 둔다. 새 Wazuh 룰100120은 정확한 benign SID9039001만 분류하며 공격·ATT&CK 기법으로 격상하지 않는다.

4대 HTTPS200/인증서 검증0을 재확인한 뒤 Gateway·Sensor를 ONLINE finalized/unarmed로 복귀했다. 두 시스템의 APT timer2개를 원래 active/enabled로 복원했고, 복원 시 IP·경로·nft·서비스와 패키지 목록이 유지됐다. Sensor의8.0.6/4.14.7 hold를 확인했다. 임시 SSH 터널22122/22125/22126은 종료했다.

### Git

Branch: main
Commit: 신규 커밋 없음; 기존 작업 트리 보존
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 이 승인 프로파일의 구성·Agent 연결 및 새 benign 이벤트의 Wazuh/SIEM 연동
Result: PASS

전체 공격 시나리오·탐지 catalogue·조사·오탐 분석·튜닝·E2E·최종 배포/포트폴리오 인수는 이 시험으로 승격하지 않는다. 프로젝트 전체는 **IMPLEMENTATION IN PROGRESS**다.

### Next Phase

승인된 공격 시나리오별 실제 탐지 커버리지와 조사·오탐/튜닝·재시험 증거를 구축한다. 확정 판정은 각각의 실제 검사와 연결된 증거로 별도 인수한다.
