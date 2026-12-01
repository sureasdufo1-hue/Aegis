# 제한된 Lab 정찰·정상 대조군 검증 계획

기준일: 2026-11-24 (Asia/Seoul). 실행 상태: **IMPLEMENTATION IN PROGRESS**. 개별 시험은 실제 결과에 따라 PASS/FAIL/BLOCKED로 판정한다.

후속 실측: [실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)과 [EV-TUNE-002](../../evidence/EV-TUNE-002/metadata.md)에서 실제 오분류3건, 수정 및 새 live 대조 시험을 확인했다. 아래 내용은 **실행 전 계획의 기대값과 중단 조건**을 보존한 것이며, 결과는 해당 실행 기록을 따른다. 단일 시험 인수와 전체 프로젝트 완료를 구분한다.

승인 ADR-013·ADR-014와 AGENTS.md의 단계·증거 계약을 유지한다. 초기 인증서 경고와 Loading 관측은 보존했고, 사용자 직접 로그인 이후 별도 브라우저 창에서 기존 실측3건의 원문·문서 ID 대조를 완료했다([EV-SIEM-002](../../evidence/EV-SIEM-002/metadata.md)). 아래 기대값은 실행 결과가 아니다. [실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)의 각 선행 조건이 통과한 시험만 진행한다.

## 고정 범위와 선행 조건

- 대상은 `10.77.20.20 → 10.77.30.20` 한 쌍이며, TCP 목적지 포트는 `22,80,443`으로 제한한다. 공개 주소 탐색·인증 시도·취약점 실행·악성코드 실행은 포함하지 않는다.
- VMware 기존 네 역할·3개 zone·고정 주소·무L3 monitor·passive IDS와 Suricata8.0.6, Snort3.12.2.0, libDAQ3.0.27, Wazuh4.14.7, ATT&CK19.2를 유지한다.
- Dashboard에서 기존 실측 문서3건의 ID·Agent·SID·시간·원문을 확인하고 화면 증거를 확보한다. API 응답을 화면 증거로 대체하지 않는다.
- 새 주소/MAC/route/monitor 상태, 실제 engine/Agent 버전, 로드된 규칙·구성 SHA와 중복 SID를 확인한다. 저장소의 규칙 존재를 runtime 로드로 해석하지 않는다.
- 규칙 변경 전 실제 원본·메타데이터·정확한 원복 대상을 보존한다. Suricata `-T`, Snort `-T`, Manager `wazuh-analysisd -t`를 해당 변경 전에 검증한다.
- 공식 패킷 시험은 Gateway·Sensor의 VALIDATION finalized/armed=false, 외부 웹 거부, 현재 관리 경로·망 경계가 확인된 상태에서만 시작한다. Gateway의 invalid DROP을 완화하지 않는다.

## 시험 케이스

| 케이스 | 제한된 입력 | 사전 기대값과 해석 |
|---|---|---|
| UI-01 | 기존 실측 이벤트3건 검색 | 실제 화면과 원문·문서 ID 일치. 경고/로그인 미해결 시 BLOCKED |
| FW-NULL-01 | NULL TCP 최대3개, 각 포트1개 | 현재 invalid DROP 정책의 경계 시험 후보. 실제 counter·패킷 관측 전 차단 성공을 단정하지 않음. Sensor0건만으로 방화벽 PASS 판정 금지 |
| SYN-CONTROL-01 | SYN2개, 서로 다른 승인 포트 | 후보 SID9000005의 경보0건. 시험 사이10초 창이 섞이지 않도록 최소11초 분리 |
| SYN-POSITIVE-01 | SYN3개, 승인 포트 각1개 | 후보 Suricata `threshold:type both,track by_src,count3,seconds10`의 경보1건. 실제 패킷3개와 경보1개를 구분 |
| DIAGNOSTIC-01 | 고정 ID·무해한 마커의 ICMP3왕복 | 기존 SID9000020/rev2의 진단 이벤트. Wazuh100101/T1046으로 분류되는지는 실제 EVE·Manager로 재현한 후 판단 |
| RETEST-01 | 보존한 같은 PCAP + 새 live 대조 시험 | 실제 오분류 수정 시 진단의 잘못된 정찰 판정 제거와 SYN 탐지 유지를 모두 확인 |

SYN SID9000005는 후보이며 실제 중복 확인·문법 검사·로드 검증 전 배포된 규칙이 아니다. 기존 NULL SID9000001을 Gateway 밖에서 재주입하거나, 방화벽 예외를 열어 통과시킨 결과로 승인 경로의 탐지를 주장하지 않는다. 새 SYN 규칙도 연결 빈도의 관측 신호이며 침해 성공·특정 도구·악성 의도를 증명하지 않는다.

Suricata8.0.6의 `threshold both`는 임계치와 빈도 제한을 결합한다([공식 문서](https://docs.suricata.io/en/suricata-8.0.6/rules/thresholding.html)). Snort3의 `detection_filter`는 임계치를 **초과**하는 매치에 대한 조건이므로([공식 문서](https://docs.snort.org/rules/options/post/detection_filter)), 문자열을 그대로 복사해 두 엔진의 의미가 같다고 가정하지 않는다. native 설정 검사와 같은 PCAP의 실제 결과로 비교하고 차이를 기록한다.

## 실측과 조사 인수

1. 새 EVE·Manager의 완전한 줄 경계와 source identity를 고정한 뒤 양단 capture READY를 확인한다. 고유 source port/IP ID/ICMP ID로 각 케이스를 구분한다.
2. 정해진 수량만 전송하고 수신 배수 시간을 둔 뒤 캡처를 종료한다. 원본을 수정하지 않고 전체 EOF·record 길이·SHA-256·주소·포트·TCP flags·시각·drop을 확인한다. checksum offload가 의심되면 관측 근거와 검사 범위를 기록하며 패킷을 고쳐 숨기지 않는다.
3. EVE packet bytes를 원본 PCAP frame과 일대일 대조한다. SID/rev·flow·원문·Agent001·Manager 경보 ID·Indexer/Dashboard 문서 ID를 연결한다. 동일 SID의 예상 밖 이벤트와 음성 관측 창도 검사한다.
4. 같은 원본 PCAP을 실제 Sensor의 pinned Snort에서 분석한다. 파서 fixture 성공이나 다른 합성 PCAP 결과로 대체하지 않는다.
5. 타임라인→주소/포트→signature/SID→Raw EVE→PCAP→룰→관련 이벤트→ATT&CK→판정→권고를 연결한 조사서를 작성한다. T1046은 기준19.2의 **Discovery** 전술에 속하며 실제 다중 포트 관측 후에만 매핑한다.

### 실제 첫 캡처 이후의 방향 명시

최초 SYN2 대조군에서는 Sensor 원본6개 frame의 IPv4/TCP checksum이 모두 유효했으나 Victim 송신 frame 검사에서 중단됐다. Victim `ens33`의 `tx-checksumming: on`, `tx-checksum-ip-generic: on`을 읽기 전용으로 확인했다. 실패 원본은 보존한다.

재시험은 **Victim `tcpdump -Q in` 수신 방향만**, **Sensor는 기존 양방향**으로 명시한다. Victim의 모든 수신 frame을 Sensor의 같은 방향 frame과 원문 그대로 대조하고, 응답은 Sensor의 원본 wire 관측으로 분석한다. 두 캡처의 총 record 수가 다를 수 있으며 이를 손실로 단정하거나 같은 수라고 보고하지 않는다. 모든 수집 record의 checksum 검사·전체 EOF·해시를 유지한다. PCAP bytes를 수정하거나 checksum 검사를 해제하거나 NIC offload 설정을 바꾸지 않는다.

## 튜닝과 종료

계획 당시 source의 Wazuh100101 `^9000`은 진단9000020도 정찰로 분류할 수 있었다. 계획 시점에는 source 검토 결과였으며 실측 오탐이 아니었다. 실제 오분류 확인 후에만 정찰 SID 범위를 좁히고 진단 이벤트를 별도 정보 경보로 보존하는 후보를 적용한다는 조건을 두었다. canary100120은 유지한다. 기존 정상·공격 PCAP, native 검사, 정상/공격 live 재시험과 전후 원문이 모두 있어야 해당 튜닝 범위를 PASS로 판정한다. 오탐이 없으면 개선 수치를 만들지 않는다. 실제 결과는 위 후속 실측 링크를 따른다.

종료 시 ONLINE과 관리 연결·정기 작업·버전 pin을 확인하고 이번 작업 소유 프로세스·터널만 정리한다. 각 Phase Result는 PASS/FAIL/BLOCKED와 실제 증거·변경·원복·Git 상태를 별도로 기록한다. 전체 E2E·release는 단일 사례의 성공으로 승격하지 않는다.
