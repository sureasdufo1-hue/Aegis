# 승인된 Lab SYN 탐색과 정상 진단 오분류 조사

Investigation ID: `RECON-CASE-20261124-01`  
Evidence: [EV-ANALYSIS-003](../../evidence/EV-ANALYSIS-003/metadata.md)  
기준일: 2026-11-24, Asia/Seoul  
전체 사례 판정: **BENIGN**  
별도 진단 SIEM 분류 판정: **FALSE_POSITIVE — 3건**

실제로 승인된 Lab에서 생성한 제한된 SYN 패턴이 Suricata·Snort의 조건과 일치했고, 같은 신규 EVE가 Agent→Manager→Indexer→Dashboard 검색 API로 전달됐다. 출발지는 이 프로젝트의 승인된 시험 VM이다. 패턴 매치의 정확성과 행위의 악성 여부를 구분하며, 악성 행위자·침해 성공·계정 탈취를 확정하지 않는다.

## 14단계 조사

| 단계 | 관측·판단과 연결 증거 |
|---|---|
| 1. Timestamp | SYN3개는 UTC `10:33:50.051528`, `.352478`, `.653596`에 Sensor 원본에서 관측됐다. KST는 `19:33:50`이다. 아래 타임라인과 [원본 시각](../../evidence/EV-ANALYSIS-003/timeline.json)을 보존했다. |
| 2. Source IP | `10.77.20.20/soc-attacker`. 고정 주소·MAC·경로를 확인한 승인된 시험 실행이다. 사설 주소를 외부 평판 API로 보내거나 실제 악성 IP로 분류하지 않았다. |
| 3. Destination IP | `10.77.30.20/soc-victim`. 동일 패킷이 Victim ingress와 무L3 Sensor에서 관측됐다. |
| 4. Protocol / Port | TCP SYN만, payload0, 목적지22·80·443에 각1개. 출발지45130·45131·45132, IP ID54530·54531·54532.22·80의 SYN/ACK과443의 RST/ACK이 Sensor에 보존됐다. 포트 번호·TCP 응답만으로 서비스 제품·버전·취약성을 확정하지 않는다. |
| 5. Signature | Suricata `SOC-RECON: Bounded TCP SYN burst observed`. EVE의 category 문자열은 유출·침해의 독립 증거가 아니다. |
| 6. SID | Suricata9000005/rev1, native Snort9100023/rev1. Wazuh100101/level6. ICMP 진단은 별도9000020/rev2·Snort9100001/rev2다. |
| 7. Raw EVE | 세 번째 SYN의 원문1줄을 [선택 EVE](../../evidence/EV-ANALYSIS-003/eve-selected.jsonl)에 그대로 보존했다. flow ID `1962749172518982`, community ID `1:IL73u77Ox319u4d26cwBfqFaimw=`. 전체 대형 로그는 내보내지 않았다. |
| 8. PCAP | SYN Sensor8records/632bytes, Victim ingress5records/404bytes. 모든 보존 record의 EOF·checksum을 검증하고 Victim 전체 ingress↔Sensor 정확한 동방향 부분집합을 whole-frame SHA로 대조했다. [PCAP 원본 해시](../../evidence/EV-ANALYSIS-003/pcap-reference.json), [TRB-010](../09-troubleshooting/TRB-010-VMWARE-TX-OFFLOAD-CAPTURE-DIRECTION.md). |
| 9. Detection Rule | Suricata의 by_src/count3/10초 threshold와 Snort의 해당 SID용 event_filter를 실제 엔진에서 검증했다. SYN2개 경보0, SYN3개 경보1을 같은 실측 PCAP으로 비교했다. [규칙·구성·범위](../06-detection/RECON_SYN_THRESHOLD_COMPARISON_2026-11-24.md). |
| 10. Related Events | 정상 ICMP3왕복의 진단 EVE3건이 Wazuh100101/level6/T1046으로 잘못 분류됐다. 이3건도 같은 원문·패킷·문서 ID까지 추적했으며 SYN 사건과 별도로 판정했다. |
| 11. ATT&CK | 기준19.2의 T1046 / Network Service Discovery / Discovery를 실제 다중 포트 SYN 탐색 행위에 한정해 연결한다. 악성 의도나 Reconnaissance 전술 매핑으로 확대하지 않는다. 정상 ICMP에는 매핑하지 않는다. |
| 12. Verdict | 전체 승인 시험 사례는 **BENIGN**. SYN 조건의 정확한 매치가 검증됐으며 악성 행위자·침해 성공은 확인되지 않았다. 정상 ICMP의 정찰/T1046 분류3건은 **FALSE_POSITIVE**다. |
| 13. Response | 원문·PCAP·규칙·문서 ID를 보존하고 분류 오류 수정을 요청했다. 이 조사에서 VM 격리·IP 차단·예외 허용·방화벽 완화는 수행하지 않았다. |
| 14. Detection Tuning | 실제 오분류를 근거로 진단 SID를 정찰 범위에서 분리하는 Wazuh 후보와 원복을 준비했다. 적용·새 live 양성/진단 재시험은 root의 별도 실행 범위이며 이 조사 스냅샷에서는 **NOT VERIFIED**다. |

## 실제 타임라인과 패킷 연결

아래 날짜는 모두2026-11-24다. 표시한 UTC에9시간을 더하면 KST이며, 호스트 사이의 시계 동기화나 일반 처리 지연 성능을 보증하지 않는다.

| UTC / KST | 실제 관측 | Sensor record / 원문 연결 |
|---|---|---|
| `10:33:50.051528` / `19:33:50.051528` | `45130→22`, SYN, IP ID54530 | record1 |
| `10:33:50.352478` / `19:33:50.352478` | `45131→80`, SYN, IP ID54531 | record4 |
| `10:33:50.653596` / `19:33:50.653596` | `45132→443`, SYN, IP ID54532; Suricata9000005/rev1 | record7 = Victim ingress record5 = Snort 경보 pkt_num7 |
| `10:33:51.852` / `19:33:51.852` | Agent001의 같은 원문을 Manager100101/level6으로 확인 | Alert `1795516431.1380460` |
| `10:37:54.915853` / `19:37:54.915853` | 정상 ICMP type8/code0, ID49520, sequence1 | 진단 EVE9000020/rev2 |
| `10:37:55.917675` / `19:37:55.917675` | 같은 정상 진단 sequence2 | 같은 진단 SID |
| `10:37:56.919914` / `19:37:56.919914` | 같은 정상 진단 sequence3 | 같은 진단 SID |
| `10:38:58.720268` / `19:38:58.720268` | SYN 문서의 Indexer·실제 Dashboard 검색 API 대조 기록 | 동일 문서1개 |
| `10:41:17.754599` / `19:41:17.754599` | 진단3건의 Indexer·실제 Dashboard 검색 API 대조 기록 | 동일 문서3개 |

SYN 경보에 연결된 전체 frame SHA256은 `166f83c581525b2dddcb183b6788599c0a81fd1f57084687570075263f64e27c`다. 같은 EVE 줄의 SHA256은 `8a409f3d5a92ca3e02eff80f4e286c881d9617866abe1ad4aa852c756e64d911`이며, 줄바꿈을 제외한 원문 SHA는 `af49efc6a745fc8f4da085d2855ea6095c972aa25dbb8ac64f81c05d6c5c1b19`다. Manager `full_log`가 이 원문과 바이트 단위로 같고 Indexer/Dashboard의 같은 문서에서도 확인됐다.

## SIEM 문서와 별도 오분류 판정

공통 index: `wazuh-alerts-4.x-2026.11.24`. Agent001 `soc-sensor`, 실제 Wazuh4.14.7이다.

| 실제 EVE | Manager Alert ID | Indexer = Dashboard `_id` | 조사 판정 |
|---|---|---|---|
| SYN9000005/rev1 | `1795516431.1380460` | `WkoeDaIBhpH2XjaZhy8A` | 승인된 시험의 유효한 패턴 매치; 전체 사례 BENIGN |
| 진단9000020/rev2 seq1 | `1795516675.1405642` | `gUoiDaIBhpH2XjaZPC8z` | 정찰/T1046 분류 FALSE_POSITIVE |
| 진단9000020/rev2 seq2 | `1795516676.1407770` | `gkoiDaIBhpH2XjaZQC8b` | 정찰/T1046 분류 FALSE_POSITIVE |
| 진단9000020/rev2 seq3 | `1795516677.1409902` | `g0oiDaIBhpH2XjaZSy_V` | 정찰/T1046 분류 FALSE_POSITIVE |

진단의 Suricata 탐지는 정상 ICMP를 진단 이벤트로 기록한 올바른 동작이다. 오류는 당시 Wazuh100101의 넓은 `^9000` 범위가 진단 SID까지 정찰로 분류한 것이다. [원문 Manager4줄](../../evidence/EV-ANALYSIS-003/manager-selected.jsonl)에는 실제 잘못된 분류도 수정하지 않고 남겼다. [이벤트·문서 연결](../../evidence/EV-ANALYSIS-003/event-document-links.json)로 각각의 packet/full_log 해시를 독립 확인할 수 있다.

Indexer의 flow ID 문자열에 붙은 `.000000`은 원본 정수와 무손실 동등함을 float 없이 확인했다. 필드 문자열의 표시 차이를 사건 분리나 숫자 손실로 오인하지 않았다. 새 문서에 대한 **실제 Dashboard 검색 API**를 사용했으며, 이 문서들의 브라우저 시각 검증은 NOT VERIFIED다. 앞선 canary의 화면 확인을 이 문서들의 화면 증거로 재사용하지 않는다.

## ATT&CK19.2 근거와 한계

고정한 공식 STIX commit은 `6cda5ad8462c79e14fbb872f4e09059b18e0cfc4`다. [공식 원문](https://raw.githubusercontent.com/mitre-attack/attack-stix-data/6cda5ad8462c79e14fbb872f4e09059b18e0cfc4/enterprise-attack/enterprise-attack.json)의19.2 collection과 T1046 객체에서 Discovery 전술을 확인했다. bundle SHA256은 `dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4`다.

관측한 서로 다른3개 포트의 SYN과 응답을 서비스 탐색 행동에 연결한 분석가의 매핑이다. 시험 VM 이름이나 signature만으로 매핑하지 않았다. 정상 ICMP에는 서비스·포트 탐색 증거가 없으므로 ATT&CK 매핑을 하지 않는다. 별도의 악성 행위자 attribution이나 실제 침해를 의미하지 않는다.

## 고정 소스와 미완료 범위

Suricata 실제 구성 SHA `5cad159728ae2788313973366d14c65ef517f02b79d0c7f300c3d0cbe8426020`, 선택 runtime rule SHA `5e2492619ad01db86be8ec23c62fa224b26c3edbec4689a9c174e5ff31a6e070`, 실제 AF_PACKET `ens38`, PID121429를 수집 시점에 확인했다. Snort 구성은 [`recon-validation.lua`](../../snort/config/recon-validation.lua)의 동일 바이트이며8.0.6/3.12.2.0/libDAQ3.0.27/4.14.7 고정 버전을 유지했다.

전체 원문을 공개하지 않은 append 구간의 SHA는 수집기 관측값이다. 미공개 구간 전체를 독립 재계산했다고 주장하지 않는다. 보존한 선택 원문과 PCAP 해시는 독립 대조했다. 전체 네트워크 손실·처리량·다른 공격 시나리오·실제 침해·전체 탐지 catalogue는 이 사례의 인수 범위 밖이다.

새 live SYN·진단 재시험과 튜닝 판정은 [실행 기록](../04-deployment/RECON_VALIDATION_EXECUTION_2026-11-24.md)에 별도 연결한다. 그 증거가 검증되기 전에는 개선율·튜닝 PASS·신규 음성 시험 성공을 선언하지 않는다.

## Phase Result

Phase: 22–23, 승인된 단일 정찰 사례의 조사와 ATT&CK 근거 연결
Status: PASS

### Completed

14단계 조사, 정확한 시간·주소·세 포트·SID/rev·Raw EVE·원본 PCAP·Snort·Manager 경보·Indexer/Dashboard 문서 ID를 연결했다. 승인된 사례 BENIGN과 진단 분류 FALSE_POSITIVE3건을 분리했다.

### Runtime Values

위 고정 버전·주소·PID와 네 문서 ID. 양성 SYN3/경보1, baseline SYN2/경보0, 진단 요청3/진단 경보3.

### Tests

실제 PCAP↔EVE frame/time, EVE↔Manager 원문 바이트, Manager↔Indexer↔Dashboard 동일 문서 대조를 재확인했다. 합성 fixture를 실측 PASS로 사용하지 않았다.

### Evidence

[EV-ANALYSIS-003](../../evidence/EV-ANALYSIS-003/metadata.md), source SHA·선택 원문4쌍·PCAP 참조·타임라인·문서 연결.

### Issues

튜닝 후 새 live 결과는 이 baseline 조사 스냅샷에서 NOT VERIFIED다. 이 새 네 문서의 브라우저 시각 검증·전체 손실·전체 시나리오도 NOT VERIFIED다.

### Changes

로컬 조사서와 제한된 증거 묶음만 추가했다. 게스트·방화벽·VM·모델·서비스·차단 정책은 이 조사에서 변경하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 승인된 단일 사례의 조사·근거 연결  
Result: PASS

전체 GATE-ANALYSIS-01·GATE-TUNE-01·GATE-E2E-01·최종 Release는 이 사례만으로 승격하지 않으며 BLOCKED를 유지한다.

### Next Phase

실측 오분류에 한정한 수정, 같은 원본의 검증, 새 live SYN 탐지 유지와 진단 오분류 제거를 별도 인수한다.
