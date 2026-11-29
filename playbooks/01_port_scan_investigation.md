# SOC Playbook 01: 제한된 SYN 탐색과 정상 진단의 분리 조사

갱신일: 2026-11-26. 이 절차는 패킷 패턴 탐지, SIEM 분류, 후속 사례 검토의 판정을 구분한다. 기준은 **`RECON-CASE-20261124-01`**과 **`diagnostic-20261124`**의 보존 실측이다. 이 문서 수정으로 새 트래픽·현재 배포·튜닝 효과를 인수하지 않는다.

## 1. 적용 범위와 규칙 identity

VMware Workstation 3개 zone·수동 Sensor 구조와 Suricata **8.0.6**, Snort **3.12.2.0** / libDAQ **3.0.27**, Wazuh **4.14.7**, ATT&CK **19.2**를 유지한다. 시험 범위는 승인된 `10.77.20.0/24 → 10.77.30.0/24` 또는 승인된 offline PCAP이다.

| 관측 | 규칙과 제한 |
|---|---|
| 제한된 SYN 패턴 | Suricata **`9000005/r1`**, `by_src` 기준 10초 내 SYN 3개, 목적지 22/80/443. 조건 자체는 서로 다른 포트 수·도구 identity·악성 의도·침해 성공을 입증하지 않는다. |
| 정상 ICMP 진단 | Suricata **`9000020/r2`**, type 8/code 0의 **유효한 정보성 진단 탐지**. 이 SID에 T1046을 일괄 부여하지 않는다. |
| 보조 IDS 비교 | 당시 같은 PCAP에서 SYN **Snort `9100023/r1`**, 진단 **`9100001/r2`**. [비교 근거](../docs/06-detection/RECON_SYN_THRESHOLD_COMPARISON_2026-11-24.md)와 [당시 조사](../docs/07-investigation/RECON_CASE_INVESTIGATION_2026-11-24.md)의 scope다. |
| 분류 오류 | 당시 Wazuh **`100101` / level 6 / T1046**이 진단 3건에 잘못 부여됐다. 이 정찰 분류에 대한 **FALSE_POSITIVE 판정 주체는 후속 사례 검토**다. Wazuh가 스스로 오탐을 판정한 것이 아니다. |
| 기존 판정 | 승인된 Lab 시험 트래픽은 **BENIGN**. 진단 정보 이벤트가 유효하다는 사실과 Wazuh 정찰 분류의 FALSE_POSITIVE는 양립한다. 원 분석가 identity는 미확인으로 보존한다. |

[Suricata source](../suricata/rules/9000-network-recon.rules)·[Snort source](../snort/rules/9100-local.rules)의 현재 정의와 위 역사 runtime identity를 구분한다. 소스 metadata·signature·TCP flags만으로 ATT&CK, 특정 도구 또는 우회 의도를 확정하지 않는다.

## 2. 공통 조사 절차

1. **사례·관측창·시각을 고정한다.** 원천 발생·수신 시각, live 수집/보존 실측/offline replay를 구분한다. 현재 자료가 없으면 `NOT VERIFIED`로 남기며 보존 사례를 현재 정상 상태로 대체하지 않는다.
2. **주소·역할·프로토콜/포트를 확인한다.** 기준 사례는 `10.77.20.20 → 10.77.30.20`이다. 승인된 시험 여부를 실행 기록과 대조하고 사설 Lab 주소를 외부 평판 API로 보내지 않는다. 패킷의 출발지를 악성 행위자 identity로 바꾸지 않는다.
3. **signature·SID/rev와 실제 로드 규칙을 결속한다.** 원 EVE와 runtime rule/config SHA를 저장소 source와 따로 기록한다. NULL/XMAS/SYN 등의 flags는 관측 사실이며 도구·OS·필터 우회 의도의 단독 근거가 아니다.
4. **Raw EVE를 보존한다.** 선택 원문 byte 길이·SHA-256·LF 포함 여부·flow/community ID를 기록한다. 수신 후 생성한 필드와 원 이벤트 필드를 구분하고 대형 원 로그를 공개하지 않는다.
5. **PCAP을 확인한다.** SHA-256, record 경계/EOF·길이·시각·관측 방향을 검증하고 해당 EVE의 frame과 Victim ingress ↔ Sensor의 같은 방향 부분집합을 연결한다. Sensor의 역방향 응답을 별도로 보존하며 일부 capture의 record 수 차이를 전체 패킷 손실로 단정하지 않는다.
6. **같은 Wazuh 문서를 찾는다.** EVE → Agent → Manager `full_log` → Indexer → Dashboard를 원문 해시·Manager 경보 ID·index/문서 ID로 연결한다. flow ID의 표시 형태만 다를 때는 float 변환 없이 원 값의 무손실 동등성을 확인한다. 비슷한 경보를 대신 연결하지 않는다.
7. **관련 이벤트를 비교한다.** 요청 수·서로 다른 목적지/포트·TCP 응답·인접 시각의 후속 행위를 각각 확인한다. 포트 응답만으로 서비스 제품/버전·취약성·침해를 확정하지 않는다.
8. **탐지와 분류를 나누어 검토한다.** 아래 SYN/진단 분기를 선택하고, 원 판정·근거·실제 검토 주체를 별도 기록한다. AI 초안은 검토 대상으로 유지하며 Codex 로컬 위임 검토를 인증된 사람의 승인으로 표시하지 않는다.
9. **판정·대응·튜닝을 구분한다.** `TRUE_POSITIVE` / `FALSE_POSITIVE` / `BENIGN` / `UNRESOLVED`에 이유와 증거를 연결한다. 증거 보존 이후의 차단·격리·규칙 변경은 영향·승인 범위·복구 방안을 별도 결정한다. IP 단위의 범용 `pass`/자동 차단으로 진단이나 양성 탐지를 함께 제거하지 않는다.

## 3. 제한된 SYN 분기

기준 실측은 목적지 **22·80·443에 SYN 각 1개**, 총 3개와 응답이다. 이 실제 다중 포트 탐색 관측에 한정해 기존 조사서는 **T1046 / Network Service Discovery / Discovery**를 연결했다. 승인된 시험의 전체 판정은 BENIGN이며 악성 의도나 침해를 뜻하지 않는다. 원문 SID metadata를 모든 신규 SYN 경보에 그대로 판정으로 옮기지 않는다.

- run: `recon-syn-pos-20261124-01`, Suricata `9000005/r1`, flow `1962749172518982`.
- 같은 SIEM 문서: index `wazuh-alerts-4.x-2026.11.24`, 문서 **`WkoeDaIBhpH2XjaZhy8A`**, Manager 경보 **`1795516431.1380460`**.
- [선택 EVE](../evidence/EV-ANALYSIS-003/eve-selected.jsonl)·[PCAP 참조](../evidence/EV-ANALYSIS-003/pcap-reference.json)·[문서 연결](../evidence/EV-ANALYSIS-003/event-document-links.json)을 함께 확인한다. 당시 SYN 2개 음성/3개 양성 비교가 모든 포트·시간창·도구의 탐지 성능을 입증하지 않는다.

## 4. 정상 ICMP 진단 분기

`diagnostic-20261124` / run `recon-diag-baseline-20261124-01`은 정상 ICMP echo 요청 3개다. 원 Suricata `9000020/r2` 이벤트 3건은 올바른 진단 기록이다. 당시 Wazuh `100101`의 넓은 `^9000` 조건이 이를 정찰/T1046으로 분류했고, **후속 사례 검토가 이 분류를 FALSE_POSITIVE로 판단했다**. 트래픽의 기존 판정은 BENIGN이며 원 EVE가 잘못 탐지되었다고 쓰지 않는다.

같은 index `wazuh-alerts-4.x-2026.11.24`의 세 문서는 **`gUoiDaIBhpH2XjaZPC8z`**, **`gkoiDaIBhpH2XjaZQC8b`**, **`g0oiDaIBhpH2XjaZSy_V`**다. [문서 연결](../evidence/EV-ANALYSIS-003/event-document-links.json)의 각각 다른 원문·packet 해시·Manager ID를 사용한다. 하나의 문서나 flow ID만으로 3건 모두를 검증했다고 하지 않는다.

T1046에 필요한 서비스/포트 탐색 근거가 없는 이 정상 진단에는 ATT&CK를 부여하지 않는다. [등록된 진단 지식](../docs/06-detection/knowledge/DIAGNOSTIC_CLASSIFICATION_BOUNDARY_V1.md)과 [진단 귀속 검토](../docs/04-deployment/DIAGNOSTIC_AI_ATTRIBUTION_EXECUTION_2026-11-26.md)를 참조한다. 모델이 근거 문장을 선택한 결과를 새 네트워크 관측이나 튜닝 결과로 해석하지 않는다.

[EV-TUNE-002](../evidence/EV-TUNE-002/metadata.md)는 **당시 별도 실행**에서 Wazuh 정찰 범위를 `^900000[1-5]$`로 좁히고 진단 `100121/level 3`를 분리한 실측을 보존한다. 당시 오분류 3→0, 진단 정보 3→3, SYN 1→1의 한정 결과다. 이전 오분류·실패 원문은 유지하며 이를 이번 코드/문서 수정의 새 배포 또는 현재 운영 PASS로 재사용하지 않는다.

## 5. 검토 후 개선 후보와 다음 비교 기준

진단의 후속 후보는 **`PLAYBOOK_UPDATE`** 또는 **`DETECTION_TUNING`**이다. 전자는 “유효한 Suricata 진단 기록 / 잘못된 Wazuh 정찰 분류 / 후속 검토의 오탐 판정”이라는 세 역할의 문구 보완이다. 후자는 현재 실제 분류 경로를 확인한 뒤 필요한 경우에만 진단과 정찰의 분류 경계를 좁히자는 제안이다. 이미 분리된 현재 규칙을 확인하면 중복 적용하지 않는다. 진단 Suricata 이벤트를 없애거나 전체 `9000` 대역·특정 IP의 경보를 억제하는 제안은 수용하지 않는다.

후보는 source case/evidence SHA·모델 draft/input SHA·runtime proof·검토 ID/주체·대상 playbook SHA와 결속한다. 후보 등록·채택은 원 판정 변경, 규칙 배포, 지식 자동 등록 또는 대응 승인이 아니다. 실제 적용에는 현재 구성·복구 사본·정확한 변경 범위와 변경 전 설정 검사가 필요하며 이 문서만으로 실행하지 않는다.

다음 비교의 기대값은 실행 전에 고정한다. **정상 ICMP 요청 3개는 정보성 `9000020/r2` 이벤트 3건을 유지하고, 정찰/T1046 오분류는 0건**이어야 한다. **기존 SYN 3개 양성에서는 `9000005/r1` 탐지 1건**, **SYN 2개 음성에서는 해당 SID 0건**을 기대하며 Snort도 같은 PCAP의 해당 매핑과 대조한다. 이는 이 제한된 표본의 기준이며 일반 precision/recall이나 전체 경보 수가 아니다. 규칙·revision이 승인 절차로 바뀌면 비교 identity와 기대값을 별도로 검토한다.

개선 후보의 수용에는 각 Raw EVE·PCAP·같은 Wazuh 문서의 연결, 진단 정보 보존, 양성 탐지 유지, 판정 주체의 정확한 표시, 이전 FAIL·원 판정 보존이 필요하다. 어느 쪽만 만족한 튜닝을 PASS로 선언하지 않는다. 새 실측이 없으면 재검증·현재 운영 인수는 `NOT VERIFIED`로 남기며 전체 정식 gate/Release를 승격하지 않는다.
