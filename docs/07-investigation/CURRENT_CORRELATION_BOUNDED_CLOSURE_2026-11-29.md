# 같은 웹 포트의 SYN 수량·웹 표식 조사 종결

2026-11-29 KST. 대상은 [EV-INTEL-036](../../evidence/EV-INTEL-036/metadata.md)의 원 run이다. 새 캡처나 후행 분류 수정 결과를 원 사건에 합치지 않는다. [EV-ANALYSIS-007](../../evidence/EV-ANALYSIS-007/metadata.md)의 실제 업무 이력·보고서를 따른다.

## 사실과 판정 대상

| 조사 항목 | 확보 사실·한계 |
|---|---|
| 시각 | SYN EVE07:34:45.259165Z, 웹 EVE07:34:45.260753Z; Manager07:34:46.264Z. 역할이 다른 시각을 대체하지 않음 |
| 주소·프로토콜·포트 | TCP10.77.20.20→10.77.30.20:80, 요청 source ports45140/45141/45142 |
| 원 입력 | 정상 HEAD2+무해 UNION SELECT 문자열 HEAD1, HTTP200/body0, credential·SQL/셸 실행 요청0 |
| 규칙 | Suricata9000005/r1의 SYN3/10초·9010001/r3의 웹 문자열 조건; 당시 Wazuh100101/6·100102/10 |
| Raw EVE | 원 두 행 SHA `e1b9d6083b2b1f185f34f8675071193e1e67e890672d16b35b82185ac630772a` / `4915f91cfbcebc05af317e0baac162efc920745f9de3308199c508ddd1d944c6` |
| PCAP | Sensor3531B/30records·SHA `88f584c6d2abd59093afdd694dcf6abcbba8f39092ace31324a3f9366887a13f`; Victim24B/0records·SHA `704e5e5b3234433c01fcfd1b20a306e77e985038120492dc53965c3edd38a4ea` |
| 요청과 경보 위치 | Sensor의 표식 전체 요청은24번, SYN EVE packet은21번, 웹 EVE 첨부는28번 ACK/payload0. ACK를 요청 원문으로 해석하지 않음 |
| 관련 관측 | 같은 source port45142·주소·원천 시각 간격1.588ms. 이 근접성은 스캔 의도·인과관계·침해 증명이 아님 |
| ATT&CK | 이 무해 시험 활동에 공식 기법을 새로 부여하지 않음. 원천의 T1046/T1190 표현은 원본에 보존 |
| 대응 | 규칙/망 차단·AI 검토·운영 승인 없이 수동 조사 결론과 종료 범위 기록. 새 근거가 들어오면 명시 재개 |

SID9000005는 서로 다른 포트 수를 세지 않는다. 같은 포트의 HEAD3에서도 발화한 **유효한 수량 관측**이다. 그런데 Wazuh100101은 이를 스캔/T1046으로 설명했고 공통 엔진은 정찰 단계로 승격해 웹 관측과 HIGH 후보를 만들었다. 이 후보가 실제 화면에 표시됐다는 이전 관측은 보존하지만 **정찰 행위·상관 정확도 PASS로 인정하지 않는다**. 근거는 룰의 실제 수량 조건과 동일 포트의 원 요청이다. 이를 source event 자체가 없었다는 판정으로 바꾸지 않는다.

| 판정 대상·주체 | 별도 결론 |
|---|---|
| 승인 Lab 시험 활동 | BENIGN — 정상/무해 표식의 실제 송출 기록에 한정 |
| SID9000005 수량 일치 | 유효한 SYN 수량 관측. 고유 포트 탐색·스캔 의도·침해를 입증하지 않음 |
| Wazuh100101 설명·엔진의 정찰 승격 | FALSE_POSITIVE — 로컬 분석가의 분류 검토; 원 경보/원문을 수정하지 않음 |
| SID9010001 | 웹 문자열 일치 관측은 유효. 허가된 표식 자체를 SQL 실행·침해 성공으로 승격하지 않음 |
| 실제 SQL 실행·서비스/호스트 침해 | UNRESOLVED — 실행 근거 미제공. 이를 업무 종료의 무기한 선행조건으로 만들지 않음 |
| 원 paired 캡처 | FAIL — Victim0records·원인 미확인 유지. 후행 다른 run이 원 실패를 소급 해결하지 않음 |

## 실제 업무 저장·보고서

기존 표준 UI에서 웹 업무 `ff905cba-82d0-484b-8ea5-4ad50f079db3`에 SYN 업무 개정3을 명시 비교했다. 별도 SQL/침해 UNRESOLVED 의견을 개정2로 저장하고 개정3/CLOSED로 종결했다. SYN 업무 `58be8912-7ab2-424d-a59c-386730ecbd5d`는 웹의 현재 개정3을 직접 다시 선택해 분류 FALSE_POSITIVE 의견을 개정4로 저장하고 개정5/CLOSED로 종결했다.

두 의견은 LOCAL_SELF_REPORTED이며 분석 대상·활동 BENIGN·침해 UNRESOLVED를 문장으로 구분한다. 원 `source_origin=NOT_VERIFIED`, native `incident_verdict=UNRESOLVED`, context SHA·이전 의견·원 EVE/PCAP·AI/운영 승인 상태는 유지했다. CLOSED는 해당 업무의 확보 범위 조사 종료다. 현재 source 건강·전체 ANALYSIS/TUNE/E2E·원천 실측 승인이나 규칙 적용 성공이 아니다.

두 최종 다운로드는 API 보고서와 bytes가 같다. 웹15104B/SHA `7b271514b9b3d5ebe6b4680d14db89b2ff4d0aeacdaa574cf9c5f34b2d390f6b`, SYN16585B/SHA `95d8320197fb99969ff5eee10b9222d7feb7326df8bc4b773f0a04beb65ab2db`다. 첫 웹 다운로드15094B 이후 SYN 업무가 개정3→5로 바뀌어, 첫 API 대조는 일치하지 않았다. 차이는 선택 snapshot의 개정 비교 안내 한 행 `CURRENT→REVISION_CHANGED`뿐이었다. 기존 snapshot/다운로드·첫 불일치 영수증을 보존하고 마지막 저장 후 새 다운로드를 대조했다. 선택 당시 개정을 현재 값으로 몰래 바꾸지 않았다.

원장은28→32revision/10업무이며 새 sequence29–32만 위 두 업무에 추가됐다. 이전28개 record dictionary가 같고 전체 hash chain을 확인했다. 다른 보호10파일도 bytes/SHA가 같으며 원 EV-INTEL-036 공개4파일은 그대로다. 신규 모델·트래픽·source 승인·조치·규칙 배포는 이 조사 저장 작업에서0이다.

## Phase Result

Phase: 원 run의 수량·웹 표식 한정 조사 종결  
Status: PASS — 위 명시 비교/별도 결론·CLOSED·보고서·이전 기록 보존만.

### Completed

- 두 업무의 조사 대상과 서로 다른 판정을 분리하고 실제 UI에서 종료·다운로드했다.
- SYN 수량의 스캔 단계 오분류를 근거 있는 수정 대상으로 연결했다. 수정 구현·native 배포 결과는 별도 실행 기록을 따른다.

### Runtime Values

- 웹CLOSED/revision3, SYN CLOSED/revision5. 원 source NOT_VERIFIED·native 침해 UNRESOLVED 유지.

### Tests / Evidence

- 기존 UI 저장/재조회·실제 다운로드/API 대조·원장 chain·보호자료 hashes, EV-ANALYSIS-007. 새 pytest·모델/공격 시험0.

### Issues / Changes

- 원 Victim paired FAIL·SQL 실행/침해 미확인 유지. 원 후보 표시를 정찰/상관 정확도 성공으로 확대하지 않는다.
- 기존 journal에 명시 revision4개 추가. source/AI/조치 승인·아키텍처/버전 변경0.

### Git

Branch: main. Commit/SHA: 이 기록의 전달 commit/Git 이력 참조. private 원장·보고서·사본은 commit하지 않는다.

### Gate / Next Phase

정식10 PASS/4 BLOCKED는 유지한다. 전체 IMPLEMENTATION IN PROGRESS. 분류 수정과 별도 run의 양쪽 캡처 무결성 결과를 연결하되 원 사건·이전 FAIL을 덮어쓰지 않는다.
