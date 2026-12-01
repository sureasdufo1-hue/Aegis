# EV-ANALYSIS-005 — 새 웹 표식의 증거 기반 조사 연결

Evidence ID: EV-ANALYSIS-005  
Requirement: AGENTS19의14단계 조사·원문/PCAP/규칙/동일 SIEM 문서·근거 있는 판정  
Design: ADR-013/015/016, Evidence Console 설계, FRESH_SNORT_CASE_REVIEW_2026-11-25  
Implementation Phase: Phase22의 한정 보존 사례·조사 화면 연결  
Test: web-sql-20261125 / fresh-sql-20261125-02  
Scenario: 사용자가 승인한 격리 Lab의 무해 HEAD 표식 시험  
Timestamp: 발생2026-11-25 21:53:14.710455 KST / 원수신21:53:22.053727 KST  
Component: SourceAdmission·retained registry·Suricata·Snort offline·동일 Wazuh 문서  
Expected: 매 조회마다 pinned 원문/paired PCAP/metadata/facts 재검증, 과거/현재 분리·14단계와 제한된 판정  
Actual: 실제 원본 재검증·14단계 보고서·기존3사례에 새1사례 결합·API/브라우저 확인  
Result: PASS — 이 한정 사례의 사실/보고서/화면 연결 범위만  
PCAP: EV-PCAP-005 / SQL Sensor1203B·Victim ingress600B, private 보존  
Rule: Suricata9010001r3 / Snort9100010r5, 소스·운영 규칙 변경0  
Incident: web-sql-20261125, 판정 BENIGN (승인된 무해 Lab 시험 한 흐름)  
ATT&CK: T1190은 원천 metadata, 공식 행위 매핑·침해 성공 NOT VERIFIED  
Git Commit: 미커밋, 기준 main 3db8b8af434e824f664f72f4a31957a8afa9f00d

[검토한 조사 사실](reviewed-case-facts.json)과 [14단계 보고서](investigation-report.md)를 source manifest SHA `09e8d87e8e65c512256334d402f15db0cbb62cd60f1b131f4c651619dc2f840c`, metadata SHA `4cf8a55020ade242c0846b4b2b96622fa582f5d74d6b616f8baf5d4aab535bc3`, LF포함 EVE SHA `b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804`에 결속했다. 사실 파일은8,114B/SHA `a4f2536d98ba6109f1678537fea5208f81692595e4884813c4297ebaf1adc18d`다.

실제 SourceAdmission은 원 EVE·양쪽 PCAP 전체 checksum/EOF·동일 packet/시각·metadata를 재검증한다. 새 registry는 별도 trusted local launcher가 명시한 typed source/facts pin만 받으며 HTTP 등록·자동 source discovery·새 account·새 PCAP 다운로드를 추가하지 않았다. 응답에는 원문/payload/Manager full_log/private 경로를 넣지 않는다. 새 case의 source_ingest_mode=ONLINE은 원래 수신 문맥이며 표시 origin은 HISTORICAL_MEASURED다. 현재15분 구간을 지난 사건을 현재로 승격하지 않는다.

같은 Wazuh 문서 `wazuh-alerts-4.x-2026.11.25 / L2LEEqIBdv-_rbnYkCyK`, Manager `1795611195.462603`, flow785739221916646을 보존했다. [같은 PCAP의 Snort](../EV-SNORT-010/metadata.md)는 실제 정상0/SQL1·기타0을 확인했다. SourceAdmission은 Manager full_log 검사를 수행하지 않으므로 case의 기본 원문 비교 필드는 NOT VERIFIED이며, 독립 native Manager 한 원문 PASS는7단계에서 [E2E006](../EV-E2E-006/metadata.md)으로 별도 연결했다. 과거 E2E005 UTF8 FAIL을 소급 변경하지 않는다.

판정 작성자는 **Codex 증거 기반 분석**이며 사람의 추가 승인을 추정하지 않는다. BENIGN은 실행 영수증과 actual packet에 근거한 이 승인된 시험의 맥락 판정이다. URI 패턴을 올바르게 탐지한 경보를 FALSE_POSITIVE로 부르거나 다른 환경의 같은 서명이 안전하다고 판정하지 않는다. 실제 SQL 실행·침해 성공·일반 attribution·공식 ATT&CK·실행되지 않은 차단/격리·튜닝 개선은 인수하지 않았다. 관련 reverse banner 문서는 metadata 후보일 뿐 독립 source 인수 전까지 두 번째 실측으로 추가하지 않는다.

기존3사례/선택경보5건에 새1사례/1건을 더해 보존된 선택 자료는 **4사례/6경보**다. 전체 관측창·현재 SIEM의 분모가 아니다. 새 case 단계11/13/14는 NOT VERIFIED이며 실제 브라우저에서 `미확인`으로 구분했다. [UI004](../EV-UI-004/metadata.md)와 [REPO024](../EV-REPO-024/metadata.md)를 따른다. GATE-ANALYSIS 전체·SIEM/TUNE/E2E/Release·원장9/5는 BLOCKED/기존 상태를 유지한다.
