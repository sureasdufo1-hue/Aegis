# EV-INTEL-036 — 실제 상관 후보·수동 조사와 paired 캡처 실패

최종 업무/보고서·원장 chain·다른 보호 자료 대조를 포함한 한정 기록이다.

Evidence ID: EV-INTEL-036  
Requirement: 실제 원천 시각·출처별 상관 →구성원 →명시 조사와 정직한 실패 보존  
Design: 기존 [900초 상관 계약](../../docs/03-design/CURRENT_CORRELATION_2026-11-29.md)·VMware/고정 버전·패시브 구조  
Implementation Phase: 정상 HEAD2+무해표식 HEAD1·Sensor/EVE/reader·실제 UI/기존 조사  
Test: 추가 모델/unit 시험 없이 단회 입력3개·기존 PCAP parser·선택 metadata·실제 UI 대조  
Scenario: 승인 Attack10.77.20.20→Victim10.77.30.20:80, application retry0·자격증명0·명령/SQL 실행 요청0  
Timestamp: 2026-11-29; source07:34:45.259165Z/07:34:45.260753Z, 후속 UI/기록 시각과 구분  
Component: Suricata8.0.6·동일reader·900초상관·기존 업무/타임라인 UI  
Expected: 정상/표식 근거·paired 보존·두 단계 후보·명시 조사·이력 보존  
Actual: Sensor3531B/30records checksum/EOF PASS·EVE2건 exact packet·reader첫0→두번째5·후보1/멤버2·수동업무2/비교UI 확인. **Victim24B/0records로 paired FAIL**  
Result: **FAIL —paired 요구; Sensor/EVE/reader·양성 UI/조사 연결만 한정 PASS**  
PCAP: Sensor SHA88f584c6… / Victim SHA704e5e5b…, 전체SHA는 선택 요약. 원문 비공개  
Rule: 9000005/r1·9010001/r3, 운영규칙 변경0·이번 C2 SID 실시간 검증 아님  
Incident / ATT&CK: UNKNOWN/NOT_VERIFIED/accepted=false/UNRESOLVED, 새 공식 기법·침해 확정·원천/운영 승인0  
Git Commit: 이 문서를 포함한 전달 commit/Git 이력 참조. 문서 작성 중 stage0

[실행 기록](../../docs/04-deployment/CURRENT_CORRELATION_POSITIVE_EXECUTION_2026-11-29.md)·[선택 요약](summary.json)·[현재 artifact manifest](artifact-manifest.json)·[양성 후보 화면](screenshot.jpg)을 연결한다. PCAP·EVE·request/response·credential·명령 전문은 공개하지 않는다.

Victim의 journal은0 captured/30 received/drop0이며 시작 argv는 -U·SIGINT 지정·immediate-mode 없음이다. 입력 전달 전 종료 가능성은 가설일 뿐, 실제 buffer/signal/버전 근거가 없어 정확 원인은 미확인이다. 최초 helper의 넓은 PASS·원PCAP·journal을 그대로 두고 후행 artifact-review/handoff가 paired FAIL을 기록한다. 추가 송출·SSH·자동 재시험0이다.

원관측2개를 UI에서 기존 업무로 명시 접수했다. 웹 ff905cba… NEW개정1의 보고서는8494B/SHA `eae792aefc4cb2013e50c2e8104052567eeb963bfffabd9abb8cdf1fb96b124e`, 정찰58be8912… WAITING개정3은13995B/SHA `5a948b3b8f3b52adc941b81b5a4a641fb31859d5fc96c8763e5d00103bc1d29e`다. 정찰 실제 다운로드/API bytes·웹 연결/UNRESOLVED/Victim 한계가 일치한다.

최종28records/10works의 전체 chain을 확인했다. 이전24records를 기존 `_encode`로 재직렬화한88565B/SHA `d70c26b5ea8596f8fe08a5a0401e9e2cb18dc4c1907fce48002697f072b112b0`가 정확히 같고 추가 sequence25–28은 신규 두 업무뿐이다. 다른 보호10파일도 bytes/SHA가 같다. 최초 byte-prefix 검증 false는 JSON 원자 교체 파일에 잘못 적용한 가정이며 원 영수증과 정정 검증을 구분·보존한다. 공식 원장10 PASS/4 BLOCKED·이전 FAIL 유지, 전체 구현 진행 중이다.
