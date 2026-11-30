# EV-ELK-015 — 실제 웹 조사 개정2·보고서 다운로드

Evidence ID: EV-ELK-015  
Requirement: 선택 보존 경보→실제 조사 업무→추가 확인·근거 메모→동일 보고서 다운로드  
Design: 기존 조사 업무·미검토 관측 계약, ADR024/025, source 판정/AI 검토/조치 승인 분리  
Implementation Phase: 보존 웹 표식의 실제 UI 후행 조사  
Test: root 실제 CUA·Markdown escape 해석 참고 검사, 작성자의 지정 영수증·사본 bytes/hash 대조  
Scenario: SID9010001/rev3 문자열 지표의 선택 ELK 문서; 실제 SQL 실행/침해·현재 신규 경보 인수 아님  
Timestamp: 최초 등록 UTC2026-11-29T23:54:23.105485Z; 개정2 보고서 영수증2026-11-30T00:12:06.409989Z  
Component: 기존 loopback SOC 콘솔·WorkStore·Kibana/Discover·보존 보고서  
Expected: 같은 문서/hash를 기존 조사 흐름으로 명시 연결하고 미확인·원 실패를 보존  
Actual: work af72c23f-57de-4b03-b0ca-501bcd32a12d 개정2/WAITING, 보고서11,405B 동일 hash 확인  
Result: **PASS — 선택 보존 조사 기록과 보고서 연결 범위만**  
PCAP: 새 인수 없음  
Rule: 원 ELK100102/level10·Agent001; SID/rev는 별도 EV012를 읽은 분석가 메모 참조  
Incident: source NOT_VERIFIED·accepted=false·incident UNRESOLVED 유지  
ATT&CK: 원 문자열 지표/metadata와 실제 SQL 실행·침해 판정은 별도  
Git Commit: 전달 commit의 Git 이력 참조; 확정 SHA 추정 없음

[실행 기록](../../docs/04-deployment/ELK_WEB_INVESTIGATION_EXECUTION_2026-11-30.md)은 root의 실제 CUA 관측과 작성자의 파일 대조를 구분한다. 같은 UTC23:41:02~23:42:02 `event.ingested` 구간의 콘솔 목록은47개였고, 규칙100102로 선택한 Kibana/Discover1건의 문서 ID·source hash·3,430B·Agent001·level10이 일치했다. 이를 다른 구간의 반환100/total104 전체 확인이나 고유 공격1건으로 확대하지 않는다. screenshot 파일은0이다.

선택 문서는 `fdae3f52898d08f731ce49620a89cd261e9788679e71257cc0cf1bb9a07d67eb`, 원 레코드 SHA는 `6bb01718b37753e38edbad2dd129b8feecb1b7b4634d0b0bc2bb7cd320a2d834`, source context는 `159c629e8f7252f4a8c5cec1ad589d220278c5faa34789c5b4e0137bb1f4cf52`다. 등록 주소는 후보이며 과거 R1–R3 참고를 현재 신원·같은 공격으로 전이하지 않는다.

기록 주체는 LOCAL_SELF_REPORTED다. root는 실제 UI에서 개정2 **WAITING·추가 확인**을 저장하고 [EV012](../EV-ELK-012/metadata.md)의 Manager1795995717.492670/원행hash→EVE flow/SID/rev/HEAD/URI→ES 문서·Discover와 [EV013](../EV-ELK-013/metadata.md)의 원 실행 BLOCKED·복구만 ONLINE26을 사유에 남겼다. **제공되지 않은 SID/flow 필드를 원 ELK source에 소급 enrichment한 것이 아니라 별도 분석가 메모의 참고 연결**이다. 모델·조치·원 판정 변경0이다.

실제 브라우저 다운로드와 보호 사본은 **11,405B**, SHA `0e17194c9550e56371eb5745794d2785d289c4410fa3b47321bec7abc095aa8e`로 같다. root 영수증은 Markdown escape 해석 후 업무/문서 ID·원행hash·Manager ID·flow·EV012/013·BLOCKED·UNRESOLVED·NOT_VERIFIED 존재를 확인했다. 작성자는 사본 bytes/hash만 대조했으며 본문을 공개하지 않았다.

root UI 영수증1,971B/SHA `5eb5f8a0e0895b02d8106cad7e3115f54a2ca3a0a05e0e4ae75c2a7bed99e9a8`, 보고서 영수증1,029B/SHA `cd6ed38f51bce6dee89520fb7cb311fcdc96ef79779d98c16ea0181e71d63934`와 선택 Manager03·adjudication의 hash를 manifest로 결속한다. 초기 조회/KQL/버튼/export/literal 검색의 실패·수정은 원 도구 이력에 남아 있으며 성공으로 재분류하지 않는다.

원 네트워크 run은 **BLOCKED**, observed recovery는 **RECOVERY_ONLY_ORIGINAL_RUN_REMAINS_BLOCKED / ONLINE26**다. 별도 Manager 연결·실제 조사/보고서 보존의 한정 PASS가 정상 원복·전체 E2E·현재 수집/경보·SQL 실행·침해·공식 게이트를 대신하지 않는다. **정식10 PASS / 4 BLOCKED·전체 IMPLEMENTATION IN PROGRESS**를 유지한다. 이 문서화의 추가 API·native·UI·원장 조회/쓰기·모델·시험·stage/commit은0이다. 원문·계정·자격·개인신원·private 경로를 공개하지 않는다.
