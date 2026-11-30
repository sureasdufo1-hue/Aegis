# EV-ELK-013 — 정상 원복 실패와 복구 성공의 결과 집계 분리

Evidence ID: EV-ELK-013  
Requirement: 실제 실패·복구·최종 판정을 구분하고 증거 없는 PASS를 만들지 않음  
Design: AGENTS.md §8·§17·§24·§28, ADR014의 finalized/unarmed 전환·복원 조건 유지  
Implementation Phase: 기존 harmless-head01의 후행 집계 정정·후속 revision02 소스  
Test: 오프라인 mock/fixture10개, 단1회10 PASS/0 FAIL; 신규 native0  
Scenario: 정상 ONLINE proof 실패를 observed recovery 성공으로 덮은 최종 PASS의 별도 재판정  
Timestamp: 원 실행 UTC2026-11-29T23:41:25.907227~23:42:16.142342; 후속 revision manifest23:57:36.851723  
Component: 기존 mode proof assembler·task-private 실행기; 승인된 controller/VMware·제품 버전 유지  
Expected: 정상 원복이 실패하면 전체 BLOCKED, 접근 복구 성공은 별도 범위로 보존  
Actual: 원 wrapper PASS 바이트 보존, 새 adjudication 전체 BLOCKED, 복구 ONLINE26/finalized/unarmed·full guard 범위만 PASS  
Result: **BLOCKED — 원 실행 전체 및 정상 원복 재시험. 후속 소스의 오프라인10개 회귀만 PASS**  
PCAP: 기존 private PCAP 변경0, 추가 capture/PCAP gate 인수0  
Rule: 기존 SID9010001/rev3의 정상0·표식1 EVE 선택 결과는 유지; 신규 요청·규칙 변경0  
Incident: source admission·침해 판정·AI 검토·조치 승인 변경0  
ATT&CK: 신규 매핑 없음  
Git Commit: 이 공개 근거 작성 시 stage/commit0; ignored02 소스는 공개 실행 소스로 전달되지 않음

직접 확인한 보존 자료에서 원 정상 ONLINE proof는 exit1이었다. 네 HTTPS의 host 명령 시작은 두 apply의 완료 이후였지만, Victim guest 시각이 host 수신·proof-build 기록 시각보다 미래여서 원 assembler의 교차 wall-clock 신선도 조건이 실패했다. 정확한 offset·NTP 상태를 수집한 것이 아니며 시각을 보정하지 않았다.

후속02는 완료된 host transport의 순서·180초 freshness와 guest 내부 관측 기간을 분리한다. 정상 원복 성공과 recovery 시도를 구분해 recovery가 최종 PASS를 만들지 못하게 했다. source/mode/TLS·counter·controller/deadman 조건을 제거하지 않았다. 오프라인10개 회귀는 실제 정상 원복 성공이나 전체 gateway/ELK E2E를 입증하지 않는다.

원174개 파일은 수정 전후 SHA 불일치0이었다. 원01 실행기·source pin·receipt·FAIL·원 assembler는 그대로다. 새 adjudication·분석·02 소스·검사 산출물은 별도 private 파일이며 공개 manifest는 원문 없이 bytes/SHA만 결속한다. 원 실행의 전체 결과를 **BLOCKED**로 해석해야 하며 이전 PASS 바이트 자체는 역사 기록으로 보존한다.

이번 작업의 추가 SSH·트래픽·native·mode/서비스·VM·모델 실행은0이다. 후속02 실행·정상 ONLINE 원복 재시험, 공개 실행 소스 전달과 표준 runner 적용은 **NOT VERIFIED**다. 정식10 PASS/4 BLOCKED 원장과 이전 sealed 근거는 변경하지 않았다. EV-ELK-012의 별도 브라우저/업무/보고서 결과를 이 근거에 합산하지 않는다.

[실행·수정 기록](../../docs/04-deployment/ELK_RESTORE_AND_RESULT_CORRECTION_2026-11-30.md)과 [hash-only manifest](artifact-manifest.json)를 참조한다.
