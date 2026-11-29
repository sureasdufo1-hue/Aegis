# EV-ANALYSIS-007 — SYN 수량·웹 표식의 한정 조사 종결

Evidence ID: EV-ANALYSIS-007  
Requirement: 원천 관측·분류 주체·활동·침해·업무 종료를 구분한 SOC 조사  
Design: AGENTS§19/20·기존 WorkStore/타임라인·승인 VMware/고정 버전  
Implementation Phase: 기존 수동 조사·별도 결론·보고서 흐름  
Test: 실제 UI 저장·두 다운로드/API bytes·28개 이전 record/전체 chain·다른10파일 보호  
Scenario: EV-INTEL-036의 단일포트 HEAD3·SYN 수량과 웹 문자열 원 관측  
Timestamp: 원 EVE07:34:45Z; 후행 조사 저장08:09–08:15Z, 2026-11-29  
Component: 표준127.0.0.1:8878·기존 업무/타임라인  
Expected: 유효 수량·오분류·무해 활동·침해 미확인과 원 실패 분리  
Actual: 웹CLOSED/revision3·SYN CLOSED/revision5, 원 source/침해/AI/승인 및 이전 기록 보존  
Result: PASS — 한정 조사 저장·보존·보고서만. 전체 ANALYSIS/TUNE/E2E는 아님  
PCAP / Rule: 원 EV-INTEL-036의 SHA·SIDs/revs/paired FAIL 유지  
Incident / ATT&CK: 활동BENIGN, 스캔 단계 분류FALSE_POSITIVE, SQL/침해UNRESOLVED; 새 공식 기법 없음  
Git Commit: 이 기록의 전달 commit/Git 이력 참조

[조사 기록](../../docs/07-investigation/CURRENT_CORRELATION_BOUNDED_CLOSURE_2026-11-29.md)·[선택 요약](summary.json)·[artifact manifest](artifact-manifest.json)을 따른다. 모델 생성·원천 승인·자동 대응·새 규칙 배포를 이 결과로 주장하지 않는다. 원장32revision/10업무이며 추가4개만 위 두 업무다.
