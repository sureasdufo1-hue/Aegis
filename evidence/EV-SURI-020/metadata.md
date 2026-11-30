# EV-SURI-020

Evidence ID: EV-SURI-020
Requirement: 검토된 웹 규칙의 운영 반영과 실제 경보 조사 연결
Design: 기존 VMware passive IDS·9010001r4·동일 Wazuh/ELK·원천과 판정 분리
Implementation Phase: 단일 운영 규칙 배포·통제된 신규 요청 추적
Test: 전체 후보 구성 native-T exit0; 정상0/무해 표식rev4 1; paired PCAP; 동일 Manager SHA의 ES/Discover1건; 실제 업무 부록; stop-file native 종료
Scenario: 실제 Lab HEAD 두 요청, 표식 문자열은 인위적 시험 입력
Timestamp: 2026-11-30 18:46~19:01 UTC / 2026-12-01 KST
Component: Sensor8.0.6·Wazuh4.14.7·ELK8.19.20·기존 조사 콘솔
Expected: 한 규칙만 변경·동일 PID·선택 탐지 유지·원문 SHA 연결·범위 내 종료
Actual: 규칙1파일 변경/나머지5동일·PID1605·52609/failed0/skipped0·0/1rev4·Kibana1건·업무revision2·ENDED STOP_REQUESTED
Result: PASS — 이 범위만, 전체 프로젝트/E2E/침해 판정 아님
PCAP: Sensor/Victim 각2415bytes/20records, SHA와 요청10프레임 일치는 실행 문서 참조
Rule: 9010001r3→r4; UA 규칙은 미배포
Incident: 업무c7f008c2-616a-43cb-9ff2-3ab3d498c557/CLOSED, 원천NOT_VERIFIED·원 판정UNRESOLVED·accepted=false
ATT&CK: 새 공격 도구 귀속·SQL 실행 성공 판단 없음
Git Commit: 기반d3aa358, 최종 실제 커밋 참조

첫 full-config native exit1·초기reload PENDING·cache/SYN 경고·이전 FAIL을 보존한다. suricatasc 실행0, 서비스 restart0, 모델 호출0, 자동 대응0. 원복 helper 미실행. private 원본과 보고서는 Git에 포함하지 않고 SHA manifest로 결속한다. 화면 확인은 CUA 실제 관측이며 스크린샷 파일을 만들었다고 주장하지 않는다.
