# EV-ELK-029

Requirement: 새 웹 수신의 ELK·Kibana·조사·보고서 연결
Design: 승인 동일 ELK3/볼륨·기존 metadata/업무 흐름
Implementation Phase: 실제 수집 연결과 기존 실행기 종료 개선
Test: 새 무해 HEAD1회·Manager/ES3문서·CUA1행/업무/다운로드·종료 inspect
Scenario: 인공 URI/UA 표식, 실제 Nikto/SQL 실행 아님
Timestamp: 2026-12-01 02:51~02:59 KST
Component: VMware/Wazuh4.14.7/ELK8.19.20/console8878
Expected: 실측 수집/표시와 판정/승인 구분
Actual:3문서해시/크기일치·Kibana1행·업무개정2·보고서11364B
Result: PASS — 선택 연결만; 초기 조기 종료 FAIL 별도 보존
PCAP: 새 수집 없음; 이전 PCAP/Snort 결과 승계 없음
Rule:100102/SID9010001,100100/2034636,100130; 변경0
Incident: 원천 NOT_VERIFIED/UNRESOLVED, 업무WAITING/조치0
ATT&CK: 새 귀속·침해 성공 매핑 없음
Git Commit: 기반ab70170, 최종 실제 이력 참조

새 stop-file의 native 실행은 NOT VERIFIED다. 기존 stop 함수의 별도 실행으로 exact3 정지를 확인했다. 전체 게이트·이전 FAIL·버전·구조·모델은 유지한다.

Local Tests:59 PASS(mock), Ruff PASS; 첫58PASS/1FAIL과 수정 전 재실행 결과는 보존했다. 새 native 종료 인수는 아님.
