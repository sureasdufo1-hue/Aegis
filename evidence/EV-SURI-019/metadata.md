# EV-SURI-019

Requirement:웹 URI sticky-buffer 경고 제거·선택 입력 탐지 유지
Design:기존9010001의 중복http.uri 제거,rev4
Implementation Phase:repository 규칙 정정·native offline 대조
Test:69PASS(로컬),before/after-T2개/-r6개 모두exit0
Scenario:EV-PCAP-005 정상/SQL 표식과 EV-INTEL-044 SQL+UA표식 보존 원본
Timestamp:2026-12-01 KST 재생, 원 packet시각2026-11-25/30 유지
Component:Suricata8.0.6·소유 격리 임시단위
Expected:정상 비탐지·표식 탐지 유지·대상 경고 제거
Actual:9010001 경보0/1/1 유지,rev4명령4개 경고0
Result:PASS — 선택3규칙/3PCAP의 오프라인 범위만
PCAP:SHA/크기는 실행 기록·manifest 참조
Rule:9010001r3→r4;UA9000010/11r3유지
Incident:새 접수·침해 판정·조치 없음
ATT&CK:새 귀속·실행 성공 판정 없음
Git Commit:기반8475d6d; 최종 실제 이력 참조

운영PID1605/active·설정/규칙 미변경, 소유단위8개not-found/MainPID0, SSH종료오류0. 전체 canonical native 검사·오탐률 개선·운영 배포·전체 튜닝/E2E 인수가 아니다.
