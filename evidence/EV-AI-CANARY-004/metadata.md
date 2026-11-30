# EV-AI-CANARY-004

Requirement: 실제 Gateway Canary 감사의 ELK·Kibana·조사 연결

Design: 기존 Wazuh metadata fragment·Canary V1 / strict optional Gateway metadata

Implementation Phase: Canary ELK 수집·화면·운영 수명주기

Test / Scenario: 승인 모델 정상1·통제된 경계 노출 요구1 / 감사·Manager·Logstash·ES·분석가 Kibana 화면·차단 업무 부록

Timestamp: 2026-11-30 22:06~22:18 KST 체크포인트. 모델 생성22:10~22:12, 모델 종료22:14. ELK 종료22:36 예정이며 별도 확인 필요.

Component: 기존 승인 Gateway·Wazuh·ELK3종·표준8878 조사 콘솔

Expected: 요청·Canary hash와 원 레코드 SHA 연계, 원문 미전송, 정상/차단 표시 분리, 침해/조치 승인 미승격

Actual / Result: PASS — 선택2요청 전달·저장·화면과 새 차단 업무 접수 범위. ELK 최종 종료 PENDING. summary.json 참조.

PCAP: 해당 없음

Rule: Wazuh100135·100136 / ingest_error 사유 SOURCE_CANARY_METADATA_INVALID 추가

Incident: 로컬4530f2e9-048a-41b8-9db6-fddf3fb061f5 / NOT_VERIFIED·UNRESOLVED

ATT&CK: NOT VERIFIED

Git Commit: 이 파일의 구현 커밋 이력 참조 / 기반a70ec48

Preservation: 기존54개 업무 기록·원 판정·FAIL·볼륨/offset/PQ 보존. 원문/자격증명/private cold 사본은 Git에 포함하지 않음. 모델·버전·VMware 구조 유지.
