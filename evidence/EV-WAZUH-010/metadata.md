# EV-WAZUH-010

Evidence ID: EV-WAZUH-010

Requirement: 승인 VM 기동·Sensor/Victim Agent 연결 복구와 실제 웹 서비스 로그 한 경로의 대시보드 연결

Design: ADR013·기존3zone/수동 Sensor, [로그 연결 계획](../../docs/04-deployment/LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md), 기존 Agent1514와 수집 로그 metadata 표시 계약

Implementation Phase: 기존 Phase17/18 복귀, Phase20 정보성 웹 로그 표시

Test: 최종 native analysisd 설정 검사0/규칙 양성1·음성3, 실제 HEAD→journal→Agent002→Manager→Indexer/API/browser 대조

Scenario: web-log-20261128-04. 무해 Lab 전달 검증이며 공격·침해 입증이 아님. 앞선01–03의 실제 전달 FAIL은 보존.

Timestamp: Manager2026-11-28T11:48:56.772+0000, Indexer 확인11:49:52.102260Z, 실제 browser 조회20:50:19 KST. source/request·수신 시각을 구분.

Component: 기존4VM/기존 Agent4.14.7·Victim Python HTTP 서비스의 journald·Manager decoder/rule·기존 Indexer/관제 콘솔

Expected: 기존 등록·망·버전을 유지해 한 웹 로그의 실제 전달을 확인하고 정보성 기록을 침해/승인 경보와 구분

Actual:4VM running, Agent001/002 Active. 기존 웹PID952/boot·unit 원천 확인. Manager id1795866536.63148·Agent002·rule100130·level3·journald; Indexer 정확히1문서의 원문·metadata 필드 일치와 API/실제 화면의 같은 시각·규칙·Agent 표시 확인. [선별 결과](summary.json)·[실행 기록](../../docs/04-deployment/WEB_LOG_COLLECTION_EXECUTION_2026-11-28.md).

Result: **PASS — VM/Agent 복귀와 선언한 정보성 웹 로그 한 경로만**. 원천 admission·모든 로그 무손실·전체 SIEM/Release·SQL 실행/침해는 NOT VERIFIED/BLOCKED 유지.

PCAP: 새 capture/replay/carving0. 기존 Sensor가 같은 요청의 INFO server banner를 관측한 것은 별도 정보성 이벤트로 보존하며 공격 성공으로 승격하지 않음.

Rule: 새 Wazuh100130·soc-lab-python-http만 배포. 기존 Suricata/Snort 규칙·버전 및 Manager 기존 local_rules/decoder/config/key SHA 유지.

Incident: 기존 사건·원 판정·AI·검토/조치 승인 유지. counts_as_accepted_alert=false, 새 모델 호출/자동 조치0.

ATT&CK: 새 매핑 없음

Git Commit: main / 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d / 이번 commit 없음

원문·복구 사본·기동/재시작·실패/색인0건·최종 native 자료는 private runtime/guest-web-logs-2026-11-28에 보존한다. 공개 증거에는 집계와 해시만 둔다. 별도 'Too many fields for JSON decoder' 오류는 원천 미귀속/미해결이며 웹 경로의 PASS로 전체 건강을 추정하지 않는다.
