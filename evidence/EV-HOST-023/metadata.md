# EV-HOST-023 — Sensor 정확한4개 서비스 측정값 정합화

Evidence ID: EV-HOST-023  
Requirement: 최신 보호 조건·실제 source/process 확인 후 안전한 기록 정합화  
Design: [검토서](../../docs/04-deployment/SENSOR_IDENTITY_RECONCILIATION_REVIEW_2026-11-25.md), 기존 frozen controller와 ADR-013/014  
Implementation Phase: Sensor current guard 측정값 정합화; 새 traffic/탐지 인수 아님  
Test: 실제 journal/kernel exe/unit/source/IPC·prepare/apply·원래 fullguard·별도 G/S 관측  
Scenario: stale PID/start4개 확인→검토 후보→배타 backup→한 번 적용→전후 검사  
Timestamp: prepare2026-11-25 11:10:40Z, 적용 완료11:13:04.470589Z; 최종 관측은 JSON 참조  
Component: 기존 Sensor control state와 변경하지 않은 frozen guard  
Expected: 정확한4개 값·측정 이력만, source/proc/정책 유지, 안전한 복구 사본·전후 guard  
Actual: 검토 후보와 실제 state SHA ec628…/18399B 일치, 원본16515B/0600 backup, 두 역할6checks true·fullguard PASS  
Result: **PASS — EXACT CONTROL MEASUREMENT RECONCILIATION ONLY**  
PCAP: 새 capture/traffic 없음  
Rule: 기존 source hash·native loaded52601/failed0/skipped0 확인; 새 SID 탐지·튜닝 없음  
Incident: 새 사건/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

[verification.json](verification.json)은 실제 receipt에서 고른 metadata다. 상세 실행·중단 이력은 [실행 기록](../../docs/04-deployment/SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md)에 있다. 기동 요청자는 NOT VERIFIED이고 APT 시간 인접성을 원인이나 승인으로 해석하지 않는다.

첫 두 prepare는 실제 write/replace시도0으로 중단됐다. 비활성 local.rules의 정확한 기존 metadata와 관측된 `/var/run→/run` socket 별칭을 검증한 뒤 새 prepare를 수행했다. 권한·파일·socket/config 경로를 바꾸거나 조건을 포괄 완화하지 않았다. 원래 controller·서비스·방화벽·VM·버전 변경0이다.

복구 사본은 readback SHA를 확인했으나 실제 운영 원복/독립 물리DR 인수는 아니다. pure 후보 receipt와 실제 apply 결과를 구분한다. 전체 memory rule bytes·새 PCAP/EVE/문서·원문 저장·SIEM/E2E/Release는 미인수다. 역사 원장9 PASS/5 BLOCKED는 그대로다. 공개 [manifest](artifact-manifest.json)는 선택 metadata만 결속하며 원 state bytes·credentials·raw journal은 private에 유지한다.
