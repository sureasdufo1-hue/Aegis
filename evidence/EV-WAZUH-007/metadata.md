# EV-WAZUH-007 — 실제 제한 metadata reader의 권한 검증

Evidence ID: EV-WAZUH-007  
Requirement: 실측 전용 관제의 기존 Wazuh 읽기 연동, 최소권한·원문 비노출  
Design: ADR-013/015/016/017, [변경 검토서](../../docs/04-deployment/WAZUH_METADATA_READER_CHANGE_REVIEW_2026-11-25.md)  
Implementation Phase: 현재 metadata reader 한정 적용·검증; 전체 SIEM 인수 아님  
Test: 실제 TLS/신원·FLS/DLS·권한/쓰기 거부·기존 계정 불변  
Scenario: 정확한 index2개/Sensor Suricata metadata 양성 및 원문/다른 source/권한 음성  
Timestamp: 적용2026-11-25 18:52:24 KST, 검증18:55:02–18:55:03 KST  
Component: 기존 Wazuh Indexer의 Security 역할과 서비스 reader  
Expected: metadata만 조회, 기존7계정 권한 보존, raw/다른 source/관리/쓰기 거부  
Actual: [verification.json](verification.json)의 실제8개 확인 조건 true, 구성4요청/데이터 쓰기0·거부 probe3개403·예상 밖 쓰기0  
Result: **PASS — ACTUAL METADATA READER FLS/DLS/DENIAL SCOPE ONLY**  
PCAP: 새 capture/분석 없음  
Rule: 탐지 룰 변경/배포 없음  
Incident: 역사 정찰 metadata 재조회만; 새 사건/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

실제 source와 다른 문서를 관리 조회로 확인한 뒤 새 reader로 GET404를 확인했다. 원문 강제 projection의 `_source={}`는 실제 FLS 증거다. cluster health·security 관리·미허용 index는403이며 기존 원문 ID를 쓰거나 삭제하지 않았다. 새 고유 시험 ID는 사전/사후404였다. 새 계정은 sole reader role과 빈 backend roles를 실제 확인했다.

기본 own_index wildcard가 새 계정의 쓰기 권한을 되살리지 않도록 정확한 새 이름 하나만 제외했다. 단일 mapping PATCH와 새 role/user/mapping 생성 외의 보안 변경은 없다. 다른 mapping 필드 및 기존7개 계정의 roles/backend roles/tenants는 전후 동일했다. native Java 표본은 regex 의미만 검증하며 ES server/Trial 실행 증거가 아니다.

private 원본·intent·자격/ACL·복구 사본은 ignored runtime에 보존한다. 공개 JSON은 선택한 사실과 원본 receipt 해시이며 password·Authorization·원문·private key를 포함하지 않는다. 자격 파일의 hash도 공개하지 않는다. [manifest](artifact-manifest.json)의 공개 산출물 hash와 구분한다.

[실행 기록](../../docs/04-deployment/WAZUH_LIVE_METADATA_EXECUTION_2026-11-25.md)을 따른다. application 검토기한은2026-11-26 09:00 KST이며 backend 계정의 자동 폐기가 아니다. 새 날짜 index는 자동 허용하지 않는다. 현재 source provenance·원문 UTF-8·전체 SIEM/E2E/Release는 BLOCKED, 정식 원장9 PASS/5 BLOCKED와 VMware·고정 버전은 유지한다. own_index를 `*`로 무조건 되돌리지 않는다.
