# EV-AUTH-002

Requirement: 단일 실제 비존재 사용자 관측을 유효한5710 분류로 기존 SOC 조사·보고서에 연결.

Design: 승인 VMware·Wazuh4.14.7·기존 MANAGER_SSH_AUTH_METADATA_ONLY 경로. 모델·구조·고정 버전 유지.

Implementation Phase: 실제 인증 metadata 조사 연결.

Test / Scenario: 승인 Lab Attacker→Victim auth_none1회, 비밀번호0회·자동 재시도0회. 인증거부.

Timestamp: 2026-11-30 23:59 KST 실행 시작, 2026-12-01 KST 대조·조사·보고서 완료. 산출물별 UTC 시각은 summary.json 및 private 원본 참조.

Component: Victim sshd/auth.log → Agent002 → Manager5710/5 → Wazuh Indexer → 기존 조사 UI → 보존 보고서.

Expected: 동일 ID·원천 행·metadata 연결. journald 사본과 추가 시도, Wazuh 분류와 침해 판정, 분석가 의견과 원천 승인을 구분.

Actual: 원천 동일 행1개·Indexer 정확히1건·새 업무1개 revision3·실제 다운로드 보고서13194 bytes. journald 사본은 별도 intake0. 기존56 journal records 그대로, 이번3개만 추가. 모든 소유 SSH 종료 오류0.

Result: **PASS — 단일 질의의 원천·Manager·Indexer·UI·조사·보고서 연결만**. 실제 비밀번호 실패·반복 상관·브루트포스·침해·전체 SIEM/E2E/릴리스 인수 아님.

PCAP: 이 시험에서는 수집하지 않음. 패킷 가시성의 새 PASS 없음.

Rule: 기존5710/5/sshd. 반복5712/5720 양성은 별도 미검증.

Incident: 업무 `ab1f1b9f-dc58-4df2-903d-73a4a4617fcf`, WAITING. 분석가 LOCAL_SELF_REPORTED/BENIGN은 승인 단일 시험에 한정. 원천 NOT_VERIFIED·UNRESOLVED 유지.

ATT&CK: native vendor mapping은 이번 사건의 행위 증명으로 채택하지 않음.

Evidence: [summary.json](summary.json), [artifact-manifest.json](artifact-manifest.json), [조사](../../docs/07-investigation/AUTH_INVALID_USER_2026-12-01.md), [실행 기록](../../docs/04-deployment/AUTH_INVALID_USER_LIVE_EXECUTION_2026-12-01.md). 민감 원본·자격 증명은 공개하지 않음.

Issues: 관측 주체별 시각 동기화·정밀 지연은 미입증. 앱 reader 만료·원천 TTL 유지. 첫 공개 검사 자료형 오류 FAIL은 summary에 별도 보존, 실제 질의 재실행0. 생성 AI 초안0·조치0·승인0. ELK 중지 상태이므로 ELK/Kibana 전달 미검증.

Gate: 기존10 제한 PASS/4 BLOCKED와 이전 FAIL 불변. IMPLEMENTATION IN PROGRESS.

Git Commit: 이 파일의 추가 커밋 이력 참조 / 기반 `1eb734bdb7fa39d0c001935aad46dc6e14623f5e`.
