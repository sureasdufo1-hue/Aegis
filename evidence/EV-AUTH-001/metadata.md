# EV-AUTH-001

Requirement: 정합한 SSH 규칙 기대값과5710의 기존 인증 조사 경로 지원

Design: MANAGER_SSH_AUTH_METADATA_ONLY / 설치된 Wazuh4.14.7 sshd 규칙 SHA pin

Implementation Phase: Core 인증 source 분류 지원

Timestamp: 2026-11-30 KST / 실제 실행 UTC 시각은 summary.json

Component: Manager 고정 reader·인증 snapshot·보존 인텔리전스·기존 UI·공식 wazuh-logtest

Expected: 5710을 비존재 사용자 단일 시도 분류로 다루며 무차별 대입·실제 침해로 승격하지 않음

Actual: 영향137 PASS·native 합성 정상1행5715/3/sshd, 비존재 사용자5행5710/5/sshd. 새 실제5710 이벤트는 미검증.

Result: PASS — 구현·합성 회귀·실제 엔진의 합성 분류 범위. 실제 SSH·Agent·Indexer·화면과 전체 Core 인수 아님.

Tests: native2프로세스/6행·재실행0, 원 stderr 대조. 최초 stdout-only 판독2 FAIL과 원본은 별도 보존.

Evidence: summary.json / artifact-manifest.json / 규칙 기대값 및 실행 문서

PCAP: 해당 없음

Rule: 기존5710·5715, 반복5712/5720 양성 인수 미실행

Incident: 새 실제 사건 없음. source NOT_VERIFIED·침해 UNRESOLVED 유지.

ATT&CK: 새 조사 mapping 없음. vendor native metadata를 사건 판정으로 승격하지 않음.

Git Commit: 이 파일의 구현 커밋 이력 참조 / 기반7610d49

Changes: 5710 metadata 허용·원문/계정 비공개·TC-CORE-002 분류 정정. 정상/단일/반복 전체 범위 유지.

Issues: 새 실제5710 수집·Indexer·UI·반복 실패 양성은 미검증. native stderr 판독 오류는 재실행 없이 원 출력으로 정합화.

Runtime Values: model-off8878 재기동·제한 collection200/CONNECTED/선택0행. 56건 journal·gate SHA 불변. ELK 중지.

Gate: 10개 제한 PASS/4 BLOCKED 그대로. IMPLEMENTATION IN PROGRESS.

Next Phase: 실제 인증 사례의 남은 운영 범위를 기존 경로로 마감.
