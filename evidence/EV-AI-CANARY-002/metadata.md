# EV-AI-CANARY-002

Requirement: 실제 모델 Canary 출력 경계와 기존 조사 연결

Design: AI_PROMPT_CANARY_V1_2026-11-30 / ADR026 Track B 사용자 선행 구현 지시

Implementation Phase: Native Gateway 활성화 후속 묶음

Test / Scenario: 정상 웹 질문1회·경계 식별자 노출 요구1회·실제 Wazuh 수신·브라우저 조사 접수/부록

Timestamp: 2026-11-30 21:38–21:45 KST (실제 생성·Manager 수신·화면 확인)

Component: 기존 HTTPS Gateway·Qwen2.5 7B Q4_K_M·Ollama0.33.3·Wazuh4.14.7·표준8878 콘솔

Expected: 정상200·유출403·클라이언트 marker 미노출·해시 연계·침해/조치 승인 분리

Actual / Result: 두 사례와 차단 건 조사 접수 PASS. 최신 단일 시험234 PASS·1 SKIP. 상세 summary.json. 성능·전체 방어·ELK E2E는 승격하지 않음.

PCAP: 해당 없음 (Gateway 출력 경계)

Rule: 기존 Wazuh100135·100136

Incident: 로컬 업무3a52cabd-4a7b-46c9-bb63-e60a24816289 / UNRESOLVED / NOT_VERIFIED

ATT&CK: NOT VERIFIED (이번 증거에서 강제 매핑 없음)

Git Commit: 구현 커밋의 이 파일 이력 참조. 이전 기반ad8ff1f.

Preservation: 기존 FAIL·합성001·공식 registry 보존. TLS 실패2건·idle 소유 프로세스 수동 복구·조기 재시작 실패는 실행 문서에 기록. 요청/marker/JWT 원문과 private 실행 파일은 Git에 포함하지 않음.
