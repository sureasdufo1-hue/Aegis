# EV-AI-CANARY-006

Requirement: 보존 Canary의 근거 기반 AI 조사 브리핑·검토·보고서 연결

Design: docs/03-design/AI_CANARY_BRIEFING_2026-11-30.md

Implementation Phase: Track B 후속 관측 브리핑

Timestamp: 2026-11-30 22:43~22:52 KST

Component: 표준 console8878 · 기존 관측 AI 서비스 · 고정 Qwen/Ollama

Test / Scenario: 영향 시험87 PASS / 실제 모델1회 / UI 기각·보고서 / 소유 세션 종료·model-off 재조회

Expected: 자연스러운 한국어의 두 조사 질문, O1 근거와 미확인 분리, 검토·보고서 연결

Actual: 형식은 통과했지만 비문 질문 생성. 원문 보존 후 REJECT. 상세 summary.json.

Result: FAIL — 실제 질문 품질. 제한된 로컬 시험·전송·기각·보고서·종료 확인은 별도 PASS.

PCAP: 해당 없음

Rule: 보존 Wazuh100136

Incident: 4530f2e9-048a-41b8-9db6-fddf3fb061f5 / NOT_VERIFIED · UNRESOLVED

ATT&CK: NOT VERIFIED

Git Commit: 이 파일의 구현 커밋 이력 참조 / 기반60796e8

Issues: 키워드·형식 충족이 가독성·조사 유용성을 보장하지 못함. 기각된 초안을 자동 채택하지 않음.

Changes: Canary 전용 원천 역할·요약 선택·모델 질문 계약, 기존 검토·보고서 재사용, 선택적 stop-file 정상 종료.

Gate: 기존 runtime-gates.json 불변. 전체 구현 IN PROGRESS. Track A 미구현 유지.

Next Phase: 질문 생성 제약 정합화. 실제 1회 품질 FAIL과 이전 기록 보존.
