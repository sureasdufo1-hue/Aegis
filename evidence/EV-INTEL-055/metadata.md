# EV-INTEL-055

Evidence ID: EV-INTEL-055

Requirement: 보존 O1/T1 비교의 실제 AI 질문 품질

Design: docs/03-design/RETAINED_OBSERVATION_COMPARISON_AI_INPUT_2026-12-01.md

Implementation Phase: 기존 생성·로컬 검토·보고서 연결

Timestamp: 2026-12-01 KST

Component: 승인 Qwen2.5 7B Q4_K_M 8K / Ollama0.33.3

Expected: 제공 사실과 보존 비교의 범위에 맞는 구체적 한국어 조사 질문

Actual: 첫 요청136.611초 HTTP200이지만 훼손/무의미 반복·근거 범위 문제가 있어 FAIL/REJECT. 수정 후 둘째156.951초 HTTP200에서도 목적문 반복/비교 항목 나열로 FAIL/REJECT. 각 원 초안과 기각 보고서 보존.

Test: 실제 native 생성2회, 자동 재시도0. 소유 서버 수명별1회 호출·추가 다운로드0·종료 후 자식/리스너0의 영수증 보존. ELK는 실행하지 않아 부하/성능 비교 결과가 아니다.

Result: FAIL — 질문 의미 품질. HTTP/형식 성공을 품질 PASS로 승격하지 않음.

Evidence: generation-summary01.json / generation-summary02.json; runtime/retained-comparison-model-2026-12-01/의 private 원문·review·report·native lifetime receipts.

Changes: 제공 시각/SID 안내 정정·기존 단일 질문/반복 토큰 검사 보완. 후속 단일 기준 코드와 기본 대응 참고 입력은 구현했으나 이2회 결과를 개선 성공으로 재명명하지 않음.

PCAP / Rule / Incident / ATT&CK: 변경 없음. 조치·사건 판정 변경 없음.

Git Commit: 이 증거와 함께 전달되는 소스 이력 참조
