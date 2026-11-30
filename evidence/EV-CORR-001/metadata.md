# EV-CORR-001 — 상관 계산과 정확한 사건 선택

Requirement: 합성/미확인/실측 선언 분리·원 심각도 보존·기준시각·정확한 사건 신원에 따른 분석.

Design: [상관·선택 계약](../../docs/03-design/CORRELATION_IDENTITY_AND_PROVENANCE_2026-12-01.md).

Phase: 기존 core/batch 상관 계산과 사건 상세·legacy 해석/AI 선택 수정.

Timestamp: 2026-12-01 KST. 실제 loopback 관측과 합성 fixture의 원천 시각은 별개다.

Expected: 다른 provenance 단계 미혼합, INFO/LOW 미승격, batch 미래 입력 제외, 정확·유일 ID만 선택.

Actual: 같은 합성 입력의 전/후 혼합 후보1→0, 미래 후보1→0, INFO의 MEDIUM/LOW 오승격 제거. 최종236 영향 검사 통과. 기존 보존 UNKNOWN86 목록에서 정확 ID200·미등록 접두어404, bootstrap/교대200, 모델 미실행·66개 journal bytes 불변.

Result: **PASS — 명시한 합성 계산·경계·보존 loopback 조회/반영만**. 실제 새 공격·전체 상관/튜닝·AI 품질·E2E/릴리스 미인수.

Tests: 최종236 PASS/0 FAIL/0 SKIP/1 deprecation warning. 중간 ID suffix 기대 FAIL 보존. app9/core1 기존 lint 동일·신규0, 변경 batch/시험 lint 통과. 동일 범위 중간 실행 중복 합산 없음.

Component: 기존 CorrelationEngine·BatchCorrelationEngine·console8878. VMware·모델·고정 버전 유지.

Rule / PCAP / ATT&CK: 새 rule·packet 수집·확정 mapping 없음. 합성 분류는 실제 공격·침해가 아니다.

Incident: 새 계산 ID만 provenance를 포함. 기존 사건/업무·원 판정·AI 검토·조치 승인 재작성0. 저장 journal66개 bytes 동일.

Evidence: [summary.json](summary.json), [reproduction.json](reproduction.json), [artifact-manifest.json](artifact-manifest.json), [실행 기록](../../docs/04-deployment/CORRELATION_IDENTITY_EXECUTION_2026-12-01.md).

Issues: 보존 UNKNOWN86은 현재 공격 수가 아니다. 기존 gateway/model/전체 시나리오 성능·로그 무손실·실제 E2E/승인·TTL/원복을 이 결과로 PASS 처리하지 않는다. 이전 FAIL 유지.

Git: main / 기반a323402 / 추가 커밋 이력 참조. Gate: 제한 PASS10/BLOCKED4 유지. IMPLEMENTATION IN PROGRESS.
