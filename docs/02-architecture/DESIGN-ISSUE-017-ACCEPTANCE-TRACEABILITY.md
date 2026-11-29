# DESIGN-ISSUE-017 — 필수 인수 목록과 조사 사례의 추적성

Date: 2026-11-29 KST. Status: **DRAFT / NOT APPROVED**. 승인 요청을 위한 문서이며 기존 기준·원장·실측 결과를 변경하지 않는다.

## Original Design

[AGENTS §2](../../AGENTS.md)은 최신 승인 구현계획의 우선순위와 미해결 충돌 시 임의 선택 금지를 정한다. [구현계획](../04-deployment/10_IMPLEMENTATION_PLAN.md) L170–172는 작업 우선순위, L493–504는 G0–G7, L1814–1827은 최종 MVP의12개 능력을 정한다. AI 정확도·상관분석 등이 작업 순서상 P1이어도 최종 인수 요구에서 없어지지 않는다. AGENTS의 Snort P0는 계획의 P2보다 우선한다.

[시험계획](../05-testing/11_TEST_PLAN.md) L1051/L1514는 P0 총45개를 요구한다. 그러나 L1918–1952의 Matrix A는 고유35개이며 P0 30개·P1 5개다. 본문의 고유 `TC-*` 제목은83개다. 나머지48개는 Matrix A에서 우선순위가 정해지지 않았다. 이 숫자는 구현 코드의 pytest 함수 수나 요구사항 전체 수가 아니다.

[요구사항](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md) L468의 `FR-XCORR-001`은 `SCN-12`를 참조하지만 정의·시험 대응표가 없다. [원장](../../evidence/runtime-gates.json)의 `GATE-ANALYSIS-01`은 “full approved investigation”에 연결할 필수 TC/case 목록·분모를 명시하지 않는다. 관련 기존 조사와 후행 전달은 [Core 정합화](../05-testing/CORE_ACCEPTANCE_RECONCILIATION_2026-11-29.md)에 보존돼 있다.

## Observed Problem

- 45개 선언에 부족한15개를 유일하게 복원할 근거가 없다. 30개로 분모를 줄이거나 기존 P1을 자동 승격하면 원 기준을 바꾼다.
- SCN-12와 유사한 `TC-E2E-007`을 승인 없이 같은 ID로 간주할 수 없다. 반대로 두 경로를 근거 없이 별개 신규 공격으로 계속 추가할 필요도 없다.
- ANALYSIS의 분모가 불명확해 기존 조사 종결과 전체 Core 범위 인수를 구분하기 어렵다. 근거 있는 BENIGN/FP/UNRESOLVED가 있는데도 모든 미확인 사실을 알아야만 조사 완료라고 해석할 위험이 있다.

## Root Cause / Authority Boundary

이는 수신·원문 저장 기능의 부재를 새로 발견한 것이 아니라 **인수 집합의 미완전한 매핑**이다. Flow4·MVP6·추가 full kill-chain을 포함한 E2E7은 추상화/포함 범위가 달라 개수만으로 모순이 아니다. 같은 시험계획 안의45 대30은 우선순위 규칙만으로 해소되지 않는다.

승인된 ADR-013/015/016/017/019/020은 플랫폼·원문 참조·시각·스키마·모델·검사 정책의 해당 결정을 이미 해결했다. 이 이슈로 그 결정을 다시 미정으로 만들지 않는다. 예를 들어 구 시험 제목의9도메인은 ADR-017의8도메인으로 해석하되 TC ID·전수 검증 의무를 삭제하지 않는다.

## Proposed Change

[ADR 후보022](ADR-CANDIDATE-022-ACCEPTANCE-TRACEABILITY.md)의 A안은 다음 **세 결정 한 묶음**이다. [제안 등록부](../05-testing/PROPOSED_P0_ACCEPTANCE_REGISTER_2026-11-29.md)에 원문 목적/행 번호와83개 전수를 제시한다.

1. Matrix A의 기존 P0 30개 전부를 보존하고 이미 본문에 정의된15개를 추가 P0로 명시해45개로 고정한다. 추가15개는 `TC-SCHEMA-004/005`, `TC-POL-001–004`, `TC-HITL-001/005`, `TC-RSP-002/006`, `TC-AUDIT-001–004`, `TC-AGENT-004`다. 원래의 누락 목록을 발견했다는 주장이 아니라 검토 가능한 **신규 우선순위 매핑 제안**이다.
2. SCN-12를 TC-E2E-007의 추적 별칭으로 명시한다. 요구의4도메인 흐름을 포함하면서 SSH 인증 단계를 유지한5단계·900초·CRITICAL95·기존 승인/보호/감사 요구를 보존한다.
3. ANALYSIS를7개 관련 TC 경로의 **모든 사전 동결 입력 사례**에 대해 정의한다. 경로는 `TC-CORE-001/002`, `TC-CORR-001/004`, `TC-E2E-001/006/007`이다. 현재 확보한 사례 수를 분모로 쓰지 않고 경로별 manifest를 동결해 AGENTS 조사14항목·판정 대상·근거/한계를 연결한다.

## Requirement / Security / Test Impact

- **45 P0와 전체83 TC는 별도다.** 나머지38개를 전부 추적하며 기존 P1 5개·우선순위 미지정33개를 삭제·선택 과제로 바꾸지 않는다. 상위 요구사항·TEST/IT/NEG·평가 요구도83개 TC에 자동 흡수됐다고 보지 않는다.
- 기존 합격 수치·원문/민감정보 정책·runtime 신원 확인·모델/VMware/버전은 유지한다. 합성 허용 시험은 합성으로 표시하며 실제 운영 경로가 필요한 시험을 합성 단위 시험으로 대체하지 않는다.
- AI ACCEPT·LOCAL_SELF_REPORTED·플레이북 후보 게시를 인증된 운영 승인으로 승격하지 않는다. 자기 승인 금지·Nonce 단회·보호자산·HITL·3600초 rollback을 유지한다. 이 문서는 조치 집행 권한을 부여하지 않는다.
- 미수집·해당 없음과 사유를 남긴 조사 및 UNRESOLVED는 유효할 수 있다. 필수 PCAP·같은 이벤트·실제 실행 요구를 그 문구만으로 면제하거나 실패 탐지를 정상으로 바꾸지 않는다.
- 기존 PASS/FAIL/봉인 증거·원장10 PASS/4 BLOCKED는 그대로다. 향후 인수에는 실제 구현/증거를 각 ID에 연결해야 하며 이번 문서는 새 시험 결과가 아니다.

## Migration / Decision Required

사용자가 A안 전체를 명시 승인한 뒤 별도 승인 ADR와 대장에 결정을 연결한다. 구 문서·후보·원장을 먼저 덮어쓰지 않는다. 실측 결과를 새 기준으로 소급 합격시키지 않는다. B안은 현 기준/추적성 BLOCKED 유지이며45→30 축소나 TC 삭제가 아니다.

## Phase Result

Phase: 인수 추적성 변경 검토. Status: **BLOCKED — DRAFT / 사용자 결정 전 적용 없음**.

Completed / Tests: 본문83·대장35(P0 30/P1 5)·제안45+보존38의 ID 대조만 수행. 새 시험/도구/모델/서비스/API0.

Runtime Values / Evidence: 새 runtime 관측 없음. 원문 문서의 ID/행 번호와 제안 등록부가 근거다. 이전 실제 증거 상태는 불변.

Issues / Changes: 인수 매핑 결정 대기. 문서3개만 추가하며 architecture/config/store/code/test 변경0.

Git: stage/commit/push0. Gate: 정식10 PASS/4 BLOCKED 유지. Next Phase: 세 결정 묶음 검토·명시 승인 후 근거 연결.
