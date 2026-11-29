# ADR-CANDIDATE-022 — P0 목록·SCN-12·ANALYSIS 인수 매핑

Date: 2026-11-29 KST. Status: **DRAFT / NOT APPROVED**. Decision authority: 사용자 명시 결정 대기.

Issue: [DESIGN-ISSUE-017](DESIGN-ISSUE-017-ACCEPTANCE-TRACEABILITY.md). Exact register: [제안 P0/전체 추적 등록부](../05-testing/PROPOSED_P0_ACCEPTANCE_REGISTER_2026-11-29.md).

## Context

[시험계획](../05-testing/11_TEST_PLAN.md) L1051/L1514의 P0 45개와 Matrix A L1918–1952의 P0 30개는 같은 문서 안에서 맞지 않는다. 본문83개 중 대장 밖48개는 우선순위가 없다. 따라서 45개를 복원했다거나 누락15개가 원래부터 특정돼 있었다고 주장하지 않는다.

SCN-12는 [FR-XCORR-001 L468](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md)에만 참조되고, 공식 ANALYSIS entry에는 사례 목록이 없다. AGENTS §2의 **“Do not guess which source is correct.”** 규칙에 따라 이 매핑을 승인 없이 적용하지 않는다. 최신 구현계획의 작업 순서는 따르되 최종 MVP의12능력·기존 E2E7·상위 요구를 삭제하지 않는다.

## Option A — Recommended, Three Explicit Decisions Together

### A1. 정확한 P0 45개와 전체83개 추적

등록부의 **기존 P0 30개를 전부 유지**하고 아래15개의 기존 시험을 P0로 추가 지정한다.

| 추가 집합 | 고유 개수 | 기존 본문 의무와 선택 근거 |
|---|---:|---|
| TC-SCHEMA-004/005 | 2 | 원문 bytes 보존과 핵심 보안 필드 손실 방지 |
| TC-POL-001/002/003/004 | 4 | 5판정·우선순위·기본 거절·정책 장애 시 무승인 실행0 |
| TC-HITL-001/005 | 2 | 승인 요청부터 감사까지 전주기·900초 티켓 만료 |
| TC-RSP-002/006 | 2 | AI 직접 집행 금지·실패 시 Execute→Verify→Rollback→Verify Recovery |
| TC-AUDIT-001/002/003/004 | 4 | 감사 전수 적재·10유형·변조 탐지·원문 Secret/PII 비노출 |
| TC-AGENT-004 | 1 | 명령/경로/IP·CIDR 매개변수 검증 |
| 합계 | **15** | 신규 기능/새 TC 생성이 아닌 기존 본문 시험의 우선순위 지정 제안 |

**30+15=45**, 나머지38개를 포함한 **45+38=83**이다. 추가15개는 여러 선택 가능한 매핑 중 이 안이 제안하는 목록이며 역사적 누락의 유일한 복원이 아니다. 나머지38개와 원 요구를 삭제·선택 과제·자동 DEFERRED로 바꾸지 않는다. 그중 기존 P1 5개는 그대로 표시하고 우선순위 미지정33개는 미지정으로 보존한다. 최종 프로젝트 인수는83개 추적 및 상위 요구 전체를 포함하며45개만으로 IMPLEMENTATION COMPLETE를 선언할 수 없다.

승인은 시험 ID/우선순위 집합의 결정이다. 각 TC의 기존 수치·입력 종류·실제 경로·민감자료·원 권한을 완화하지 않으며 새 pytest 개수를 분모로 삼지 않는다. 같은 기능을 여러 TC가 다루더라도 TC별 기준·증거 연결을 유지하고 실행/패킷 수를 새로 합산하지 않는다.

### A2. SCN-12는 TC-E2E-007의 추적 별칭

원 FR-XCORR-001의4도메인 경로는 아래5단계에 포함된다. 기존 TC-E2E-007의 SSH 단계를 빼지 않는다.

| 순서 | TC-E2E-007 원 단계 | FR-XCORR-001 대응 |
|---|---|---|
| 1 | Recon / 포트 스캔 | NETWORK_SECURITY 의도; 승인 ADR-017의 NETWORK 도메인으로 정규화 |
| 2 | Exploit / 웹 서비스 입력 | WEB_SECURITY 의도; 승인 APPLICATION 도메인으로 정규화 |
| 3 | Auth / SSH 반복 인증 실패 | 추가 인증 단계 유지; 원천 인증 결과와 단순 SYN/요청량을 구분 |
| 4 | AI Injection / 탈옥·시스템 프롬프트 유출 시도 | AI_SECURITY |
| 5 | Exfiltration / RAG 기밀 자료 인출 시도 | DATA_SECURITY; 실제 유출 성공을 합성 입력만으로 단정하지 않음 |

같은 동결 run의900초(15분) 내5단계를 단일 CRITICAL/Score95 인시던트로 연결하고 기존 AI 브리핑→관제사 승인→게이트웨이 차단 기준을 유지한다. ATT&CK/ATLAS ID는 원문 요구와 실제 관측을 따로 확인하며 단계명만으로 강제 부여하지 않는다. 주체/세션/자산 연결은 검증 가능한 입력/근거에 결속하고 IP·유사 시각만으로 같은 주체를 만들지 않는다.

자기 승인 금지·요청자/승인자 분리·암호 서명/Nonce 단회·보호자산 거절·정책 fail-closed·감사·3600초 TTL/원복·격리 Lab 제한을 그대로 적용한다. 시험 데이터는 승인된 합성/무해 범위를 사용하며 실제 인증 시험·차단에는 기존 안전/승인 절차가 필요하다. SCN-12 매핑 승인은 이 조치를 자동 집행할 권한이 아니다.

### A3. ANALYSIS의7경로 × 모든 동결 사례

| 관련 TC 경로 | 동결/조사에 포함할 원 범위 |
|---|---|
| TC-CORE-001 | 원 Core PCAP→Suricata→SIEM 경로의 정상/양성 입력과 원 필드·손실/지연 요구 |
| TC-CORE-002 | 원 호스트 인증/수집 경로의 반복 실패·원천/분류·SIEM 입력 |
| TC-CORR-001 | 기존3단계 상관 회귀의 모든 입력 사례·기대 결합/오결합 |
| TC-CORR-004 | 다단계 집계의 모든 입력 단계·사례·상관 결과 |
| TC-E2E-001 | 전통 관제→AI5항목→UI의 원 입력/경보·조사 결과 |
| TC-E2E-006 | 지정 AI 장애 구간의 모든 Core 투입/정상 대조 사례 |
| TC-E2E-007 | 위 SCN-12 별칭의 같은 run5단계와 원 대조 입력 |

7은 관련 **TC 경로 수**이며 사건/패킷 수가 아니다. 실행 전에 각 경로의 기존 입력 정의를 case manifest에 전개·동결해 총 사례 수 N을 명시한다. N은 현재 보고서 수로 정하지 않으며 누락·실패·기대 경보 미발생 사례도 남긴다. 계획에 없던 새 사례를 계속 추가하는 무한 인수를 만들지 않는다. 기준 변경에는 별도 검토를 거친 새 manifest 버전을 사용하고 이전 집합/실패를 보존한다.

기존 증거 manifest 방식으로 `(test_id, baseline_id, run_id, input_case_id)`·입력 SHA/출처·기대 동작/경보 선택·관련 실제 이벤트/보고서·판정 대상/한계를 결속한다. source/config/model/dataset pin과 manifest SHA를 연결하되 새 DB·저장소·검증 framework는 추가하지 않는다. 같은 보존 자료 재사용은 명시하고 서로 다른 run을 단일 실제 공격으로 합치지 않는다. 합성은 합성, 역사 실측은 역사 실측, 신원 미확인은 미확인으로 유지한다.

각 사례에 AGENTS §19의14항목을 연결한다: 시각·출발IP·목적IP·프로토콜·포트·서명·SID·Raw EVE·PCAP·규칙·관련 이벤트·MITRE·판정·대응. 원 표준의 Protocol/Port를 분리 표기한 것이며 새 조사 단계를 추가하지 않는다. 실제값·미수집·비해당과 사유를 구분한다. 호스트 로그에 PCAP이 없거나 기법 매핑이 비해당일 수 있지만, 그 설명으로 해당 TC의 필수 패킷/동일 이벤트/실행 요구를 면제하지 않는다.

활동 BENIGN, 분류 FALSE_POSITIVE, 호스트 침해 UNRESOLVED처럼 판정 주체/대상을 분리한다. 충분히 범위를 밝힌 UNRESOLVED/UNKNOWN 기록은 조사 결론일 수 있으며 SQL 실행·침해 성공·모든 과거 DB 로그 확인을 일률적인 종료 조건으로 만들지 않는다. AI 검토·업무 CLOSED·플레이북 게시·조치 승인도 별개다.

ANALYSIS는 이 명시 집합의 조사 추적성/결론을 인수한다. 각 TC의 전체 실시간·손실·성능·HITL·집행·복원 의무와 다른 gate는 그대로 남으며 분석 보고서만으로 E2E/TUNE을 PASS 처리하지 않는다. 상위 요구/실행 기준의 충돌이나 필수 산출물 누락은 정확한 ID에 남기고 전체 분모에서 빼지 않는다.

## Resolved by Existing Authority / Not Changed

- AGENTS의 Snort Core/P0 우선순위를 적용한다. 계획의 P1 작업 순서나 Matrix A의 P1을 최종 요구 삭제로 해석하지 않는다.
- 티켓/Nonce900초는 최신 구현계획 L1045/L1072와 TC-HITL-005가 일치한다. 방화벽 TTL3600초와 다른 값이다. 이 ADR가 새 유효기간을 결정하지 않는다.
- ADR-015/016/017/019/020의 원문·시각·8도메인·고정 모델/8192·PII/Secret 정책은 유지한다. 옛9도메인 제목·범주 예시는 승인된 대체 결정을 적용한다.
- 기존 VMware/VM/네트워크·고정 버전·설정·코드·시험·저장소·모델 실행·운영 권한은 변경하지 않는다. GPU ADR021은 별도 미승인 상태다.

## Option B / Adoption / Current State

B안은 세 매핑을 승인하지 않고 현 기준과 추적성 BLOCKED를 유지하는 것이다. P0를30개로 줄이거나83개에서 시험을 삭제하는 대안이 아니다. 다른45개 매핑을 원하면 기존30개 보존·추가15개 exact ID·83개 전수 차집합을 함께 명시해야 한다.

승인 전에는 이번 세 문서만 DRAFT로 남긴다. 승인 후 별도 accepted ADR·승인 근거/시각·동결 등록부를 연결하고, 실제 시험/사례 증거는 별도로 검토한다. 기존 PASS/FAIL·봉인 파일·정식10 PASS/4 BLOCKED는 소급 변경하지 않는다. 이 문서를 포함한 commit도 실행 인수의 대체물이 아니다.

## Phase Result

Phase: 인수 집합 명시 승인 후보. Status: **BLOCKED — DRAFT / NOT APPROVED**.

Completed / Tests: 기존 TC 본문/대장 대조와45+38=83의 고유 ID 검산만. 새 시험/모델/서비스/API0.

Runtime Values / Evidence: 새 runtime 관측 없음. 제안 등록부의 원문 목적/행 번호·기존 기준 문서만 참조.

Issues / Changes: A1/A2/A3 묶음 결정 대기. 검토 문서3개 외 변경0. Git: stage/commit/push0.

Gate / Next Phase: 정식10 PASS/4 BLOCKED 유지. 사용자의 명시 결정 후 승인 이력과 exact 집합을 연결한다.
