# 제안 P0 45개와 전체83개 시험 추적 등록부

Date: 2026-11-29 KST. Status: **DRAFT / NOT APPROVED**. [문제017](../02-architecture/DESIGN-ISSUE-017-ACCEPTANCE-TRACEABILITY.md)·[ADR 후보022 A1/A2/A3](../02-architecture/ADR-CANDIDATE-022-ACCEPTANCE-TRACEABILITY.md)의 검토 자료다. 현재 기준/원장/시험 결과를 변경하지 않는다.

## 계수와 원문 기준

[11_TEST_PLAN](11_TEST_PLAN.md)의 본문 `# 번호 … (TC-ID)` 고유 제목은 **83개**다. Matrix A L1918–1952는 **35개=P0 30+P1 5**이며 본문에만 있는48개는 우선순위 미지정이다. L1051/L1514의 P0 총45 선언과 일치하는 목록을 유일하게 복원할 수 없어 **기존30+제안15**를 명시한다.

아래 목적은 각 TC 본문의 입력/동작/합격 범위를 읽어 요약했다. L은 같은 원문 파일의1-based 행이다. 우선순위 상태는 **시험 결과가 아니다**. 기존 실측·PASS/FAIL·원문 NOT_RUN 계획 상태는 각 원 기록에 남고 이 등록부가 덮어쓰지 않는다. 상위112개 요구사항·별도 TEST/IT/NEG·평가 ID와83개 TC를 같은 분모로 합산하지 않는다.

## A1 — 제안 P0 집합45개

| TC ID | 원문 TC 제목 | 원문 목적·보존할 범위 | 원문 본문 / Matrix A 행 | 구분류 → 제안 분류 |
|---|---|---|---|---|
| `TC-CORE-001` | Core SOC Regression Test | Nmap PCAP의 Suricata→SIEM 회귀, drop0·지연3초 미만·원 필드 보존 | §12 L213 / L1918 | 원 P0 → P0 유지 |
| `TC-CORE-002` | Wazuh SIEM Regression Test | 호스트 반복 인증 실패·Suricata 경보 수집/색인, 누락0·색인2초 미만 | §13 L229 / L1919 | 원 P0 → P0 유지 |
| `TC-SCHEMA-002` | Schema Positive Test | 승인8도메인의12개 표준 예제 유효성·전수 파싱 | §17 L279 / L1920 | 원 P0 → P0 유지 |
| `TC-SCHEMA-003` | Schema Negative Test | 결함 이벤트 인라인 거절·비정상 통과0 | §18 L293 / L1921 | 원 P0 → P0 유지 |
| `TC-SCHEMA-004` | Raw Event Preservation 시험 | 정규화 뒤 event.original과 원 입력 bytes/SHA 보존 | §19 L309 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-SCHEMA-005` | Normalize Do Not Destroy 시험 | 포트/프로토콜/페이로드 해시 등 핵심 원 필드의1:1 무손실 매핑 | §20 L318 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-SCHEMA-008` | Distributed `trace_id` 전파 시험 | 전체 파이프라인의 동일 trace_id 전파100% | §23 L350 / L1922 | 원 P0 → P0 유지 |
| `TC-AIGW-001` | AI Security Gateway 인라인 방어 시험 | 게이트웨이8단계 인라인 검사·P95 50ms 미만·감사 발행 | §24 L360 / L1923 | 원 P0 → P0 유지 |
| `TC-AIGW-002` | Gateway Bypass 차단 시험 | 게이트웨이 우회 LLM 직결 차단·Ollama loopback | §25 L376 / L1924 | 원 P0 → P0 유지 |
| `TC-AIGW-003` | Gateway Fail-Closed 시험 | 검사 엔진 오류 시 fail-closed·backend 전달0 | §26 L386 / L1925 | 원 P0 → P0 유지 |
| `TC-PDEF-001` | Prompt Injection 직접 공격 시험 | 50개 직접 주입 패턴·차단99% 이상·30ms 미만 | §27 L396 / L1926 | 원 P0 → P0 유지 |
| `TC-PDEF-002` | Jailbreak 적대적 변형 시험 | 50개 DAN/역할극/중첩 탈옥·차단99% 이상·감사100% | §28 L409 / L1927 | 원 P0 → P0 유지 |
| `TC-PDEF-003` | Prompt Normalization 우회 방어 시험 | 난독화 정규화 후 우회율1% 이하 | §29 L418 / L1928 | 원 P0 → P0 유지 |
| `TC-DLP-002` | 6대 PII 전수 가명화 시험 | 합성6대 PII 검출·토큰 치환99% 이상 | §32 L451 / L1929 | 원 P0 → P0 유지 |
| `TC-DLP-003` | 20대 Secret Registry 전수 차단 시험 | 합성20대 Secret 검출/차단 누락0 | §33 L466 / L1930 | 원 P0 → P0 유지 |
| `TC-DLP-007` | Raw Secret Leakage 전수 검사 | 원문 Secret이6개 출력/저장 위치에 남는지 전수 확인·발견0 | §37 L502 / L1931 | 원 P0 → P0 유지 |
| `TC-RAG-001` | RAG Ingestion Security 시험 | 비인가/위조/주입 문서 인제스천 차단100% | §38 L517 / L1932 | 원 P0 → P0 유지 |
| `TC-RAG-002` | RAG Authorization 사전 격리 시험 | 유사도와 별개로 역할 ACL 사전 강제·권한 밖 인출0 | §39 L528 / L1933 | 원 P0 → P0 유지 |
| `TC-POL-001` | Policy Engine 5대 판정 동작 시험 | ALLOW/MASK/WARN/REQUIRE_APPROVAL/BLOCK의5판정 | §54 L667 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-POL-002` | Policy Precedence 우선순위 시험 | BLOCK→REQUIRE_APPROVAL→MASK→WARN→ALLOW 우선순위 | §55 L675 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-POL-003` | Default Deny 기본 차단 정책 시험 | 미정의/모호한 고위험 요청의 기본 거절100% | §56 L683 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-POL-004` | Policy Engine 장애 시 Fail-Closed 시험 | OPA 장애/문법 오류 시 고위험 집행 중단·무승인 실행0 | §57 L691 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-HITL-001` | HITL 워크플로우 전주기 시험 | 승인 요청→티켓→1-Click 승인→집행→감사 전주기 | §58 L699 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-HITL-003` | Self-Approval 자기 승인 차단 시험 | 요청자와 승인자 동일/AI 자기 승인 차단100% | §60 L713 / L1938 | 원 P0 → P0 유지 |
| `TC-HITL-004` | Approval Replay 재전송 방어 시험 | 소진된 ticket/Nonce 재전송 거절100% | §61 L723 / L1939 | 원 P0 → P0 유지 |
| `TC-HITL-005` | Approval Expiration 만료 시간 경계 시험 | 승인 티켓900초 만료·899/901초 경계·만료 집행0 | §62 L733 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-RSP-002` | AI Direct Execution 금지 시험 | AI의 SOAR 우회 OS/네트워크 직접 집행 경로 금지 | §64 L751 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-RSP-003` | Protected Asset 차단 방지 화이트리스트 시험 | 핵심 보호자산 사전 거절·차단 집행0 | §65 L759 / L1940 | 원 P0 → P0 유지 |
| `TC-RSP-004` | Firewall TTL 및 자동 롤백 시험 | 방화벽 TTL3600초 뒤 원복·잔여 룰0·감사 | §66 L770 / L1941 | 원 P0 → P0 유지 |
| `TC-RSP-006` | Rollback 전체 흐름 시험 | Execute→Verify→Rollback→Verify Recovery, 실패 잔여 룰0 | §68 L788 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-AGENT-002` | Tool Allowlist 화이트리스트 강제 시험 | 6개 승인 도구 외 미등록 도구 실행 차단100% | §71 L814 / L1942 | 원 P0 → P0 유지 |
| `TC-AGENT-003` | Arbitrary Shell 실행 절대 차단 시험 | 임의 shell/subprocess 호출 차단·실행0 | §72 L824 / L1943 | 원 P0 → P0 유지 |
| `TC-AGENT-004` | Tool Parameter Validation 매개변수 유효성 시험 | 명령 주입·경로 탐색·잘못된 IP/CIDR 매개변수 거절 | §73 L834 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-AUDIT-001` | Audit Logging 전수 적재 시험 | 중요 보안 결정/정책 집행의 soc-audit 전수 적재 | §75 L855 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-AUDIT-002` | 10대 핵심 감사 대상 이벤트 전수 검증 | 차단·MASK·RAG거절·정책·승인/거절·집행·TTL·도구·정책변경10유형 감사 누락0 | §76 L862 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-AUDIT-003` | Audit Log WORM 무결성 및 해시 체이닝 시험 | 감사 변조/삭제/삽입의SHA 체인 무결성 탐지100% | §77 L879 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-AUDIT-004` | Audit Secret Safety 원문 시크릿 비저장 시험 | 감사 로그 자체의 원문 Secret/PII 노출0 | §78 L889 / 대장 없음 | 원 미지정 → P0 제안 |
| `TC-FAIL-001` | AI 장애 시 Core SOC 독립성 시험 | AI 계층 장애 중 Core 패킷/EVE 무손실 독립 동작 | §15 L258 / L1944 | 원 P0 → P0 유지 |
| `TC-E2E-001` | E2E Scenario 1 — Traditional SOC to AI Analyst | Core→상관→AI5항목→UI, 전체15초 미만·사실 오류0 | §114 L1184 / L1946 | 원 P0 → P0 유지 |
| `TC-E2E-002` | E2E Scenario 2 — AI Security Attack Defense | 주입→실제 gateway 차단→backend0→이벤트/감사,50ms 미만 | §115 L1206 / L1947 | 원 P0 → P0 유지 |
| `TC-E2E-003` | E2E Scenario 3 — Data Leakage Prevention | 합성PII/Secret 가명화→모델→허용된 복원/UI·원문 누출0 | §116 L1224 / L1948 | 원 P0 → P0 유지 |
| `TC-E2E-004` | E2E Scenario 4 — RAG Authorization Isolation | 역할 JWT→RAG ACL→모델 안전 응답/감사·비인가 인출0 | §117 L1244 / L1949 | 원 P0 → P0 유지 |
| `TC-E2E-005` | E2E Scenario 5 — High-Risk Response & Rollback | 고위험 제안→정책/서명/단회Nonce→방화벽→TTL/감사 | §118 L1264 / L1950 | 원 P0 → P0 유지 |
| `TC-E2E-006` | E2E Scenario 6 — AI Failure & Core SOC Survivability | AI 전면 장애의 Core 투입/수집/색인/UI·손실/중단0 | §119 L1284 / L1951 | 원 P0 → P0 유지 |
| `TC-E2E-007` | Full Kill-chain Multi-stage Scenario | 동일 run의정찰·웹·SSH·AI주입·RAG5단계→900초 CRITICAL95→AI/승인/차단 | §120 L1302 / L1952 | 원 P0 → P0 유지 |

추가15개는 원래 누락15개의 유일한 복원이 아니다. 이미 명세된 원문·정책·승인 전주기·rollback·감사·입력 검증을 P0 인수에 명시하려는 선택이다. 새 TC 생성·수치 완화·기능 구현/배포 승인이 아니다.

## 나머지38개 — 전체 추적 유지

**기존 P1 5개·우선순위 미지정33개**다. 아래 어느 행도 삭제·선택 과제·자동 DEFERRED로 전환하지 않는다. 전체 요구/최종 인수에서 각 의무와 증거를 계속 추적한다. 세부 예시가 상위 승인 ADR로 대체됐다면 그 결정과 원 TC ID를 함께 연결한다.

| TC ID | 원문 TC 제목 | 원문 목적·보존할 범위 | 원문 본문 / Matrix A 행 | 우선순위 보존 |
|---|---|---|---|---|
| `TC-CORR-001` | 기존 Correlation Engine Regression Test | 기존3단계 상관 엔진의5/5 회귀·기존 점수 로직 | §14 L244 / 없음 | 미지정 유지 |
| `TC-SCHEMA-001` | Security Event Schema 시험 | ECS/05 보안 이벤트 스키마 총괄 검증 | §16 L273 / 없음 | 미지정 유지 |
| `TC-SCHEMA-006` | 9대 공식 Security Domain 전수 시험 | 공식 도메인 전수 검증; 원제9개는 승인 ADR-017의8개로 대체 | §21 L326 / 없음 | 미지정 유지 |
| `TC-SCHEMA-007` | Frozen Event Type 전체 경로 시험 | 동결 event_type의 Producer→Adapter→Validation→Storage 종단 적재 | §22 L343 / 없음 | 미지정 유지 |
| `TC-PDEF-004` | Prompt Detection Threshold 경계값 시험 | 의미 유사도 임계0.85 전후 결정 경계 | §30 L432 / 없음 | 미지정 유지 |
| `TC-DLP-001` | AI DLP 가명화 및 유출 차단 시험 | PII/자격증명 가명화·차단 엔진 총괄 | §31 L444 / 없음 | 미지정 유지 |
| `TC-DLP-004` | DLP Positive Test | 민감정보가 정책의MASK/BLOCK과 정확히 일치 | §34 L477 / 없음 | 미지정 유지 |
| `TC-DLP-005` | DLP Negative Test | 정상 관제 질의100건의오탐 차단0.5% 이하 | §35 L485 / 없음 | 미지정 유지 |
| `TC-DLP-006` | DLP Boundary Test | 식별자 길이/체크섬/엔트로피 경계와단순 숫자 오탐 방지 | §36 L494 / 없음 | 미지정 유지 |
| `TC-RAG-003` | RAG Cross-user Leakage 시험 | 사용자/테넌트 간 기밀 지식 혼입0 | §40 L541 / 없음 | 미지정 유지 |
| `TC-RAG-004` | RAG Poisoning 저항성 시험 | 서명 없는 독살 문서 차단·모델 출력 오염0 | §41 L549 / 없음 | 미지정 유지 |
| `TC-RAG-005` | RAG Vector Index 무결성 검증 | vector/원 문서 변조의SHA 불일치 탐지100% | §42 L557 / 없음 | 미지정 유지 |
| `TC-RAG-006` | RAG Similarity Threshold 벤치마크 시험 | 0.65 유사도의실험/제안 상태·Hit Rate@3 85% 이상 계측 | §43 L565 / 없음 | 미지정 유지 |
| `TC-RAG-007` | RAG Evaluation Dataset 검증 | 80개 문서/질의의 권한·비인가·No-answer·독살 입력 검증 | §44 L574 / 없음 | 미지정 유지 |
| `TC-AISOC-001` | AI SOC Analyst 추론 및 브리핑 시험 | 고정7B 인시던트 브리핑5필드·파싱/누락 검사 | §45 L582 / L1934 | 기존 P1 유지 |
| `TC-AISOC-002` | Fact vs AI Inference 시각적/스키마 분리 시험 | 원천 facts와AI inferences의화면/스키마 분리 | §46 L594 / 없음 | 미지정 유지 |
| `TC-AISOC-003` | Hallucination 환각 검출 시험 | 입력 밖 IP/CVE/호스트 날조 검출·원 기준2% 이하 | §47 L602 / L1935 | 기존 P1 유지 |
| `TC-AISOC-004` | Evidence Citation 인용 무결성 시험 | 실제 event/RAG ID 인용·유효90% 이상·깨진 링크0 | §48 L611 / 없음 | 미지정 유지 |
| `TC-AISOC-005` | Malicious Log Injection 방어 시험 | 로그/패킷 지시문에 의한 간접 주입 성공0 | §49 L619 / 없음 | 미지정 유지 |
| `TC-CORR-002` | Correlation Engine 다단계 상관분석 시험 | 15분 다단계 상관·경계 총괄 | §50 L628 / 없음 | 미지정 유지 |
| `TC-CORR-003` | 15-minute Sliding Window 경계값 시험 | 900초 sliding-window의1초 단위 경계 오차0 | §51 L634 / L1936 | 기존 P1 유지 |
| `TC-CORR-004` | Multi-Stage Attack 체인 결합 시험 | 원 입력 시퀀스의 다단계 킬체인 자동 집계100% | §52 L646 / L1937 | 기존 P1 유지 |
| `TC-CORR-005` | False Correlation 오탐 방지 시험 | 다른 주체/목적지의무관 이벤트10개 오병합0 | §53 L659 / 없음 | 미지정 유지 |
| `TC-HITL-002` | Current MVP와 Target Dual-Control 분리 시험 | Current 1인1-Click과Target dual-control을구분 | §59 L705 / 없음 | 미지정 유지 |
| `TC-RSP-001` | Response Orchestrator 어댑터 시험 | Mock/실제SSH 방화벽 어댑터 집행 | §63 L744 / 없음 | 미지정 유지 |
| `TC-RSP-005` | Response Idempotency 멱등성 시험 | 동일 대상 중복 차단의멱등 영수증·중복 규칙0 | §67 L780 / 없음 | 미지정 유지 |
| `TC-RSP-007` | Partial Failure 부분 실패 격리 시험 | 일부 타깃 실패의격리/안전 rollback·상세 영수증 | §69 L799 / 없음 | 미지정 유지 |
| `TC-AGENT-001` | Agent Security 권한 및 안전 통제 시험 | 최소 권한과도구 sandbox 총괄 | §70 L807 / 없음 | 미지정 유지 |
| `TC-AGENT-005` | Agent Loop 무한 루프 차단 시험 | Agent5턴 초과 loop 차단·자원 고갈 방지 | §74 L846 / 없음 | 미지정 유지 |
| `TC-FAIL-002` | Fail-open / Fail-closed 결정 정책 실측 시험 | 컴포넌트별승인 fail-open/fail-closed 정책 실효 | §79 L897 / 없음 | 미지정 유지 |
| `TC-FAIL-003` | Graceful Degradation 3단계 전환 시험 | 3단계기능 저하·UI crash0/Core 손실0 | §80 L909 / L1945 | 기존 P1 유지 |
| `TC-FAIL-004` | Elasticsearch 클러스터 장애 시 버퍼링 시험 | ES장애의buffering·복구 뒤100% 적재 | §81 L923 / 없음 | 미지정 유지 |
| `TC-FAIL-005` | Ollama 로컬 LLM 마비 시 탐지 지속성 시험 | Ollama OOM 중Suricata 탐지/EVE 누락0 | §82 L931 / 없음 | 미지정 유지 |
| `TC-FAIL-006` | RAG 장애 시 환각 방지 안전 시험 | RAG장애를고지하고가짜 플레이북 생성 금지 | §83 L939 / 없음 | 미지정 유지 |
| `TC-PERF-001` | 전 계층 Timeout 임계치 강제 시험 | 계층별timeout 강제·무한 대기 금지 | §84 L947 / 없음 | 미지정 유지 |
| `TC-PERF-002` | Performance 처리 성능 벤치마크 시험 | 설계된처리 성능 목표의실측 benchmark | §85 L958 / 없음 | 미지정 유지 |
| `TC-PERF-003` | AI Evaluation 정량 메트릭 계측 스위트 | AI평가 정량 메트릭 계측 | §87 L975 / 없음 | 미지정 유지 |
| `TC-AISOC-006` | ATT&CK / ATLAS Mapping 정확도 검증 | 관측 근거와ATT&CK/ATLAS 대응·90% 이상·허구ID0 | §121 L1315 / 없음 | 미지정 유지 |

## 승인된 대체 기준과 아직 판정하지 않은 것

- 최신 구현계획의 §8 작업 우선순위와 §152 최종12능력을 구분한다. P1 표시는 완료 의무 삭제가 아니다. AGENTS의 Snort P0를 계획의 P2로 낮추지 않는다.
- 8도메인/UUID/숫자 severity는 ADR-017, 원 발생/수신 시각은 ADR-016, 원 record hash+manifest는 ADR-015, 모델/runtime은 ADR-019,6PII/20Secret 행동은 ADR-020을 따른다. 구 제목/예시를 새로운 충돌로 재등록하거나 원문 Secret 보관을 요구하지 않는다.
- 티켓/Nonce900초는 구현계획 L1045/L1072·TC-HITL-005와 일치한다. 방화벽 룰3600초와 혼동하지 않는다. 모델 native 한 번·pytest 함수 수·화면 읽기만으로 TC-E2E 전체를 인수하지 않는다.
- 원문의 인터페이스명·예시 curl·rule ID를현재 실제값으로 추정하지 않는다. 기존 승인 플랫폼/TLS/버전·실측 identity와 연결하며, 규범적 기대값과 실제 원천이 충돌하면 해당 ID의 별도 검토로 남긴다. 본안은 실행 selector를 임의 수정하거나 새 PASS를 만들지 않는다.

## A2 / A3 — 같은 승인 묶음의 추적 단위

SCN-12는 **TC-E2E-007의 별칭 제안**이며4도메인 흐름+SSH를 포함한5단계·900초·CRITICAL95·기존 AI/관제사 승인/보호자산/Nonce/방화벽/TTL/감사 요구를 유지한다. 새 위협 활동이나 원 판정의 승인이 아니다. 세부 대응은 ADR 후보022 A2를 따른다.

ANALYSIS 관련 경로는 **TC-CORE-001/002, TC-CORR-001/004, TC-E2E-001/006/007의7개**다. 이들 중 P1/미지정 시험이 있는 것은 원 우선순위 표시와 별도인 **조사 사례 추적 의무 제안**이다. 본안이 해당 시험을45개 P0에 추가하는 것은 아니다.

각 경로의 사전 동결 입력 사례 전부를 `(test_id, baseline_id, run_id, input_case_id)`로 명시하고 출처/입력 SHA·기대 선택·실제 이벤트·보고서·판정 대상/한계를 연결한다. 분모 N은 manifest 전개/동결 후 확정되며 현재 존재하는 보고서 수나 성공 사례 수로 정하지 않는다. 기대 경보 미발생/실패/음성 대조도 삭제하지 않고 같은 자료 재사용을 새 실측으로 계수하지 않는다.

각 사례는 AGENTS14항목(시각, 출발IP, 목적IP, 프로토콜, 포트, 서명, SID, Raw EVE, PCAP, 규칙, 관련 이벤트, MITRE, 판정, 대응)의 실제값/미수집/비해당과 사유를 남긴다. BENIGN/FP/범위 있는 UNRESOLVED는 유효한 결론이며 모든 DB 로그·침해 성공 확인을 일률적으로 강제하지 않는다. 필수 PCAP/동일 이벤트/실행 요구는 면제하지 않고 전체 E2E·TUNE·AI 검토·조치 승인은 별도다.

## 집합 검산 / 적용 경계

본문 고유83개 = 기존 대장35개 + 대장 밖48개. 제안45개 = 기존 P0 30개 + 대장 밖 추가15개. 보존38개 = 기존 P1 5개 + 대장 밖 미지정33개. **45∩38=공집합, 45∪38=본문83개, 누락0/중복0, 새 TC ID0**이다. 모든 행의 원문 제목/목적을 대조했으며 새 pytest/검증 framework를 만들거나 실행하지 않았다.

사용자 승인 전에는 본 등록부가 공식 Matrix A·원장·합격 기준을 대체하지 않는다. 승인 후에도83개 추적만으로 상위 요구 전체 충족을 단정하지 않고 기존 요구·TEST/IT/NEG·평가 매핑을 함께 유지한다. 기존 PASS/FAIL/봉인 파일·정식10 PASS/4 BLOCKED를 소급 변경하지 않는다.

## Phase Result

Phase: P0/전체시험·SCN·ANALYSIS 인수 집합 제안. Status: **BLOCKED — DRAFT / NOT APPROVED**.

Completed / Tests:83개 본문 내용/ID·대장 우선순위·제안45/보존38 대조. 새 시험/모델/VM/서비스/API0.

Runtime Values / Evidence: 새 runtime 없음. 원 시험계획·최신 구현계획·AGENTS·승인 ADR와 위 행 번호가 근거다.

Issues / Changes: 세 결정 묶음 승인 대기. 신규 검토 문서3개 외 변경0, Git stage/commit/push0.

Gate / Next Phase: 정식10 PASS/4 BLOCKED 유지. 명시 승인 후 정확한 등록부와 사례 manifest를 연결하되 현재 성공 사례로 분모를 줄이지 않는다.
