# PII 마스킹·명시적 일회 복원 실행 기록

2026-11-29 KST. [승인 ADR-020](../02-architecture/ADR-020-AI-INSPECTION-POLICY.md)에 따른 PII-only 준비·명시적 복원·로컬 감사의 한정 구현 기록이다. [EV-AI-006](../../evidence/EV-AI-006/metadata.md)에 선택 결과와 해시를 기록했다. **실제 임시 TLS의 합성 기능 확인은 PASS지만, 실제 브라우저 양성 흐름·승인 모델 왕복·정식 운영 경로는 미인수**다. VMware·IDS/SIEM·모델 고정 버전과 기존 FAIL·원천 판정·로컬 AI 검토·조치 승인 분리를 유지한다.

## 구현과 안전 경계

[RestorationStore](../../analyzer/ai/gateway/restoration.py)는 선택적 메모리 세션이다. TTL·수용량·정확한 허용 역할을 모두 신뢰 구성으로 지정한 경우에만 복원을 켠다. 기본은 off이며 운영 issuer/audience/key·역할/문서 정책을 자동 등록하지 않는다. PII는 준비 복사본에서 토큰화하고 원문 매핑과 보존된 masked 출력은 AES-GCM으로 메모리에만 둔다. Secret20종은 BLOCK, PII5건 이상은 BLOCK, PII1~4건만 MASK라는 기존 정책을 유지한다. 이는 전체 NER·FPE·Redis·영구 저장·메모리의 포렌식 삭제 증명이 아니다.

[HTTP 경로](../../analyzer/ai/gateway/api.py)는 `POST /v1/chat/completions/{request_id}/restore`에서 HTTPS·서명 검증된 JWT·정확한 issuer/subject/tenant/roles 소유자·원래 masked input/output SHA 두 개·유효 세션을 요구한다. 요청자가 원문·토큰맵·복호 키·모델·endpoint·권한을 제출하지 못한다. 원 chat request ID와 새 restore HTTP request ID는 구분한다. 명시적 `/restore/close`는 같은 소유자·두 해시를 확인하고 복호화 없이 폐기한다. 다른 소유자·테넌트·역할의 요청은 해당 소유 세션을 삭제하지 않는다.

채팅은 전송 의도를 감사에 보존한 뒤에도 JWT 만료를 다시 확인한다. `prepared.finish` 이후 감사·권한·컨텍스트 종료가 실패하면 새 복원 세션을 폐기하며 성공 초안/원문 반환으로 전환하지 않는다. 복원은 한 번 소비하면 암호 참조를 없애고 유효기간 내 tombstone만 남긴다. idle timer·요청 시 cleanup·명시 close가 만료/폐기를 처리하고 재시작 시 세션 복구를 제공하지 않는다.

독립 검토에서 **복호화 후 감사 지연이 세션 TTL을 넘길 때 JWT만 다시 확인하던 P1**을 발견했다. `check_release`를 추가해 FINAL 감사·JWT 재검증 이후 응답 직전에 소비된 tombstone의 소유자·두 해시·세션 유효기간·monotonic deadline·암호 참조 폐기를 다시 확인한다. 추가 복호화나 세션 재활성화는 없다. 이 감사 행은 `GATEWAY_RESTORATION_RELEASE_PREPARED`이며 실제 사용자 수신 완료를 주장하지 않는다. 감사 실패·TTL 경과·권한 실패면 이미 소비한 원문도 응답하지 않는다.

## 감사 호환과 원문 비보존

[감사 저장소](../../analyzer/ai/gateway/audit.py)는 기존7키 `AuditLogRecord`를 재사용한다. 기존 INSPECT/CHAT/RAG는 event12키·detail15키·schema1을 유지하고 RESTORE만 `related_request_id`를 추가한 event13키·detail16키·schema2로 append한다. FINAL/ALLOW는 원 chat UUIDv4 연결이 필수다. 인증·자원 거부처럼 원 요청을 확인하지 못한 경우에는 null을 허용한다. RESTORE의 backend attempted/response received/model executed는 항상 false다.

기존 v1 bytes·과거 hash를 이관/재작성하지 않고 v1+v2 혼합 로그를 엄격히 읽는다. 잘못된 버전/키·실행 플래그·관련 ID와 원문/query/token/PII/key 필드는 거부한다. fsync/readback 실패는 성공으로 보고하지 않으며 truncate·자동 복구하지 않는다. 구 parser로의 원복은 v2 포함 로그를 직접 다시 읽게 하는 방식이 아니다. Gateway를 끄거나 별도 검토한 새 private 경로를 사용하고 기존 로그를 보존해야 한다. 로컬 기록은 인증된 사람 승인·WORM·SIEM 인수가 아니다.

## 확인 결과와 확인하지 못한 결과

| 확인 | 결과·범위 |
|---|---|
| 최초 구현 묶음 |169 passed /1 skipped. 로컬 합성 회귀이며 skip을 PASS로 계산하지 않음 |
| P1 release guard 영향 묶음 |60 passed. 앞 묶음과 중복되는 testcase는 최신 결과로 대체하여 집계 |
| 기존 인증·RAG·backend·입출력 정책 영향 |217 passed. 세 XML의 classname/name별 최신 결과는 **395 PASS /1 SKIP**이며 단순 합산하지 않음. Windows symlink 권한 부족 1건은 미검증으로 유지 |
| Node/DOM UI 회귀 |합성 JWT·응답·DOM에서 명시 복원/거부·원문 비영속 표시 계약을 확인. 실제 브라우저·실제 사용자 인증과 별도 |
| 실제 임시 TLS HTTP |TLS1.3의12요청에서 기대 응답·no-store·일회성·타 소유자/tenant/role 거부·재사용 거부·close·idle 만료·감사 원문 비보존을 한정 PASS |
| 실제 브라우저 |IAB가 `NET::ERR_CERT_AUTHORITY_INVALID`에서 중단. 경고 우회·CA 설치·JWT 입력0. 양성 복원 UI는 BLOCKED |
| 실제 모델 |호출0. FixtureBackend가 `model_executed:false`로 합성 masked 출력을 반환했으며 승인 모델 왕복 증거가 아님 |

실제 TLS12요청은 masked generation, wrong owner/tenant/role, owner one-time release, replay, close용 generation, explicit close, closed-session 거부, 짧은 인증용 generation, 만료 인증 거부, Secret 무전송 차단이다. 타인 시도 후 소유자의 정상 복원은 성공했고 이미 소비된 세션의 crypto 참조는 없었다. idle timer가 후속 API 요청 전에 짧은 인증 세션을 제거했다. 성공 복원 응답의 합성 원문 일치는 확인했지만 receipt에 원문을 저장하지 않았다. 이때 실제 모델 요청은0이다.

실제 임시 서버는 loopback127.0.0.1:54181/PID22796으로 수신했고, 소유 session46614는 종료·exit0을 확인했다. 종료 영수증의 remaining_sessions는 빈 목록이며 fixture 호출3건·실제 모델0이다. 09:58:12Z의 별도 OS 조회에서도 PID22796과54181/11434 listener가 없었다. 운영 포트·신원·문서 변경은0이다. private `native-tls-01/client-verification-01.private.json`은7,311B/SHA `08b108e7ae5464c16dfa5cd2254c6e6966b4c4c2823a99aa80df6183a67d0a56`이며 제한된 audit33,856B의 SHA는 `ea8742279b994b525705a11ad1d508638be5061994751d49588ded65083ac75d`다. 해당 감사의 합성 PII 원문 비포함과 모든 RESTORE schema2/모델false는 이 범위에서 확인됐다.

기존 관제 콘솔8878은 동일 PID25456·기동 시각09:18:37.5070757Z를 유지한다. 표준 private 구성 SHA `b9efe261d3194b978c98980539b9e878b00f6a4153e5fbf8b5f20eea8c77e41b`와 공식 gate 원장 SHA `a719ee5bfe9ca0c711c766d139e11201afa81137901bc38b6da28d03fb985be7`는 이전 기록과 같다. 이전 FAIL·공식10 PASS/4 BLOCKED를 바꾸지 않았다.

## 운영 포트와 남은 인수

승인 Gateway 포트8080은 현재 `OracleXETNSListener` 서비스 PID4612가 점유한다. 읽기 조회로 서비스 PID·부모 services.exe·등록 binary 경로를 연결했지만 실제 실행 image 경로·업무 의존성·개별 socket 옵션은 미확인이다. 제외 포트 목록에8080이 없다는 사실만으로 WinError10013의 단일 원인을 확정하지 않는다. 기존 Oracle 서비스·예약·방화벽은 변경하지 않았다.

[DESIGN-ISSUE-018](../02-architecture/DESIGN-ISSUE-018-AI-GATEWAY-PORT-ADMISSION.md)과 [ADR 후보023](../02-architecture/ADR-CANDIDATE-023-AI-GATEWAY-LOOPBACK-PORT.md)은 운영 수신 포트8880 변경안의 **DRAFT/NOT APPROVED** 기록이다. CLI의 승인8080 기준은 유지하며 임시54181 기능 시험을 운영 포트 승인으로 승격하지 않는다. 실제 운영 신뢰 구성·모델 왕복·브라우저 양성 흐름·전면 우회 차단·Redis/WORM/실제 SIEM 감사·TC-E2E-003 전체는 별도 인수가 필요하다. 이전 모델 FAIL과 전체 gate를 그대로 둔다.

## Phase Result

Phase: 승인 PII-only 준비·일회 복원·로컬 감사와 제한된 TLS 확인  
Status: BLOCKED — 실제 브라우저 양성 흐름·모델 왕복·정식 운영 경로 미인수. 위 합성/실제 TLS 기능 범위만 한정 PASS.

### Completed
- 기본 off 메모리 세션·정확한 소유자/역할/두 해시·일회성/close/만료·감사 후 release guard·v1/v2 감사 호환·분리된 UI.

### Runtime Values
- 임시TLS1.3/54181/PID22796·소유 서버 종료exit0. 실제 모델0, 운영8080 미전환.

### Tests
- 고유 최신395 PASS/1 SKIP, 영향 범위 Ruff 통과. 실제 TLS12요청과 Node/DOM·브라우저 상태를 분리.

### Evidence
- EV-AI-006, protected `runtime/pii-restoration-2026-11-29/`의 사본·회귀·TLS·포트 읽기 기록.

### Issues
- 브라우저 인증서 신뢰·실제 모델·운영 trust/포트·전체 보안/감사/E2E 미인수. 이전 FAIL·skip 보존.

### Changes
- 기존 승인 정책 안의 선택적 PII 복원과 안전 감사 연결. VMware/버전·원천 판정·AI 검토·운영 조치 승인 변경0.

### Git
Branch: main  
Commit / SHA: 이 문서를 포함한 실제 전달 commit 이력 참조. 이 문서 내부에 자체 commit SHA를 예측해 넣지 않는다.

### Gate
Gate: 기존 공식 gate 유지  
Result: TC-E2E-003 전체·운영 Gateway·WORM/Redis/모델 왕복에 새 PASS를 부여하지 않음.

### Next Phase
인증서 신뢰·운영 신뢰 구성·포트의 명시 결정 이후 필요한 실제 화면/모델/운영 경로 인수를 분리해 진행한다.
