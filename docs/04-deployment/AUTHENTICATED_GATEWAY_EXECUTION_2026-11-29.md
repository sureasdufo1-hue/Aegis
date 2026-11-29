# 인증된 AI 요청 진입점·검색 전 권한 검사

2026-11-29 KST. [EV-AI-005](../../evidence/EV-AI-005/metadata.md)는 구현계획 §41–43·§56–57과 승인 ADR-020의 요청 경계를 구현하고 확인한 범위다. 기존 콘솔·실측/보존/미확인 구분·모델/VMware/제품 버전을 유지한다.

## 구현과 표준 진입점

[실행기](../../scripts/run_ai_gateway.py)는 운영자가 선택한 [private 구성 예시](../../config/ai-gateway.example.json)를 읽고 loopback8080/TLS1.3에서 별도 Gateway를 구성한다. 자동 키 생성·JWT 발급·새 계정/역할·모델 다운로드·서비스/방화벽 변경은 없다. 기본 `owned_model=null`, `allowed_chat_roles=[]`, `rag=null`이며 신뢰 구성 없이 요청을 허용하지 않는다.

```powershell
python scripts/run_ai_gateway.py --config C:\OPERATOR_PRIVATE\ai-gateway.private.json
```

운영 구성은 명시한 issuer·단일 audience·기존 무작위 키 파일/SHA·허용 역할을 사용한다. 서명 HS256을 고정하고 만료/발급/유효 시작·issuer/audience·tenant·역할을 검증한다. client가 알고리즘·외부 키 URL·정책·모델·원문 경로를 고르지 못한다. 역할 문자열 alias는 만들지 않는다. JWT 검증은 [RFC8725의 알고리즘·키·issuer/audience 검증 원칙](https://www.rfc-editor.org/rfc/rfc8725.html)에 따른 제한 프로필이며 IdP/SSO·키 회전/폐기·mTLS 완료 선언은 아니다.

| 제품 경로 | 동작 |
|---|---|
| `POST /v1/prompt/inspect` | 인증 후 bounded JSON·정규화·기존 Prompt/DLP 검사. Secret 또는 PII5건 이상은403, 1~4건은 새 마스킹 사본의 digest만 반환. prompt·토큰맵을 반환/기록하지 않음 |
| `POST /v1/rag/search` | 검증 principal의 정확 tenant/role과 서버 문서 정책을 원문 읽기 전에 적용. 문서 정책 누락/비인가403·문서0, 질의/문서 원문 없는 감사. 이미 전체 문서를 읽은 Store는 거부 |
| `POST /v1/chat/completions` | 승인 모델만 선택, system/developer 역할·추가 옵션/도구 거부. 입력 검사·명시 chat 역할·감사 후 이미 CLI가 소유한 provider에만 전달. 출력 검사·발급 토큰 범위·만료 재확인 후 반환. backend 미설정503·fallback 없음 |
| `GET /healthz`, `/readyz` | liveness만200. Redis/OPA/Elastic/우회 차단의 실제 연결 인수는 없으므로 readiness503/NOT_VERIFIED를 유지 |

RAG 구성의 `admissions`는 기존 `KnowledgeAdmission` 원문 SHA·검토·기간·scope를 사용한다. 별도 `document_policies`는 `document_id`, `tenant_id`, `allowed_roles`의 서버 설정이며 HTTP에서 등록하지 않는다. 기존 두 지식 문서와 SSH 교훈의 등록·30일 기한·선택 상태를 변경하거나 LOCAL_SELF_REPORTED를 사용자 인증으로 승격하지 않았다. 현재 검색은 keyword overlap이며 BGE/Elasticsearch kNN으로 표시하지 않는다.

감사는 기존7키 `AuditLogRecord` 모양과 고정 digest metadata를 별도 private JSONL에 기록한다. 협력 프로세스 OS lock·fsync·readback·손상 거부를 적용하고, 감사 실패는 전송 전 차단 또는 이미 받은 응답의 비노출로 처리한다. 로컬 파일 감사이며 WORM·`soc-audit-*` 적재·전체 감사100% 보장은 아니다.

## 기존 분석 경로 수정

기존 `/api/console/cases/{id}/ai-analysis`는 정확한 전체 payload의 순수 preflight를 cache 제거 전에 실행한다. INPUT 거부는403·전송0·기존 초안/binding/검토를 보존한다. OUTPUT 거부는 이미 실행된 상태를 구분하고 옛 ACCEPT 초안을 부활시키지 않는다. 같은 기존 차단 이력에 원문 없이 연결한다. provider를 직접 호출해도 자체 입력 검사를 유지한다.

모델 없는 기존8878 콘솔만 같은 구성으로 재실행했다. reader 날짜/종료·설정 bytes·업무 journal32기록의 bytes/SHA를 보존했고 bootstrap 오류0·모델 NOT_REQUESTED를 확인했다. 새 업무·검토·조치 승인은 없다. 이 재기동으로 모든 기존 호출을 HTTP Gateway로 이전하거나 네트워크 직결을 차단했다고 주장하지 않는다.

## 확인 결과와 보존한 실패

- 최신 고유 회귀 **421 PASS / 2 SKIP**, 실패/오류0. Windows symlink 권한이 없는 두 시험은 미검증이다. 최초 실행의 legacy fixture8오류는 Windows 내부 asyncio 통신까지 전역 차단한 시험 설정 문제였고 원 XML을 보존했다. provider/HTTP 전송 차단으로 범위를 수정한 뒤 해당9건이 통과했다.
- 독립 검토의 두 수명 결함도 수정했다. 감사 I/O 뒤 실제 전송 직전, RAG 읽기/응답 전 시계를 다시 관측해 JWT·문서 만료와 시계 역행을 처리한다. 영향83건과 고정 backend 계약6건을 확인했다. lint는 이번 새 파일 범위에서 통과했고, 기존 app의9개 finding은 전후 동일·새 finding0이다. 최초 lint 비교 helper의 Windows TextIO 줄바꿈 변환 문제는 원 결과를 보존하고 exact bytes 입력으로 바로잡았다.
- 합성 입력의 실제 임시 TLS1.3 프로세스에12개 HTTP 요청을 보냈다. missing/expired/tampered JWT·직접/인코딩 주입·Secret·PII5건은403, PII-only는MASK, backend 미설정은503이었다. tier1은 허용 문서1개만 읽고 tier3는2개를 읽었으며 다른 tenant 문서 읽기는0이었다. Python audit hook으로 원문 open과 각 trace ID를 대조했다.
- TLS1.2 handshake 거부,12개 요청의 최종 trace가 로컬 감사37개 기록에 포함됨, 해당 감사에서 합성 민감 문장 비노출·모델/전송false를 확인했다. 임시 PID27832·포트55677은 종료코드0으로 정리했다. 테스트 CA는 호스트 신뢰 저장소에 설치하지 않았다.
- client RTT는16.7–553.1ms였다. cold start/TLS/로컬 감사 등을 포함한 왕복이며,50ms 인라인 처리/P95 SLA 성공 근거로 사용하지 않는다. 실제 모델 생성·PII 권한 복원/UI·semantic/NER·OPA·ES/WORM·전체 E2E는 미인수다.

승인8080은 기존 listener와 bind 거부가 있어 **배포 BLOCKED**다. [DESIGN-ISSUE-018](../02-architecture/DESIGN-ISSUE-018-AI-GATEWAY-PORT-ADMISSION.md)의 원인 범위와 변경 검토를 따른다. 기존 프로세스를 종료하거나 운영 포트를 임의로 바꾸지 않았다.

[TC-E2E-003](../05-testing/11_TEST_PLAN.md)은 최신 ADR-020에 따라 PII-only MASK/권한 복원 분기와 Secret BLOCK/전송0 분기로 정합화했다. 원 TC·Zero Leakage·전체 범위·NOT_RUN은 유지한다. Secret을 모델로 보낸 뒤 복원하는 옛 문안을 최신 요구로 적용하지 않는다.

## Phase Result

Phase: 인증된 Gateway·검색 전 ACL·기존 분석 입력 경계 구현.  
Status: PASS — 코드·합성 회귀·임시 TLS 기능 확인 범위.

Completed: JWT·bounded 인입·입출력 검사·요청별 로컬 감사·pre-read ACL·고정 provider adapter·명시 실행기·legacy 상태 보존.  
Runtime Values: 임시127.0.0.1:55677/TLS1.3/PID27832 종료0. 기존8080/PID4612 유지. 기존8878은 동일 모델 비활성 구성.  
Tests: 최신 고유421 PASS/2 SKIP, 실제 HTTP12건의 합성 입력. 원 최초 오류 보존.  
Evidence: EV-AI-005의 선택 metadata·해시, private `runtime/authenticated-gateway-2026-11-29/`.  
Issues: 운영8080/실제 신뢰 설정·모델 왕복·권한 복원·전면 PEP·전체 감사/성능 미인수.  
Changes: 위 요청 경계 코드·시험 문안·운영 지침만. VM/망/고정 버전/원 FAIL/승인 상태 유지.  
Git: main, 이 문서를 포함한 실제 전달 commit 이력 참조.  
Gate: 정식10 PASS/4 BLOCKED·GATE-ANALYSIS/TUNE/E2E/PORTFOLIO 불변.  
Result: BLOCKED — 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.  
Next Phase:8080과 실제 신뢰/역할 정책을 먼저 확정한 뒤 운영 경유와 모델/권한 복원·SIEM 연결을 이어간다. 미승인 ADR018/021/022는 적용하지 않는다.
