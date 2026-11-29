# JWT 주체·일회 nonce에 결속된 로컬 승인 실행 기록

2026-11-29 KST. **소유 범위 보완 후 임시 TLS의 합성25요청은 한정 PASS이며 정식 운영 승인 경로와 전체 프로젝트 인수는 BLOCKED다.** 기존 VMware·고정 모델·제품 버전·원천 판정·AI 검토·운영 승인 구분과 이전 FAIL을 유지한다. 관련 공개 증거는 [EV-AI-008](../../evidence/EV-AI-008/metadata.md)이며, 민감 원문·nonce·JWT·키는 이 문서에 싣지 않는다.

## 구현 범위

[AuthenticatedApprovalService](../../analyzer/ai/approvals/authenticated.py)는 신뢰 구성으로 선택한 제안 목록·요청 역할·검토 역할·안전 모드만 사용한다. 기본은 미구성이고 LIVE/MOCK는 거부한다. [Gateway HTTP](../../analyzer/ai/gateway/api.py)의 `/v1/hitl/proposals`, `/v1/hitl/requests`, `/v1/hitl/requests/{ticket_id}`, `/v1/hitl/requests/{ticket_id}/review`는 HTTPS·서명 검증된 JWT와 정확한 issuer/subject/tenant/roles를 요구한다. HTTP가 정책·역할·실행 모드·제안 원문을 새로 선택하지 못한다.

최초21요청 확인 후 catalog/list/create에도 서버 구성 issuer·tenant의 정확한 일치를 필수로 보강했으며, 그 후행 보완의 검증 결과는 기존21요청 영수증에 소급하지 않는다.

티켓은 UUIDv4이며 256비트 nonce를 발급 시 한 번 반환한다. [기존 JSON 저장소](../../analyzer/ai/approvals/repository.py)에는 nonce SHA-256만 보존한다. 만료는 생성 후900초와 요청자 JWT 만료 중 이른 시각이고, 정확한 만료 시각부터 검토를 거부한다. 동일 주체의 역할만 바꾼 자기 승인도 거부한다. 승인·거부 모두 nonce를 소비하고 재사용하지 못한다. 감사 직후에도 JWT·기한·현재 정책을 다시 확인한다.

검토 요청의 session HMAC은 해당 bearer 세션과 ticket/decision/nonce/proposal SHA/policy SHA의 정확한 바이트를 결속한다. 이는 사람의 비대칭 전자서명·실제 사람 신원 확인이나 bearer 탈취 후의 보호 증명이 아니다. 검토 성공은 로컬 제안의 APPROVED/REJECTED 기록이며 실제 조치를 실행하지 않는다. 기존 LOCAL_SELF_REPORTED 기록을 인증 승인으로 승격하지 않는다. 인증 결속 티켓은 legacy 조회에서 숨기며 legacy review/execute와 standalone executor의 우회를 거부한다.

## 감사와 저장 경계

[Gateway 감사](../../analyzer/ai/gateway/audit.py)는 outer7키와 기존 INSPECT/CHAT/RAG schema1·RESTORE schema2 바이트를 유지한다. HITL만 event13키/detail16키의 schema3로 append하며 관련 UUID는 티켓을 뜻한다. FINAL/ALLOW는 관련 UUID가 필수이고, 티켓 없는 catalog는 OUTPUT/ALLOW·관련 ID null을 사용한다. HITL의 backend attempted/response received/model executed는 모두 false다. 혼합 v1/v2/v3의 잘못된 버전·추가 raw 필드·허위 실행 플래그는 거부한다.

`GATEWAY_HITL_*_COMMIT_PREPARED` 감사 뒤 저장소를 commit한다. **감사 파일과 티켓 JSON 두 파일은 하나의 원자적 트랜잭션이 아니다.** 준비 감사가 남은 뒤 저장 실패가 발생할 수 있으므로 이를 commit·사용자 수신·실제 조치 완료의 증거로 읽지 않는다. 저장소의 OS lock·exact preimage·fsync/atomic replace와 nonce 단회 처리는 로컬 협력 프로세스 범위다. Redis 분산 nonce·WORM·SIEM 인수를 주장하지 않는다. 원복 시 구 parser로 schema3 로그를 직접 읽지 않고 기능을 끄거나 별도 검토한 private 경로를 사용하며 기존 로그를 보존한다.

## 확인 결과

| 확인 | 결과·한계 |
|---|---|
| 구현 묶음 | 최초409 PASS/1 SKIP와 소유 범위 영향95 PASS를 단순 합산하지 않았다. testcase별 최신 고유 **421 PASS/1 SKIP**. Windows symlink 권한 부족은 미검증이며 TestClient deprecation 경고를 보존했다. 영향 Ruff의 import 정렬2건 수정 후 남은 오류0 |
| 최초 임시 TLS | PID348/loopback50097에서 TLS1.3·서명 JWT·session HMAC을 사용한21HTTP가 기대 응답/no-store와 일치. 보완 전 범위로 보존하며 새 카탈로그 소유 범위의 증거로 소급하지 않음 |
| 최종 임시 TLS | PID23820/loopback63503의25HTTP는 기존21경계와 foreign issuer/tenant의 목록·복제 생성403을 확인. 비인가 목록/생성 후 신규 티켓0. TLS1.3/no-store·TLS1.2 거부. 주체/제안은 여전히 SYNTHETIC |
| 정상·거부 경계 | 생성/조회/별도 주체 승인·거부/만료 이력 조회200, 잘못된 MAC·자기 승인·타 tenant·잘못된 역할·세션 MAC 전이·decision 변조·무인증403, nonce 재사용409, 만료410, 클라이언트 모드 주입400 |
| 저장 결과 | private 티켓3개:APPROVED1/REJECTED1/EXPIRED1. 비인가 시도 후 같은 티켓 불변. 제품 JSON·감사에서 합성 nonce/JWT/raw subject 원문 비포함 |
| 최초 감사 |56행/46,204B/SHA `edd1facc86d2041cd5844f0d240e99653ac2b381a1dbd6c76abb9d2d58003452`와 최초 티켓 JSON/SHA `ce6844a07aa536070dc460e865cc4670dc261b3ff6831826f5dba04f5857ee8d` 보존 |
| 최종 감사 |65행 모두 HITL/schema3·모델 관련3플래그 false.52,892B/SHA `ac247a8f336b51b88f43b0d967f55f15ffd304eed45e988a2f6419d0a794f05c`. 최종 티켓 JSON5,526B/SHA `bee10f75747c560231249ba188240c9f581e17b83e4b727b91b4f3e37b52f8ba` |
| 정리 | 두 임시 서버 모두 exit0. 최초10:59:17.7600797Z·최종11:12:31.7212001Z OS 조회에서 각 소유 PID/listener와11434 listener 부재 확인. 실제 모델0·실제 조치0 |
| 실제 브라우저 | 이번 양성 흐름 미실행. 이전 인증서 차단을 새 화면 관측으로 대체하지 않으며 호스트 CA 설치·경고 우회 작업0. 브라우저 운영 인수 BLOCKED |

검증 자료는 제한된 `runtime/jwt-approval-2026-11-29/`의 최초/소유 범위 영향 XML·`tests-summary.private.json`과 `native-tls-01`/`native-tls-02`의 client-verification·cleanup·after-close 영수증에 보존했다. 시험 키·토큰·nonce·원문을 공개 증거에 복사하지 않는다.

## 표준 콘솔 보존과 남은 제약

기존 표준 콘솔만 동일 구성으로 소스 반영 재기동했다. PID13072/기동11:00:09.0398783Z/소유 session49941이며 모델 상태는 NOT_REQUESTED·errors `{}`다.11:01:22.088967Z 읽기에서는 root/overview/등록 업무10개 조회200, 알 수 없는 legacy ticket404, retired execute403의5요청이 기대와 일치했다. 기존 승인 JSON2개·콘솔 구성·131,172B 업무 journal·공식 gate의5 pin은 변하지 않았다. 검토 지식의 승인30일 유효기간, reader의11월28·29일 index 범위와11월30일00:00Z 검토 종료를 임의 연장하지 않았다.

운영 Gateway8080은 기존 TNSLSNR/PID4612 점유 상태다. [ADR 후보023](../02-architecture/ADR-CANDIDATE-023-AI-GATEWAY-LOOPBACK-PORT.md)은 미승인이며 포트를 바꾸지 않았다. 정식 issuer/key/roles/TLS 구성·실제 브라우저·실제 사람 신원·실제 모델 왕복·LIVE 조치·전체 TC/E2E는 미인수다. C2 양성의 Victim→Attack8888 신규 연결은 승인 정책에 허용되지 않아 송신0·방화벽 완화0을 유지했다. 이번에 실제 nft 상태를 새로 조회하거나 패킷 차단을 시험한 것은 아니며, 이를 JWT 승인 구현의 성공 범위에 포함하지 않는다.

## Phase Result

Phase: JWT 결속 로컬 승인·거부와 임시 TLS 합성 경계 확인  
Status: **PASS**  
Scope: 최종25HTTP 및 로컬 구현 범위에 한정

### Completed
- 서버 선택 제안·주체/tenant/역할·nonce·두 해시·900초·정책 재확인과 local commit을 연결했다. 승인 결과의 실제 실행 승격과 legacy 우회를 차단했다.

### Runtime Values
- 임시 TLS PID348/50097과23820/63503 모두 종료·exit0·OS 부재 확인. 표준 콘솔 PID13072/8878·모델 NOT_REQUESTED. 모델/실제 조치0.

### Tests
- 최신 고유421 PASS/1 SKIP·경고 보존. 최초21/최종25 합성 TLS와 표준 콘솔5요청은 각 확인 범위이며 시험 개수로 합산하지 않는다.

### Evidence
- EV-AI-008 및 위 제한된 원시험 XML·선택 metadata·감사/티켓 SHA. 제품 원문·자격 증명은 공개하지 않는다.

### Issues
- 실제 브라우저/정식 운영 신뢰·포트 선택 미인수. 두 파일 원자성·Redis·WORM·SIEM·전체 E2E는 제공하지 않는다. 이전 FAIL과 공식10 PASS/4 BLOCKED 유지.

### Changes
- 승인 API/로컬 저장 결속·HITL 감사 schema3·검토 UI 및 좁은 회귀. VMware·모델·제품 버전·망 정책·원천 판정 변경0.

### Git
Branch: 이 문서 포함 전달 시 실제 Git 이력 참조  
Commit: 이 문서 포함 전달 commit 참조  
SHA: 발행된 실제 Git 이력 참조; 미확정 SHA를 기입하지 않음

### Gate
Gate: 전체 프로젝트·정식 운영 승인 경로  
Result: **BLOCKED** — 이 한정 결과로 기존 공식 원장을 갱신하지 않음

### Next Phase
정식 운영 신뢰 구성·포트 결정과 실제 브라우저 인수는 별도로 진행한다. 기존 Core 조사·보고서와 과거 판정·실패 기록은 계속 제공한다.
