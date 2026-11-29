# JWT 주체에 결속된 로컬 제안 검토

기존 Gateway의 JWT 검증과 승인 저장소를 연결한다. 새 요청은 서버에 등록한 제안을 선택하고, 같은 발급자·테넌트의 허용 역할을 가진 **다른 subject**만 승인·거부한다. 기존 AI 초안 채택·원천/침해 판정·자기 기재 검토 이력을 변경하지 않는다. 현재 결과는 로컬 제안 상태이며 실제 대응 권한 발급·집행이 아니다.

## 신뢰 구성과 입력

`config/ai-gateway.example.json`의 `hitl`은 기본 null이다. 활성 구성은 `approval_store`, `proposals`, `allow_request_roles`, `allow_review_roles`, `execution_mode`, `tenant_id`를 모두 지정한다. 발급자는 기존 JWT 신뢰 구성에서만 가져온다. 목록 조회·생성부터 해당 발급자/테넌트에 한정하고 첫 요청자로 소유 범위를 추정하지 않는다. 역할은 JWT 신뢰 구성의 정확한 허용 역할에 포함돼야 한다. 제안은 `ProposedAction`의8필드 전체이며 요청자가 문안·대상·역할·TTL·모드를 제출하지 못한다. CLI는 최대16개를 받고 중복 ID·추가 필드·비정수 기간·보호 대상·LIVE/MOCK 모드를 거부한다. 운영 발급자·키·역할·카탈로그를 자동 생성하지 않는다.

승인 파일은 운영자가 보호된 기존 부모 디렉터리 아래에 선택한다. 실제 기존 승인 파일을 묵시적으로 이관하지 않는다. 경로/파일 형식·잠금 검사는 NTFS ACL 자체의 검증이 아니며, Windows mode 비트만으로 기밀성을 주장하지 않는다.

## HTTP 계약

| 경로 | 허용 입력과 결과 |
|---|---|
| `GET /v1/hitl/proposals` | 권한 있는 주체가 서버 등록 제안·문안·대상·제안 hash를 읽음 |
| `POST /v1/hitl/requests` | `{proposal_id}`만 제출. 최초 원자 저장부터 JWT 결속·최대900초·UUIDv4·nonce SHA를 포함. 원 nonce는 성공 응답에서 한 번만 반환 |
| `GET /v1/hitl/requests/{ticket_id}` | 허용 주체가 저장 대상·상태·두 hash·만료를 읽음. nonce 원문은 반환하지 않음 |
| `POST /v1/hitl/requests/{ticket_id}/review` | nonce·제안/정책 SHA·APPROVE/REJECT·session HMAC만 받음. 성공 시 상태와 소비 시각을 저장하며 실행하지 않음 |

모든 경로는 HTTPS·기존 고정 JWT 서명/issuer/audience/tenant/roles/시각 검증·로컬 감사를 요구한다. query를 통한 토큰/인자 전달은 거부한다. 검토는 원 발급자·테넌트와 정확히 일치해야 하며, subject가 요청자와 같으면 역할을 바꿔도 거부한다. 서명되지 않은 actor/role 본문은 받지 않는다. resource 오류·다른 주체는 고정 거부이며, 권한·nonce·두 hash가 맞은 뒤에만 만료410/재사용409를 구분한다.

제안 SHA는 전체 `ProposedAction`의 sorted ASCII JSON이다. 정책 SHA는 기존 `PolicyValidationResult`에서 관측 시각 `validated_at`만 제외한 같은 형식이다. 검토 시 저장 제안·서버 카탈로그·현재 정책·모드를 다시 대조한다. 만료는 발급 후900초와 요청자 JWT 만료 중 이른 값이며 갱신 JWT로 연장하지 않는다.

## Session HMAC 프로파일

검토 본문에서 signature를 제외한 다음 JSON을 키 순서 그대로 공백 없이 UTF-8로 만든다. 모든 값은 ASCII로 제한한다.

```json
{"decision":"APPROVE","nonce":"64자리 lowercase hex","policy_sha256":"64자리 hex","proposal_sha256":"64자리 hex","ticket_id":"canonical UUIDv4"}
```

현재 raw bearer JWT의 UTF-8 bytes를 HMAC-SHA256 key로 사용한다. `Authorization`의 `Bearer ` 접두사는 key에 포함하지 않는다. 브라우저는 WebCrypto의 비추출 HMAC key를 사용하고 서버는 고정시간 비교를 수행한다. key가 JWT 발급자의 서명 비밀키라는 뜻은 아니다. 이 전용 프로파일은 제안·결정·nonce·세션 bytes를 결속하며 공개키 전자서명·부인방지·bearer 탈취 방어·실제 사람 신원을 증명하지 않는다. HMAC과 bearer의 기밀성 경계는 [RFC2104](https://www.rfc-editor.org/rfc/rfc2104), [RFC6750](https://www.rfc-editor.org/rfc/rfc6750)을 참고한다.

## 저장·감사·실행 경계

`ApprovalAuthorization`은 issuer/tenant/requester subject·전체 principal·제안/정책·nonce의 SHA, 원 JWT 만료와 소비 시각·reviewer principal SHA만 저장한다. JWT·nonce·주체 원문은 저장하지 않는다. nonce는256bit CSPRNG의64hex이며 소비는 기존 OS 잠금·현재 상태 비교·원자 JSON 교체 안에서 한 번만 처리한다. 직접 Python principal은 서명 검증 증거가 아니며 호출자가 HTTP 검증 계약을 지켜야 한다.

서비스는 감사 callback 성공 뒤 JWT/TTL·nonce·현재 정책을 재검사하고 상태를 저장한다. 감사 schema3의 `CREATE/APPROVE/REJECT_COMMIT_PREPARED`는 저장 전 준비 기록이다. 감사 파일과 승인 JSON의 교차 원자성은 없으므로 준비 기록이 남아도 저장 실패일 수 있다. 성공 반환은 실제 저장 readback을 따른다. commit 뒤 JWT가 만료되면 응답을 거부할 수 있으나 이미 소비한 상태를 맹목 복구하지 않는다. Redis SETNX·분산 exactly-once·WORM·SIEM 수신 인수는 남아 있다.

이 기록은 옛 자기 기재 검토로 변경·집행할 수 없다. 기존 무인증 HTTP 목록/상세·통계에서 분리하며 repository의 legacy review/execute와 standalone executor도 거부한다. 신규 HTTP에 execute 경로는 없다. 고위험 대응의 다중 서명·실제 액추에이터 검증을 이 로컬 상태로 대체하지 않는다.

## UI와 원복

`/review`의 별도 영역은 제안 조회→요청 생성→다른 토큰으로 명시 재연결→서버 대상 조회→승인/거부 순서다. 조회와 입력의 ticket/두 hash가 일치해야 검토를 활성화한다. nonce는 메모리/화면에만 두고 토큰 교체·만료·숨김/종료 시 지운다. 지움은 서버 요청 취소가 아니다. JWT exp는 보존 기간을 앞당기는 힌트로만 사용하며 실제 권한은 서버가 재검증한다. 자동 복사·export·저장·모델 호출·실제 집행은 없다.

원복은 hitl을 null로 되돌리거나 소유 Gateway를 종료하는 방식이다. 신규 권한 기록과 schema3 감사는 보존한다. 새 파일을 옛 parser/자기 기재 경로로 직접 읽혀 승격하거나, 실패 기록을 truncate/재작성하지 않는다. 필요하면 별도 검토된 private 경로를 선택한다. 승인 VMware·고정 모델/버전·Gateway8080 및 미승인 포트 ADR023은 유지한다.
