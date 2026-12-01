# 원문 저장 정책 계약 — 구현 준비

Date: 2026-11-25. Status: **BLOCKED — 실제 운영 인수 전**. [REPO019](../../evidence/EV-REPO-019/metadata.md)의 묶음 로컬370 PASS·2 SKIP과 실제 계정/RBAC/FLS·저장 인수를 구분한다. 사용자 승인한 준비 범위이며 이 문서는 새로운 운영 PASS가 아니다.

`analyzer/store_policy.py`는 기존 `StorePolicyGuard` 호출에 연결하는 명시적 정책 구현이다. `PolicyPrincipal`, `OriginalApproval`, `StoreReview`는 frozen 데이터다. principal·역할·검토자·검토/만료 시각·정확한 alias와 concrete index·manifest/seal SHA·observation ID·원문 SHA/길이·provenance·문서 ID·개별 내용 검토 참조를 호출자가 전달한다. 파일/환경변수/자격증명을 자동으로 읽지 않고 네트워크·기동·권한 변경을 수행하지 않는다.

## 권한과 실패 경계

- `INGEST_WRITER`는 승인된 한 observation/document/alias에만 `EXPORT_ORIGINAL`, `CREATE`, `READBACK`, `VERIFY_READBACK`을 허용한다. 미지 action·빈/와일드카드 허용·admin 계정·검토 전/만료 경계·잘못된 시각·commitment 불일치는 거부한다.
- `DASHBOARD_READER`는 위 원문/저장 action을 전부 거부한다. `metadata_query_allowed(alias, fields)`는 명시적인 안전 metadata projection만 허용하며 `event.original`, 와일드카드, 빈 projection과 다른 alias는 거부한다. 실제 서버 쿼리의 projection·반환 자료 검증은 호출자가 집행해야 한다.
- `archive_guard`는 **이미 sealed된 package**의 metadata export/resolve/release에 연결한다. archive의 seal/hash 검사와 실제 OS ACL guard를 대체하지 않는다. 새 `STORE`는 허용하지 않으며, 수집/보관 검토와 sealed 자료의 저장 검토는 별도 단계다.
- `RUNTIME`이라는 레이블만으로 출처가 입증되지 않는다. 허용은 개별 원문 SHA+observation과 manifest/seal 검토에 결속된다. UNKNOWN은 허용하지 않으며 SYNTHETIC은 명시 승인한 시험 자료로만 남는다. 이 정책은 합성을 실측으로 바꾸거나 현재 dashboard 통계로 승격하지 않는다.

## 원문 보호

원문은 실제 UTF-8 bytes/길이/SHA와 일치해야 한다. 줄바꿈을 제거하거나 내용을 마스킹한 뒤 같은 원문으로 저장하지 않는다. 원문1MiB·문서2MiB 상한, JSON 중복 key/해석 실패·깊이32/노드20,000 초과는 거부한다. 내장 rejector는 비밀번호·토큰·인증/쿠키 key, private key/AWS/GitHub/JWT/Bearer/Basic 표식과 기준서의 PII 패턴을 검사하며 JSON escape로 감춘 문자열도 검사한다. 추가 `sensitive_content_guard(bytes)`는 더 제한할 수 있고 내장 거부를 해제할 수 없다. 오류는 고정 코드 또는 `False`이며 원문/검출값을 반환하지 않는다.

이 유한 검사와 개별 내용 검토는 **완전한 DLP 구현이나 유출률0의 검증 결과가 아니다**. 새로운 민감정보 유형·인코딩·운영 입력은 별도 검토해야 하며 PUBLIC/INTERNAL 이외의 원문은 이 경로에서 거부한다. 기존 원문 UTF-8 FAIL을 소급 변경하지 않는다.

## 실제 인증·운영 인수와 구분

주입된 principal/authentication_reference와 review는 신뢰할 수 있는 호출자 입력이다. 이 모듈이 로그인·서명 검증·backend security role·Windows ACL을 구현하거나 인증한 것은 아니다. 실제 backend 최소권한 계정, field 제한, 정책 원본 보관/인가, TLS identity, 실제 create/readback 및 권한 음성 시험은 별도 인수 대상이다. `metadata_receipt()`는 `backend_rbac_verified=false`, `complete_dlp_verified=false`, `runtime_verified=false`를 유지한다.

후행 회귀 소스는 `tests/test_store_policy.py`이며 모든 자료는 **SYNTHETIC**이다. 사용자 요청대로 구현 묶음 완료 전 시험·compile/import·외부 접속·운영 적용을 실행하지 않았다. 승인 VMware 구조·고정 버전·gate 원장·기존 sealed evidence를 변경하지 않았다.
