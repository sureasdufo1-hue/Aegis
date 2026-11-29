# AI 차단 요청 이력 — 로컬 보존·표시 계약

Date: 2026-11-29, Asia/Seoul  
상태: 구현 소스 기준 설계 기록. 시험·실제 운영 인수 결과는 별도 실행 기록에서 확정한다.  
기준: [승인 ADR-020](../02-architecture/ADR-020-AI-INSPECTION-POLICY.md)

## 연결과 보존 범위

표준 호스트 설정의 선택 항목 `inspection_audit_log`가 명시된 경우에만 `InspectionAuditLog`를 연결한다. 경로는 기존 private 데이터 경계 안의 절대 경로이며 HTTP 입력으로 받지 않는다. 운영자는 부모 디렉터리의 실제 ACL을 확인해야 한다. 경로·모드 검사는 Windows ACL의 적합성 증명이 아니다. 미설정은 `NOT_CONFIGURED`, 설정된 저장소의 읽기·보존 실패는 `UNAVAILABLE`이다.

사건·자산·관측 AI 서비스는 입력 검사 또는 출력 검사에서 거부된 요청의 제한된 주석만 보존한다. 기존 일반 감사 로그를 이관하거나 합성 seed를 이력으로 적재하지 않는다. 기존 `AuditLogRecord`의 7개 필드(`id`, `timestamp`, `type`, `actor`, `action`, `result`, `detail`)를 재사용하며 `detail`에는 대상 결속·순번·이전/현재 entry SHA-256·안전한 검사 주석만 넣는다. 원문, 토큰 복원 맵, 비밀 값, OS 예외 문자열은 새로 저장하지 않는다.

쓰기·읽기는 프로세스 내 잠금과 OS 파일 잠금, plain file/FD·경로 동일성 검사, 유한 읽기를 사용한다. 저장 상한은 8MiB·2,048행·행당16KiB이며 초과·부분 행·손상은 고정 불가용으로 처리한다. 쓰기는 기존 bytes 뒤 한 번 append하고 flush/fsync 후 정확한 prefix와 새 행을 재조회한다. 실패 시 truncate·자동 재시도·자동 순환 삭제하지 않는다. 순번과 해시 연결은 로컬 일관성 검사이며 관리자 변조 저항, 외부 봉인, WORM 또는 SIEM 감사 완료 증거가 아니다. `.lock` 파일의 존재는 잠금 보유 상태를 뜻하지 않는다.

## 공개 응답 계약

기존 세 종류 AI 응답에 선택적 `security_inspection_history`를 붙인다. 새 전용 조회·자동 모델 호출은 없다.

| 경계 | 정확한 필드·값 |
|---|---|
| 이력 envelope — 7키 | `schema_version:1`, `scope:LOCAL_AI_INSPECTION_HISTORY_ONLY`, `status:AVAILABLE\|NOT_CONFIGURED\|UNAVAILABLE`, `records`, `raw_content_saved:false`, `history_only:true`, `binding_status:RETAINED_ATTEMPTS_ONLY` |
| 반환 행 — 6키 | `record_id`(INSP- + canonical UUIDv4), `recorded_at_utc`(UTC), `subject_type`, `subject_id`, `work_id`, `inspection` |
| 대상 결속 | case/asset은 해당 서버 등록 ID와 `work_id:null`; observation은 해당 obs-ID와 실제 등록 Work UUIDv4 모두 일치 |
| 반환 개수 | 해당 대상의 최근 보존 행 최대10개. 전체 요청 수·전체 보존 건수 아님. 비가용/미설정은 빈 배열 |

각 행의 `inspection`은 기존 안전한 14키 계약을 그대로 사용한다: `schema_version`, `scope`, `inspection_version`, `phase`, `decision`, `reason_codes`, `content_sha256`, `content_bytes`, `input_sha256`, `generate_request_dispatched`, `model_executed`, `generate_response_received`, `execution_outcome`, `raw_content_saved`. 원문 대신 nullable SHA/bytes와 고정 사유 코드만 전달한다.

- `INPUT`: 전송·응답 수신·모델 실행 모두 false, `NOT_DISPATCHED`. fingerprint 확정 전 거부된 요청의 `input_sha256:null`은 미확보 그대로 둔다. 과거 초안 SHA로 대체하지 않는다.
- `OUTPUT`: 전송·응답 수신은 true. 실행 완료가 입증되지 않으면 `UNKNOWN`/nullable 실행 상태를 보존하고, 확인된 완료 후 출력 거부만 `COMPLETED_OUTPUT_REJECTED`로 구분한다.
- `AVAILABLE`은 해당 로컬 읽기 성공만 뜻한다. 현재 입력 검사, 원천 실측, 로컬 검토의 인증된 사람 승인, 안전 판정으로 승격하지 않는다.

## 서비스·화면·보고서 동작

입력 검사는 budget 예약·생성 상태 변경·모델 전송 전에 수행한다. 필수로 설정한 이력 저장소가 불가용하면 새 생성을 허용하지 않으며 기존 관제·업무·초안·검토 읽기는 별도로 유지한다. 거부 자체를 보존하지 못해도 거부는 유지한다. 현재 요청의 메모리 주석 `security_inspection`과 보존 이력은 독립이다. 이후 성공 요청이 현재 주석을 정리해도 과거 이력은 남으며, 과거 BLOCK을 현재 초안의 검사 상태로 되살리지 않는다.

화면의 별도 **보존된 AI 차단 요청 이력** 패널은 기존 명시 조회 결과만 표시한다. 대상·UTC·ID·정확한 키·enum·최대10개를 검사하며 잘못된 주석은 이 패널만 불가용으로 격리한다. 기존 초안·검토·보고서를 숨기거나 새 자동 조회·저장·조치를 만들지 않는다. 원래 이력이 없는 응답도 호환한다.

403에는 전체 이력 대신 `security_inspection_preservation:{scope:LOCAL_APP_RECORD_ONLY,status:AVAILABLE|UNAVAILABLE|NOT_CONFIGURED}`만 선택적으로 보낸다. `UNAVAILABLE` 또는 잘못된 보존 주석이면 “차단은 유지했으나 로컬 이력 보존을 확인하지 못했습니다.”를 덧붙인다. 유효한 현재 차단 주석을 버리지 않으며 기존 16KiB 오류 응답 제한을 유지한다.

보고서는 기존 완성 본문 뒤 별도 이력 부록을 추가한다. 이력이 없거나 미설정·빈 성공 이력인 경우 이전 보고서 bytes를 유지한다. 과거 행의 입력 SHA는 현재 초안 SHA와 달라도 과거 요청으로 표시하며, 대상 결속 오류·보존 불가용은 별도 미확인 안내로 남긴다. 원천 판정·AI 채택·조치 승인·모델 입력/초안/검토 해시를 이 주석으로 변경하지 않는다.

## 구현 참조와 남은 인수

- [로컬 감사 저장소](../../dashboard/audit.py), [AI 주석·서비스·보고서](../../dashboard/case_briefing.py)
- [관측 AI 결속](../../dashboard/observation_briefing.py), [호스트 설정](../../dashboard/bootstrap.py), [API 거부 응답](../../dashboard/app.py)
- [세 화면의 독립 이력 표시](../../dashboard/static/console.js), [좁은 UI 회귀](../../tests/test_inspection_history_shell.py)

이 문서는 소스 계약만 기록한다. 차단 INPUT/OUTPUT 실증, 재시작 후 재조회, 저장소 불가용 시 무전송·기존 초안 보존, 실제 화면·보고서의 동일 대상 결속은 후속 실행 기록으로 남긴다. 인라인 gateway8080, 인증/RBAC, 외부 SIEM/WORM, 전체 포맷 DLP·NER 지원 완료로 확장하지 않는다.

## Phase Result

Phase: 로컬 AI 차단 이력 설계 기록 / 운영 인수 대기  
Status: BLOCKED — 이 문서 작성에서는 시험·운영 확인을 수행하지 않음; 구현 결함 판정을 뜻하지 않음.

### Completed
- 현행 소스의 선택적 저장소·안전한 공개 계약·현재 주석과 과거 이력 분리 기록.

### Runtime Values
- 신규 조회·변경 없음. 현재 실행 상태는 이 문서에서 주장하지 않음.

### Tests
- 실행0. 결과는 별도 실행 기록에서 확정.

### Evidence
- 위 구현 소스와 승인 ADR-020. 새 실측 증거 생성 없음.

### Issues
- 시험·운영 인수 대기. `AVAILABLE`과 전체 감사 완료를 구별해야 함.

### Changes
- 이 설계 문서만 신규 작성. 정책·서비스·UI·원천·판정 변경 없음.

### Git
Branch: 변경 없음  
Commit: 이 문서의 전달 Git 이력 참조  
SHA: 미생성 — 임의 commit SHA를 기재하지 않음.

### Gate
Gate: 기존 공식 gate 유지  
Result: 이 문서로 새 PASS를 부여하지 않음.

### Next Phase
구현 묶음의 필요한 회귀·제한된 운영 확인과 별도 실행 기록.
