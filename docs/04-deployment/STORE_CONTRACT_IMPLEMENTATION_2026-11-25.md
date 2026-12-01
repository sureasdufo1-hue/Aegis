# 통합 이벤트·저장 권한·원문 연결 구현 기록

Date: 2026-11-25, Asia/Seoul. 사용자 요청의 다음 단계1~2를 구현한다. VMware 역할·망·passive sensor·고정 제품 버전과 기존 Wazuh Agent 경로는 유지한다. 이 작업은 새 대시보드의 live collector를 활성화하거나 저장소에 계정·색인·별칭을 적용하는 배포가 아니다.

## 계약과 구성

사용자는 [ADR 후보017](../02-architecture/ADR-CANDIDATE-017-UNIFIED-EVENT-CONTRACT.md)의 **A안(8개 도메인·UUIDv4·숫자 심각도)**을 승인했다. [승인 ADR-017](../02-architecture/ADR-017-UNIFIED-EVENT-CONTRACT.md)에 따라 기존 fragment와 전체 공통 이벤트를 구분한다. ADR-015의 hash keyword+manifest, ADR-016의 발생·producer 생성·adapter 수신·저장 응답 관측 시각 분리는 유지한다.

| 파일 | 구현 범위 |
|---|---|
| `analyzer/unified_event.py` | 엄격한 공통 이벤트 모델·명시적 보강·전체 매핑 생성. 원문 기본 serialization/repr 제외 |
| `analyzer/store_policy.py` | 개별 원문 hash/길이/관측 ID와 manifest/seal, principal·alias/index·검토 만료의 결속, 기본 거부 정책 |
| `analyzer/store_target.py` | Elasticsearch와 Wazuh Indexer/OpenSearch를 명시적으로 구분한 대상·매핑·권한 descriptor 준비와 SHA 확인 |
| `analyzer/store_journal.py` | 원문을 포함하지 않는 저장 시도 전 intent와 종료 결과의 배타 생성·해시·범위 제한·재조정 조회 |
| `analyzer/store_execution.py` | 정책·대상·인증정보의 principal·TLS identity·archive 결속을 확인한 한 번의 저장/재조회 실행 경로 |
| `analyzer/ecs_store.py`, `ecs_pipeline.py` | 원래의 fragment 경로를 보존하며 명시적 전체 이벤트 보강과 정확한 전체 문서 재조회 대조를 연결 |

전체 이벤트는 누락된 위험 점수·confidence·심각도·도메인·trace ID를 임의 생성하지 않는다. 명시적 보강에도 원천 좌표·원문·발생/수집/생성 시각을 덮어쓰거나 없는 source 값을 채우도록 허용하지 않는다. 전체 schema 검증은 공통 계약의 형식·자료형·원문 해시 검증이며 실제 원천 매핑·분류의 진실성이나 runtime 인수와 다르다.

## 최소권한과 backend 차이

[정책 계약](../ai/STORE_POLICY_CONTRACT.md)은 PUBLIC/INTERNAL로 명시 검토된 원문의 개별 승인만 수용한다. 원문과 전체 전송 문서를 제한된 민감정보 패턴으로 검사하며 검출/예산 초과/미지 상태를 거부한다. 원문 bytes를 바꾸어 저장 성공으로 처리하지 않는다. 내장 검사는 완전한 DLP가 아니며 더 민감한 분류·마스킹된 파생 자료의 별도 정책을 대체하지 않는다.

[저장 준비](../../infrastructure/storage-preparation/README.md)는 대시보드 reader와 writer/readback의 역할을 분리한다. reader는 원문을 제외한 정확한 metadata field allowlist의 FLS를 요청한다. FLS의 라이선스·플러그인·실효성은 실제 인수 전까지 미확인이다. admin·wildcard 권한으로 우회하지 않는다.

Elasticsearch 저장 대상은 승인8.19.20과 기존 exact alias/backing index를 요구하며 `create_doc`와 해당 문서 재조회 권한만 준비한다. OpenSearch의 일반 index 권한은 교체도 허용하므로 서버 측 create-only writer로 표현하지 않는다. OpenSearch에는 read-only 준비만 허용하고 이 새 writer 경로는 차단한다. 기존 Wazuh 수집·보관 경로를 Elasticsearch로 대체하거나 두 저장소의 승인을 합치지 않는다. 현재 실제 target/alias/계정/권한·FLS가 준비됐다고 주장하지 않는다.

## 원문 저장과 불확실성

실제 실행은 `execute_reviewed_archived_alert()`를 명시적으로 호출할 때만 가능하다. 호출자는 복구·저장소·가시성·대상 준비·실제 최소권한·CA를 확인한 뒤 sealed archive, 명시적 수신 시각/모드, 검토 정책, 준비된 전체 계약 target, private TLS transport, private journal과 보강 자료를 제공해야 한다. 호출 자체가 실제 원문 읽기와 외부 쓰기를 수행할 수 있으므로 import/startup/UI 조회에 연결하지 않았다.

원문 export와 통신 전에 intent를 기록한다. 기존 별칭에 `_create`를 한 번 수행하고 응답의 정확한 concrete index/document ID를 재조회해 전체 JSON의 자료형·값과 원문 UTF-8/SHA를 비교한다. 409·권한 거부·응답 유실·불일치를 덮어쓰기·다른 ID·자동 replay로 해소하지 않는다. 요청이 서버에 도달했을 수 있으면 `STORE_OUTCOME_UNCERTAIN`로 남긴다. terminal 기록이 실패해도 이미 확보한 원문 없는 store receipt와 intent를 보존한다.

장부는 새 파일 배타 생성·파일 fsync·실제 권한 callback·bounded readback을 사용한다. 알 수 없거나 손상된 결과는 정상 종료로 해석하지 않는다. 이 장부는 로컬 metadata staging이며 승인 `soc-dlq-*`, 파일시스템 WORM, 전원 장애 복구 또는 모든 TOCTOU 제거를 입증하지 않는다. 원문은 sealed RawArchive에 별도로 남는다. 장부/원문 폴더를 웹 정적 경로에 노출하지 않는다.

## 후행 확인과 현재 상태

구현 묶음을 고정한 뒤 새 공통 모델·정책·target·장부·실행 조합과 기존 ECS adapter/store/transport/pipeline/archive/ingestion을 확인했다. 최종 **370 passed, 2 skipped in 11.95s**, exit0이다. JUnit은372개·실패0·오류0·생략2·11.799초다. 합성 fixture·가짜 transport의 시험은 실제 backend·인증·FLS·Lab 증거가 아니다. 실제 TLS/권한 음성·저장/재조회·새 사건 PCAP→EVE→Wazuh→화면은 후속 운영 인수다.

최초 실행의369 passed·2 skipped·2 errors도 [EV-REPO-019](../../evidence/EV-REPO-019/metadata.md)에 보존했다. 기존2MiB 초과 응답 fixture의 자동 node ID가 Windows 환경변수 길이 제한을 넘었다. 입력·기대값을 유지한 채 짧은 시험 ID만 지정하고 같은 묶음을 재실행했다. 두 SKIP은 Windows에서 심볼릭 링크 생성 불가로 생략된 기존 ingestion leaf/parent ancestry 시험이며 미검증이다.

```powershell
$env:LLM_PROVIDER = 'mock'
.venv/Scripts/python.exe -m pytest tests/test_unified_event.py tests/test_store_policy.py tests/test_store_target.py tests/test_store_journal.py tests/test_store_execution.py tests/test_ecs_event_adapter.py tests/test_ecs_store.py tests/test_ecs_transport.py tests/test_ecs_pipeline.py tests/test_raw_archive.py tests/test_archived_ingestion.py -q --basetemp runtime/store-contract-2026-11-25/pytest-temp-02 --junitxml=runtime/store-contract-2026-11-25/pytest-02.xml
```

## Phase Result

Phase: 계획1~2의 통합 이벤트·저장 권한·원문 연결 구현  
Status: **BLOCKED — 실제 운영 인수 전. 실행된 로컬370개만 PASS**

### Completed

- 승인 계약의 source 구현과 실제 실행 가능한 opt-in 연결, 준비 artifact와 후행 시험 소스를 작성했다.
- 정적 검토에서 미지 장부 결과의 정상 종료 오판·사전 거부와 원격 부작용 구분·terminal 실패 시 receipt 유실·원천 생성 시각 보강 경계를 보완했다.

### Runtime Values

- 새 VM·네트워크·IDS·Wazuh·저장 계정/색인/별칭 적용: 없음.
- 실제 새 destination·backend 권한/FLS·현재 collector: NOT VERIFIED.

### Tests

- 최종 로컬370 PASS·2 SKIP·0 FAIL·0 ERROR, exit0. 최초 환경 오류와 생략 범위를 보존한다.
- 실제 계정/RBAC/FLS/TLS와 서버 create/readback·source별 runtime profile은 미검증이다.

### Evidence

- 사용자 ADR-017 A안 승인과 [EV-REPO-019](../../evidence/EV-REPO-019/metadata.md)의 원본/소스 해시·실행 결과. 새 runtime PASS evidence 없음.
- 변경 전 기존 dirty `ecs_pipeline.py`·`ecs_store.py` 사본/해시는 private `runtime/store-contract-2026-11-25/preimages-01/`에 보존한다. 승인 문서 사본은 같은 차수의 `schema-preimages-01/`에 보존한다.

### Issues

- 실제 target 관측과 계정·라이선스/FLS·TLS·저장/재조회, source별 전체 필드 매핑과 현재 수집 연결은 남아 있다.
- 기존 원문 UTF-8 FAIL은 역사 이력으로 유지하며 새 경로가 이를 소급 해소하지 않는다.

### Changes

- 승인 ADR의 좁은 계약 정합화, 새 소스·후행 시험·준비 문서와 기존 두 파일의 선택적 연결을 추가했다.
- VMware 구조·고정 버전·정식 gate 원장·기존 sealed 증거는 유지한다.

### Git

Branch: `main`  
Commit: 새 stage/commit/push 없음  
SHA: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

Gate: 실행된 로컬370개 범위만 PASS, 생략2개·실제 저장 인수 BLOCKED. 기존 최소조건9 PASS/5 BLOCKED는 승격하지 않는다.  
Result: 전체 SIEM/E2E/Release **BLOCKED**.

### Next Phase

다음은 실제 승인 저장 경로의 readiness·복구·최소권한·FLS·TLS·exact create/readback 인수다. 목적지 발견 전 새 인프라를 기동하거나 포트를 재할당하지 않는다. 현재 수집 어댑터와 사건·조사 화면 연결은 그 결과를 바탕으로 진행한다.
