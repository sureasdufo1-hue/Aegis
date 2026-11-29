# 자산 취약점 원천·수집 시점 문자열 대조

2026-11-29 KST. 기존 등록 자산의 취약점 결과와 KEV·수집 시점 주석을 읽는 별도 projection이다. 승인 VMware·모델·고정 버전·원 asset detail/context SHA·기존 Heartbleed 검토·생산자 판정·AI 원문/검토를 바꾸지 않는다. 새 DB·설정·수집기·모델·조치·검증 framework를 추가하지 않는다. 이 문서 자체는 실제 자산 영향 인수 결과가 아니다.

## 선택·범위·상태

`build_asset_evidence_comparison(detail, kev, evidence_loader, runtime_observation=None, runtime_registry_context_sha256=None)`를 서버가 호출한다. 원 `vulnerability_findings` 중 **전체 문자열이 명시적 CVE ID인 finding**만 대상이다. 자유문에서 CVE를 추출하거나 새 취약점을 탐지하지 않는다. 대상이 없으면 `None`이며 loader를 호출하지 않는다. SOC/patch의 기존0finding·기존 보고서 bytes는 그대로다.

KEV의 asset/context가 원 detail과 일치할 때 그 고정 사본의 `IN_CATALOG`를 먼저 표시하고, 이후 `source_asset_id / finding_id / cve_id` 순서로 결정론적으로 최대16개를 선택한다. KEV 미확인·미등재는 낮은 위험/안전 판정이 아니다. `counts`는 `total_findings`(원 finding 전체), `eligible_cve_findings`(명시 CVE), `selected_findings`(표시행 수), `omitted_findings`(eligible-selected)를 모두 보여준다. 비CVE는 total에만 포함한다. 332개 중16개를 읽은 결과를 전체 평가로 표시하지 않는다.

top `status`는 **선택한 원천 기록의 exact join 가용성**이다. 선택행 모두가 원천과 결속되면 `AVAILABLE`, 일부만 가능하면 `PARTIAL`, 한 행도 결속되지 않으면 `UNAVAILABLE`다. runtime 미제공·생략건수·원 출처 NOT_VERIFIED·현재 영향 미평가는 각각 별도 필드/한계이며 선택 원천 자료의 읽기 성공을 무한 PARTIAL로 고정하지 않는다. `AVAILABLE`은 실측 출처·현재 영향·패치·안전·침해 승인도 아니다.

## 로더와 정확한 원천 결속

projector는 원 finding의 `producer=assessment`, `source_asset_id`, reference SHA/origin과 등록 binding의 evidence SHA, source_status의 정확한 run ID를 대조한다. 로더는 HTTP가 정한 fact/신원/경로를 받지 않고 서버가 만든 최대16개의 다음 identity만 한 번 받는다.

```text
{finding_id, source_asset_id, run_id, source_sha256, cve_id}
```

`IntegratedAssetRegistry.comparison_evidence(asset_id, selected_finding_ids, origin)`은 이미 등록된 자산·명시 assessment binding만 선택한다. `AssessmentSQLiteSource`의 기존 pin/정규 파일/FD/크기/SHA·WAL 거부를 재사용하고 해당 source당 한 번 읽어 메모리 SQLite 한 개로 선택행을 처리한다. query_only·trusted_schema OFF·확장 로드 금지·SELECT/READ/제한 function authorizer·progress guard와64MiB/512행 상한을 유지한다. 16개 finding 때문에 같은 DB를16번 deserialize하지 않는다. 여러 producer/source의 동일 finding ID는 asset/run/SHA/CVE까지 결속하며 ID만으로 합치지 않는다.

별도 `read_assessment_comparison()`은 원 `read_assessment_impact()`·TARGET_CVE·그 반환값을 수정하지 않는다. 새 query는 원 source의 asset/run/run_target/finding/latest assessment를 정확히 확인한다. matched observation의 동일 run/asset/import/target을 대조하고, 패키지는 location의 **binary name와 architecture가 모두 정확히 같은 것만** 사용한다. advisory는 entry/snapshot/CVE/source package/distribution에 exact join한다. 필요한 선택 identity가 충돌하거나 advisory가 다른 CVE/배포판/소스 패키지를 가리키면 source를 불가용으로 남긴다.

관측 시각은 원 observation의 값만 사용하고 없으면 null이다. import/run/생산자 판정/advisory 시각을 별도 group으로 보존한다. 패키지 관측이 여러 개면 전체 matching record 수를 표시하고 `AMBIGUOUS`/source_record=null로 둔다. 첫 행/가장 최신/가장 낮은 버전을 임의 선택하지 않는다. 한 source에서 합성/미확인 표식이 있으면 기존 provenance 규칙대로 보존하며 H1을 붙였다는 이유로 원 결과를 실측으로 승격하지 않는다.

## 공개 DTO

선택적 `external_intelligence.evidence_comparison`은 다음 구조다.

```text
schema_version: 1
scope: ASSET_EVIDENCE_STRING_COMPARISON_ONLY
status: AVAILABLE | PARTIAL | UNAVAILABLE
asset_id, source_context_sha256, origin_filter
counts: {total_findings, eligible_cve_findings, selected_findings, omitted_findings}
rows: 최대16개
runtime_status: AVAILABLE | UNAVAILABLE | NOT_PROVIDED
runtime_registry_context_sha256: null | canonical all-context SHA
limitations: 고정 범위 안내
asset_impact, incident_verdict: NOT_EVALUATED
actions_created, model_calls: 0
approval_requests: []
comparison_sha256: 자기 projection 전체의 canonical SHA(본 hash 키 제외)
```

각 row는 `finding_id, cve_id, source_asset_id, origin, source_status, source_record_count, source_record, producer_assessment, kev, runtime_comparison, gaps, priority_reasons, reference_ids`를 갖는다.

- `source_status`: AVAILABLE/UNAVAILABLE/AMBIGUOUS. `source_record`는 유일한 결속 기록일 때만 object다. 기존 source DTO의 source asset/run/finding/SHA/origin·package·observation·ingestion·producer_assessment·vendor_advisory에 별도 cve_id를 추가한다. source record·선택 비교 hash·runtime receipt SHA는 서로 다른 digest다.
- row의 `producer_assessment`: 원 finding의 decision/manual_verdict/severity/reason을 보존한다. 안전하게 표시할 수 없는 선택 narrative는 null이다. 새 판정이 아니다.
- `kev`: 해당 고정 사본의 status·membership·reference_sha256만 연결한다. 목록 등재를 해당 자산의 affected/침해로 바꾸지 않는다.
- `runtime_comparison`: status와 asset/registry/context/receipt SHA·수집 시각, package_matches/library_matches·문자열 comparison을 분리한다. 아래 원천/시각 제한을 따른다.
- `gaps`와 `priority_reasons`는 코드가 정한 설명 코드다. KEV 등재/생산자 affected·검토 요청/원천 또는 runtime 부족을 **조사 순서의 이유**로 제시하며 AI 점수·침해 확률·조치 승인이 아니다.

gaps는 SOURCE_BINDING_UNAVAILABLE, SOURCE_RECORD_UNAVAILABLE, MULTIPLE_SOURCE_RECORDS, SOURCE_OBSERVATION_TIME_MISSING, PACKAGE_IDENTITY_INCOMPLETE, PACKAGE_VERSION_MISSING, VENDOR_ADVISORY_UNAVAILABLE, RUNTIME_NOT_PROVIDED, RUNTIME_BINDING_UNAVAILABLE, EXACT_RUNTIME_PACKAGE_NOT_FOUND, COLLECTION_TIME_NOT_EVENT_TIME, CURRENT_IMPACT_NOT_EVALUATED 중 해당 값이다. `EXACT_RUNTIME_PACKAGE_NOT_FOUND`는 source의 binary name/architecture가 있어 실제 대조를 수행한 경우에만 쓴다. 원천/패키지 신원 자체를 확보하지 못해 검색하지 않은 상태와 구분한다.

priority_reasons는 KEV_LISTED_REVIEW_PRIORITY, PRODUCER_AFFECTED_REVIEW, PRODUCER_REVIEW_REQUIRED, SOURCE_EVIDENCE_GAP, RUNTIME_COMPARISON_GAP 중 해당 값이다. 이 설명이 없다고 정기 안전/낮은 위험으로 판정하지 않는다.

## 수집 시점 정보의 연결과 문자열 비교

runtime은 기존 검증 reader가 반환한 단일 `ASSET_RUNTIME_COLLECTION_ONLY` 주석이다. asset ID와 `runtime_registry_context_sha256`이 주석의 `registry_context_sha256`에 정확히 일치할 때만 읽는다. origin 필터별 detail SHA와 canonical `detail(asset,'all')` SHA는 다를 수 있으므로 같다고 추정하지 않는다. 명시 canonical SHA가 없거나 다른 자산/H1·hash·수집/boot/service 결속·고정 authority가 맞지 않으면 **이 runtime 부분만 UNAVAILABLE**로 둔다. Debian의 원천 신원 공백을 Victim의 H1으로 메우지 않는다.

설치 패키지는 원 binary_name와 architecture가 모두 같은 runtime name/architecture일 때만 비교한다. 라이브러리는 `mapping_verified=true`이고 package_owner의 정확한 name/architecture가 같은 경우만 비교한다. 파일명은 basename이고 소유 패키지·파일 SHA와 메모리 전체 bytes를 구분한다. 비슷한 명칭, IP, source package 이름만으로 binary package를 연결하거나 arch suffix를 임의 제거하지 않는다.

문자열과 설치 상태가 실제 제공돼 비교할 수 있을 때만 `SAME_STRING / DIFFERENT_STRING`을 반환하고 그 외는 `NOT_COMPARABLE`이다. 설치 상태가 정확히 `install ok installed`가 아니면 비교 불가다. package와 library owner의 결과가 서로 다르면 top comparison은 NOT_COMPARABLE로 두고 개별 결과를 모두 보존한다. 동일 문자열도 CVE 적용/패치 완료/실행 메모리 버전 증명이 아니며 다른 문자열도 더 오래됨/취약함을 뜻하지 않는다. 일반 버전 수학·배포판 backport 추론·네트워크 접근·CVE 신규 탐지는 수행하지 않는다.

## 기존 결과·AI·보고서 보존

새 주석은 원 detail/context·기존 단일CVE impact·KEV reference·H1·생산자 결론·native AI input/draft/proof/review를 수정하지 않는다. 새 대조를 읽지 않은 기존 AI가 읽었다고 표시하지 않는다. `append_asset_evidence_comparison_markdown(original, comparison)`은 comparison=None이면 동일 bytes를 그대로 반환하고, 존재할 때만 원 보고서 전체를 정확한 prefix로 보존한 부록을 추가한다. 모델 생성·원문 저장 인수를 새 선행조건으로 추가하지 않는다.

원복은 새 overlay 연결만 해제하고 원 source/사본/주석/보고서/FAIL을 보존한다. 원 Heartbleed extractor나 source pin을 바꾸지 않는다. 실제 검증은 구현 묶음 후 새 좁은 projection/SQLite/기존 영향 경로와 UI/API를 한 번에 확인한다. 이 문서 작성에 실제 DB·서비스·VM·모델 실행이나 원문 재조회 인수는 없다.
