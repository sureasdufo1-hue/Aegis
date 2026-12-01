# 자산 결과와 CISA KEV 공개 참고자료 연결

사용자의 자산별 CVE·KEV 연결 지시를 기존 읽기 전용 통합 자산 projection에 적용한다. VMware·모델·고정 버전·생산자/사건 판정·AI 검토/조치 승인·ADR-017 이벤트 계약은 유지한다. 현재 고정 KEV 사본의 출처·라이선스는 [기존 채택 기록](../04-deployment/EXTERNAL_RESOURCE_ADOPTION_2026-11-27.md)을 따른다.

## 식별자와 출처

취약점 finding의 `vulnerability_id`, 대응 사례의 `vulnerability_ids`, 이미지별 VEX의 `vulnerability_id`에 명시된 엄격한 CVE 식별자만 사용한다. 서술·패키지명·SOC signature·AI 문장에서 CVE를 추론하거나 GHSA를 CVE로 변환하지 않는다. 같은 CVE는 하나로 집계하면서 원 결과의 group·행 식별자·출처·reference IDs를 유지한다.

현재 선택 범위인 measured/synthetic/unverified/all에 이미 포함된 행만 연결한다. 공개 CVE 등재 사실은 외부 참고자료이며 원 자산 자료의 실측/합성/미확인 출처를 바꾸지 않는다. 출처별 연결 수도 별도로 유지하며 혼합 결과를 실측으로 합산하지 않는다. 기존 원천·자산 식별·해시 검사를 재사용한다.

`external_intelligence.kev`는 별도 reference SHA로 자산 ID·원 context SHA·선택 결과·KEV 사본을 결속한다. 원 `context_sha256`과 생산자 행/판정은 변경하지 않는다. 고정된 메모리 사본만 조회하며 자동 갱신·외부 요청·모델/조치 실행은 없다.

| 상태 | 의미 |
|---|---|
| AVAILABLE + IN_CATALOG | 명시한 CVE가 고정된 CISA 공개 사본에 등재됨 |
| AVAILABLE + NOT_LISTED_IN_THIS_SNAPSHOT | 해당 사본에 미등재. 취약점 부재·자산 안전을 의미하지 않음 |
| AVAILABLE + CVE 0개 | 선택 결과에 명시적 CVE가 없음. SOC 탐지나 자산이 안전하다는 판정이 아님 |
| UNAVAILABLE + counts null | 자료/식별/한도 검증 또는 KEV 연결 실패. 0건으로 보정하지 않음 |

실제 자산 영향과 사건 침해 판정은 이 참고자료에서 모두 NOT_EVALUATED다. 원 취약점 판정·원 사건 판정·과거 패치 승인/이미지 VEX는 기존 원천 화면에 별도로 보존한다. 위험 점수·우선순위·조치 승인·기존 PASS/FAIL을 변경하지 않는다.

## 카드·브리핑·보고서

자산 상세 카드에 공개 등재/미등재·명시 CVE 수·출처별 연결·사본 버전/공개 시각/수집 시각·SHA·고정 commit을 표시한다. 많은 행은 제한해 표시하고 전체 수와 보이는 수를 구분한다. 공통 자산 목록의 기존 실측 수치를 KEV 수치로 대체하지 않는다.

AI 브리핑에는 `reference_annotation`으로 한국어 참고 요약과 제품·버전·현재 배포를 확인할 다음 조사 질문을 덧붙인다. 이는 애플리케이션이 작성한 결정적 주석이며 모델 원문과 구분한다. `model_coverage=NOT_INCLUDED_IN_MODEL_INPUT_OR_OUTPUT`와 `ai_review_scope=EXISTING_MODEL_DRAFT_ONLY`를 명시한다. 기존 v9 입력·프롬프트·초안/검토 해시를 바꾸거나 모델이 KEV를 읽고 새로 분석했다고 표시하지 않는다. 같은 v9로 향후 생성해도 이 주석은 모델 밖에 남는다.

이 분리는 보존 AI 초안의 검토를 새로운 공개 참고자료에 대한 승인으로 확대하지 않기 위해 필요하다. 새 모델 추론·native KEV 질문 생성·성능 평가는 이번 실행 범위가 아니다. 브리핑 생성/검토 권한과 기존 동시성·로컬 요청 경계는 유지한다.

보고서는 기존 AI 포함 원문을 정확한 prefix로 보존하고 KEV 참고 부록을 덧붙인다. 상세·브리핑·보고서의 asset/context/reference SHA가 일치해야 한다. 공개 자료 연결이 불가용이어도 독립된 원 자산 결과와 기존 모델 초안은 읽을 수 있게 유지한다. 프런트 오류는 외부 참고 영역에 한정하며 원천 검증 실패를 우회하지 않는다.

## 적용·복구·확인

변경 전 코드/문서7개와 기존 시험1개 사본, 기준12개 pin, 업무·사건/자산 검토·후보 상태4개 사본을 `runtime/asset-kev-2026-11-27/`에 보존한다. 상태/원 HTTP 자료는 보호된 private 디렉터리에 둔다. 원복은 이번 코드만 복구하고 동일 등록 loader·업무/후보 저장소를 사용한다. dirty tree·기존 FAIL·봉인 증거를 덮어쓰지 않는다.

구현 묶음 완성 뒤 영향 시험·실제 등록 자산 조회·브라우저·보고서 prefix/원 판정/초안/검토/상태 보존만 확인한다. fixture 통과·공개 목록 조회를 실제 취약성·침해·모델 추론이나 SIEM/E2E/Release PASS로 승격하지 않는다. [실행 기록](../04-deployment/ASSET_KEV_EXECUTION_2026-11-27.md)에 확인 범위를 남긴다.
