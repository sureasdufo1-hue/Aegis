# 세 프로젝트의 공통 자산·결과 연결

Date: 2026-11-27 KST. 사용자 승인 범위는 결과 어댑터·통합 자산 카드·기존 AI 브리핑/검토/보고서 연결(제안1–2단계)이다. 기존 VMware4VM/3zone·패시브 센서·고정 IDS/SIEM/모델 기준을 유지한다. 스캔·패치 실행·새 데이터베이스·VM/컨테이너 배치 변경은 포함하지 않는다.

## 경계와 자산 식별

기존 각 엔진을 읽기 전용 생산자로 연결한다. 통합 DTO는 UI/조사용 projection이며 ADR-017의 UnifiedSecurityEvent·8domain·저장 mapping을 변경하거나 근거 없는 fragment를 전체 이벤트로 승격하지 않는다.

| 생산자 | 읽을 자료 | 보존할 구분 |
|---|---|---|
| soc | 기존 resolver가 이미 등록·재검증한 사건/경보 | 사건 판정·분류 판정·원천 시각·관련 근거 |
| assessment | 명시적으로 지정한 기존 SQLite 회차/자산의 관찰·판정 | 자동 취약점 판정·수동 검토·심각도·점검 회차 |
| patch | 지정한 native state와 선택적 OpenVEX 문서 | 대응 phase·과거 승인 기록·이미지별 VEX 판정 |

등록 계약은 canonical asset ID·표시명·종류·등록 근거, 각 producer/source_asset_id의 binding·연결 근거·원 자료 SHA다. 동일 원천 자산은 둘 이상의 canonical asset에 묶지 않는다. IP는 원 관측 필드로 보존하며 자동 자산 병합에 사용하지 않는다. 직접 연결되지 않은 생산자의 자료는 다른 자산 카드로 유지한다.

초기 사본은 SOC Victim, 별도 Debian 회차, 별도 Docker demo-web 대상을 각각 등록한다. 세 자료를 같은 서비스나 같은 침해 사건으로 해석하지 않는다. 기존 무해 웹 표식은 탐지 실측이며 취약점 악용/패치 전후 성공 자료로 승격하지 않는다.

## 자료 읽기와 출처

source pin은 상대 경로·정확한 길이·SHA-256을 명시한다. producer root·manifest 경로·회차·native 자산 ID는 신뢰된 로컬 실행기가 선택하며 HTTP에서 받지 않는다. 일반 파일·경로 요소·reparse/symlink/hardlink·크기·파일 교체/경합·중복 JSON 키를 검사한다. native 구조와 해당 자산/회차 또는 대상 엔진·제품 식별을 대조한다.

assessment SQLite는 최대64MiB의 검증된 bytes를 메모리에서 읽는다. query_only/trusted_schema OFF/확장 비활성·읽기 작업 한도를 적용하며 생산자 코드를 import하거나 원 DB를 쓰지 않는다. 지정한 과거 main DB 파일의 내용만 투영하며 WAL 재생이나 현재 실행 중인 DB의 일관된 snapshot을 보장하지 않는다. 미지원 schema는 성공으로 보정하지 않는다. patch는 전체 state를 공개하지 않고 정해진 case/제품 필드만 투영한다. 토큰·자격증명·private 절대 경로·원 payload·생성된 AI 해설은 관측 자료로 반환하지 않는다.

각 자료/근거는 HISTORICAL_MEASURED·SYNTHETIC·NOT_VERIFIED를 보존한다. 실측에는 명시적인 기존 근거 대조가 필요하고, source의 합성/미확인 표식을 caller가 실측으로 승격하지 못한다. 한 출처의 중간 읽기 실패는 그 출처의 부분 행 전체를 버리고 UNAVAILABLE로 표시한다. 독립된 다른 출처는 유지한다.

## 조회와 카드

registry overview/detail은 `origin_filter=measured|synthetic|unverified|all`을 받으며 기본은 measured다. 행은 출처를 하나씩 명시하고 MIXED는 집계 표시에서만 사용한다. 카드에는 binding/SHA·출처 상태·SOC 사건·취약점 결과·패치 phase/승인 기록·이미지별 VEX·원천 참조·보고서를 표시한다. source에서 비어 있거나 실패한 자료를 안전·해결·탐지 없음으로 판정하지 않는다.

공개 API:

- `GET /api/console/integrated-assets?origin=measured`
- `GET /api/console/integrated-assets/{asset_id}?origin=measured`
- `GET /api/console/integrated-assets/{asset_id}/report?origin=measured`
- `GET|POST .../{asset_id}/ai-briefing?origin=measured`
- `POST .../{asset_id}/ai-briefing/review?origin=measured`

조회도 numeric loopback peer/host·동일 Origin(제공된 경우)·Sec-Fetch-Site와 query allowlist를 확인한다. POST는 기존 JSON/동일 Origin/의도 헤더 조건을 재사용한다. 잘못된 본문에는 입력을 echo하지 않는다. HTTP 구성·외부 경로·작업 실행·배포 승인 API는 추가하지 않는다.

UI는 기존 vanilla 화면·CSP·안전한 DOM을 사용한다. 자산/자료 범위 전환은 이전 요청을 취소하고 늦은 응답·잘못된 자산/참조/hash를 거절한다. canonical SOC case ID로만 기존 조사를 연다. 보고서도 선택 자산·scope·context·초안·검토를 대조한다.

## AI와 검토/승인

신규 asset briefing adapter는 기존 CaseBriefingService의 cache·잠금·원문 보존·journal·검토·보고서를 재사용한다. 기존 사건 경로의 기본값은 유지한다. 자산 scope는 명시적인 별도 ID 집합과 별도 journal을 사용하며 CaseAIReviewStore의 기존 case_id 필드에는 이 canonical asset ID를 기록한다.

실측 행만 모델에 제공한다. 전체 source context SHA는 생략된 자료까지 결속한다. 실측 전체 수·trusted 발췌 수·모델 제공 수·생략 수와 원천 순서(우선순위/전체 결과 아님)를 표시한다. 초기 자유 생성의 실제 근거 오류를 보존하고, [DESIGN-ISSUE-011](../02-architecture/DESIGN-ISSUE-011-ASSET-BRIEFING-SOURCE-SCOPE.md)의 v7은 관측 요약·범위 설명·미확인을 실제 제공 자료에서 정리한 문장 중 모델이 선택하고 비교/증거 확인 질문만 자유 작성한다. 화면·보고서는 이 역할을 구분한다. 원 native JSON과 DTO 문장은 수정하지 않는다.

생산자 사건/취약점/VEX 판정·패치 phase/승인·검토 사유는 trusted UI/hash에 두고 모델 입력의 관측 projection에서는 제외한다. 제품 digest가 있다는 사실은 그 이미지가 현재 자산에서 실행되거나 수정됐다는 증거가 아니다. 읽지 않은 원본, 없는 생산자 연결, 침해 성공·패치 완료·새 판정/점수·조치를 추정하지 않는다. 형식과 인용 ID 검사는 의미 검토를 대신하지 않는다.

모델은 기존 승인 Qwen2.5 7B-Instruct Q4_K_M/Ollama0.33.3/context8,192만 사용한다. 다른 프로젝트의 qwen3.5:4b와 모델/서버/가중치를 통합하지 않는다. 신뢰된 CLI가 HTTP 제공 전에 기존 activation으로 시작·확인한 provider만 전달하며 GET·HTTP는 서버를 시작하지 않는다. 기존/new case/asset generation은 공통 잠금으로 중복 실행을 막는다. 실패를 Mock·재시도·문장 수리로 성공 처리하지 않는다.

ACCEPT/REJECT는 LOCAL_SELF_REPORTED 조사 의견이다. 기존 취약점/사건/VEX 판정과 과거 패치 승인 기록을 덮어쓰지 않는다. 인증된 패치 운영자의 승인을 발급·소비·확대하지 않는다. 원 초안·수정 의견·source snapshot은 구분하고 변경된 context의 초안을 보고서에 혼합하지 않는다. actions_created=0, approval_requests=[]를 유지한다.

## 구현 묶음 후 확인

원천/ID/해시·origins·중간 실패·권한 분리·입력 생략·오래된 context·보고서 결속·동일 출처 프런트 경계를 영향 테스트로 확인한다. 실제 보존 세 source의 출력과 단일 브라우저 조사/검토 흐름을 확인하며 native 모델 결과의 의미는 별도로 판정한다. 합성 fixture의 통과를 실측 연동 PASS로 사용하지 않는다. 실행 결과는 [구현 기록](../04-deployment/INTEGRATED_ASSETS_EXECUTION_2026-11-27.md)에 남긴다.
