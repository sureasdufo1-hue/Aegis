# 통합 자산의 CVE·KEV 참고자료 실행

사용자의 다음 단계 지시에 따라 [자산 KEV 설계](../03-design/ASSET_KEV_REFERENCE_2026-11-27.md)를 구현했다. 공개 사본·원천 결과·모델 원문·로컬 검토·운영 승인은 각각 구분한다.

## Phase Result

Phase: 자산별 명시 CVE 연결·통합 카드·AI 브리핑 참고 주석·같은 자산 보고서  
Status: PASS — 이번 읽기 전용 구현/등록 자료 조회 범위. 전체 프로젝트는 IMPLEMENTATION IN PROGRESS.

### Completed

- finding·대응 사례·이미지별 VEX의 명시적 CVE만 중복 제거해 공식 고정 KEV 사본에 연결했다. 원 행·출처·근거 참조와 원 자산 context SHA는 보존했다.
- 카드에 공개 등재/사본 미등재·선택 자료 출처·사본 버전/시각/SHA를 표시했다. 공개 등재 행을 먼저 보여주고 많은 행은 더 보기로 펼친다. 기존 자산 위험 점수·조사 우선순위는 바꾸지 않았다.
- AI 브리핑에 애플리케이션 작성 공개 참고 요약/제품·버전 확인 질문을 별도 주석으로 연결했다. 모델 입력/출력에 포함되지 않았음을 표시하며 기존 AI 검토는 원 초안에만 적용한다.
- 기존 AI 포함 보고서를 정확한 prefix로 보존하고 같은 reference SHA의 KEV 부록을 추가했다. 불가용 연결은 null 집계로 표시하며 원 자산/AI 기록을 숨기지 않는다.

### Runtime Values

| 실제 등록 자료의 선택 범위 | 고유 CVE | KEV 사본 등재 | 사본 미등재 | 의미 |
|---|---:|---:|---:|---|
| patch-demo-web · 보존 실측 | 1 | 0 | 1 | CVE-2021-44906에 원 사례/제품3개 연결. 안전 판정 아님 |
| assessment-debian-1ec96d5f · 미확인 | 332 | 1 | 331 | CVE-2014-0160 공개 등재. 원 자료332연결은 NOT_VERIFIED 유지 |
| 같은 Debian · 실측 범위 | 0 | 0 | 0 | 미확인 자료를 실측에 포함하지 않음 |
| soc-victim · 보존 실측 | 0 | 0 | 0 | 명시 취약점 CVE 없음. 경보 signature에서 추론하지 않음 |

KEV 연결 자체의 asset_applicability/incident_verdict는 NOT_EVALUATED이며 원 생산자의 취약점/VEX 판정과 구분한다. 고정 사본은 CISA2026.11.25/1,805건·기존 commit/SHA이며 자동 갱신하지 않았다. 앱은 `http://127.0.0.1:8878/#assets`, 실행 당시 소유 PID35700이다.

### Tests

- 구현 묶음 후 backend260개 중259 PASS/1 FAIL, UI/API73개 중72 PASS/1 FAIL을 보존했다. 첫 실패는 새 시험의 Markdown escaping 기대값, 다음 실패는 기존 시험의 폐기된 감사 쓰기 성공 기대값이었다.
- 영향받은 API3개·기존 감사1개와 UI 표시5개를 필요한 범위에서 재확인했다. **시험 ID별 마지막 관측330 PASS/0 FAIL/0 SKIP**이며 한 번의 전체330 재실행 수치가 아니다.
- 실제 브라우저의 최초 KEV 표시 실패도 보존한다. 사본1,898,186 bytes를 공통 건수 한도1,000,000으로 검사하던 오류를 찾아 기존 catalog8MiB 한도로 수정하고 실물 크기를 fixture에 반영했다. 수정 후 카드·AI 참고 주석·원 native 요약/ACCEPT·미확인 출처 분리를 확인했다.
- 새/변경 모듈과 시험의 좁은 Ruff, Python compile, JS 구문 검사를 확인했다. app 기존 lint19→19/신규0이며 전체 repository lint 통과를 주장하지 않는다. 기존 Starlette/httpx 경고는 유지했다.
- 최종 성공한 실제 GET8건에서 상세/브리핑/보고서의 동일 KEV reference, 원 context/생산자 행·native 초안/검토, 보고서 prefix와 기존 웹 사건 보고서 보존을 확인했다. 업무·사건/자산 검토·후보 파일4개와 기준12개 SHA도 일치했다.
- 실제 브라우저1280px에서 가로 넘침 없이 공개 등재1개와 미확인332연결을 표시했고 console error는0건이었다. 카드·AI 주석·더 보기/보고서 해시·실패 격리의 fixture 확인을 실측 모델 추론으로 승격하지 않는다.

### Evidence

[EV-INTEL-009](../../evidence/EV-INTEL-009/metadata.md)에 한정 검사 결과·실제 자료/브라우저 관측·보존·구현 pin을 연결한다. private `runtime/asset-kev-2026-11-27/`에는 코드/기존 시험8개 사본·상태4개 사본·기준12개 pin·원 JUnit/HTTP 전후 관측·ACL·소유 launcher 기록을 둔다.

### Issues

KEV 등재는 자산 취약성·현재 배포·침해 성공·패치 필요나 승인을 확정하지 않는다. Debian 자료의 출처는 미확인 그대로다. 모델을 새로 호출하지 않았으며 기존 v9 모델 입력에 KEV를 추가하지 않았다. 이번 주석은 모델의 새 분석 결과가 아니다. 일회성 관측 스크립트의 구문/Windows 기본 인코딩 오류를 고친 뒤 최종 GET8건을 완료했다. 앞선 오류를 제품의 성공 관측으로 집계하지 않았다.

### Changes

새 `dashboard/asset_kev.py`와 기존 app·자산 브리핑 helper·console JS/CSS·관련 시험·문서만 변경했다. 원 source registry·native 모델 prompt/schema/cache·AI 검토 journal·상태·모델/VMware/IDS/SIEM 버전·데이터 사본·이전 FAIL/봉인 증거는 유지했다. 이전 앱 소유 receipt/commandline/listener PID35660을 대조한 뒤 해당 앱만 교체했고 새 모델/VM/서비스·외부 요청·스캔·조치/승인은0건이다.

### Git

Branch: main  
Commit: 새 stage/commit/push 없음; 기존 다수 변경 유지  
SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: 자산별 공개 참고자료·카드/브리핑 주석·보고서 연결의 한정 구현  
Result: PASS. 정식 gate 원장9개 한정 PASS/5개 BLOCKED·현재 Wazuh 읽기 미확인·전체 SIEM/E2E/Release 미인수는 유지한다.

### Next Phase

공개 등재 CVE를 조사 단서로 사용해 해당 원 자산의 제품·버전·관측 시각과 생산자 판정을 대조할 수 있다. 이 추가 대조 전에는 자산 영향이나 침해를 단정하지 않는다.
