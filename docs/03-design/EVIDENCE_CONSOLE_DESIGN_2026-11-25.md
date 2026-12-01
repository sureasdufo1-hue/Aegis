# 실측 전용 관제 콘솔 설계

> **화면 표현 갱신 (2026-11-27):** 사용자 승인 [나의 작업대·통합 자산 조사 설계](INVESTIGATION_WORKSPACE_UI_2026-11-27.md)가 남색 프레임·밝은 조사면·코발트 토큰과 작업 중심 탐색을 적용한다. 기존 관측·출처·검토/승인 경계는 유지하며 순수 `workspace.js` 한 파일을 정적 allowlist에 추가한다. 아래 밝은 기본 탐색과 단일 JS 설명은 최초 구현 이력이다. 모델·VMware·고정 버전·저장/이벤트 계약을 바꾸지 않는다.

> **검토된 보존 사례 확장 (2026-11-25):** [후속 실행](../04-deployment/FRESH_SNORT_CASE_EXECUTION_2026-11-25.md)에 따라 trusted local launcher가 명시한 원 source/metadata/facts pin을 매 조회 재검증하는 readonly registry로 EV-E2E-006 기반 web-sql-20261125 한 사례를 추가했다. 기존 raw-backed3bundle·current collector·asset allowlist는 유지하고 현재/과거를 구분한다. 새 PCAP은 metadata/hash만 표시하고 download는null이다. 단계 라벨은 HISTORICAL_SCOPE_ONLY/NOT VERIFIED/BLOCKED/FAIL을 구분하며 알 수 없는 상태/PASS는 거부한다. 아래 allowlist3사례/5경보는 최초 구현 시점이다. 최신 선택 역사 자료는4사례/6경보이며 전체 관측창·현재·전역 gate로 승격하지 않는다.

Date: 2026-11-25, Asia/Seoul. 사용자의 “대시보드를 처음부터 다시 만들고 합성 예시를 치운다”는 지시와 후속 진행 요청을 반영한다. UI는 새로 구성하고 기존 VMware·수집/탐지·고정 버전·원문/증거 정책을 유지한다. 이 설계는 전체 ECS 계약이나 보안 제품 배치를 바꾸지 않는다.

## 화면과 작업 흐름

밝은 중립색 바탕, 청색 탐색 강조, 경고에만 주황/빨강을 사용한다. 한글 본문과 고정폭 주소·시각·SID로 표와 조사 내용을 읽기 쉽게 구성한다. 외부 CDN·폰트·프레임워크를 추가하지 않는다.

| 메뉴 | 역할 |
|---|---|
| 운영 현황 | 현재 수집 상태, 관측 범위, 경보 목록과 수집원을 표시한다. 현재 미측정 지표는 빈 값과 이유를 표시한다. |
| 경보·사건 | 출처에 결속된 경보를 검색하고 실제 사례를 선택한다. severity와 분석가 판정은 다른 필드다. |
| 조사 작업대 | 사례 → 실제 타임라인·규칙 identity → EVE digest·Manager/검색 문서 ID·PCAP → 기존 판정 사유·14단계 조사를 연결한다. |
| 실증 기록 | 보존된 과거 실측의 범위·근거·미해결 항목을 표시한다. 프로젝트 완료율이나 현재 가동 상태로 환산하지 않는다. |

기본 범위는 **현재 수집**이다. 실제 live collector receipt가 연결되지 않아 현재 지표는 미확인이다. 사용자가 **보존된 실측 / 실측 기록 보기**를 선택하면 역사 관측 구간을 별도로 표시한다. 수집 실패·조회 실패·미측정을 0으로 대체하지 않는다. 숫자 0은 성공적으로 관측/조회한 해당 범위에서 결과가 없다는 근거가 있을 때만 사용한다.

## 데이터 진입 기준

- `RUNTIME` 문자열·파일 위치·JSON 모양만으로 운영 자료로 인정하지 않는다. 명시적으로 검토한 역사 bundle의 manifest pin·byte length·SHA와 선택 EVE/Manager/문서/패킷 연결을 확인한다.
- 이번 allowlist는 EV-ANALYSIS-003과 EV-E2E-005의 실제 사건, EV-PCAP-003의 결속된 작은 PCAP 및 당시 정식 gate 원장이다. 실제 선택 경보5건/사례3개이며 해당 관측창 전체 경보의 분모가 아니다.
- 현재 수집·EPS·센서 가동·차단 수는 관측하지 않았으므로 `null`/미확인이다. 역사 자료를 현재 live feed나 현재 정상 상태로 승격하지 않는다.
- source별 고정 버전과 역사 관측 버전을 `version_basis`로 구분한다. 역사 EVE 시각을 버전 측정 시각으로 해석하지 않는다.
- raw EVE·Manager full_log·payload·로컬 source path는 기본 응답에서 제외한다. PCAP8개만 고정 ID로 선택하고 bounded stable-FD read/hash 뒤 동일 bytes를 반환한다.
- SQL 원 EVE→Manager UTF-8 동일성 **FAIL**과 전체 인수 **BLOCKED**를 유지한다. 정찰/진단/SQL의 BENIGN·FALSE_POSITIVE는 기존 분석가 자료의 범위로 표시한다.

## API와 브라우저 경계

`GET /api/console/overview`, `GET /api/console/cases/{case_id}`, `GET /api/console/assets/{asset_id}`만 새 UI에서 사용한다. 조회 실패 시 합성·UNKNOWN·legacy API로 fallback하지 않는다. case/asset ID는 정확한 allowlist만 수용한다. 오류 응답은 고정 코드이며 raw content/path를 포함하지 않는다.

새 `/`는 console.html을 제공한다. `/static`은 console.css/console.js만 공개하고 과거 정적 시연 자료는 파일로 보존한다. `/threat-matrix`는410으로 종료한다. 기존 backend/시험 fixture를 삭제하거나 과거 evidence를 덮어쓰지 않는다. 과거 API의 존재를 새 UI의 인수 범위에 포함하지 않는다.

새 페이지는 same-origin CSS/JS와 제한된 CSP를 사용하며 데이터는 textContent/안전한 DOM으로 렌더한다. 원문 주입·외부 리소스·inline event handler를 추가하지 않는다. 로딩·빈 결과·실패·선택 범위 전환·늦은 응답·키보드 탐색·작은 화면을 별도 상태로 처리한다. 실제 접근성·브라우저·서버 권한 인수는 구현 코드만으로 통과하지 않는다.

## 배치와 원복

기존 FastAPI와 vanilla HTML/CSS/JS를 유지한다. VM·네트워크·Suricata/Snort/Wazuh·Docker 설정을 바꾸지 않는다. 운영 수집 경로와 제품 버전은 그대로다. 새 화면의 local preview는 운영 IDS/SIEM 배포가 아니다.

변경 전 app/README/계획·기존 root 시험은 private `runtime/console-redesign-2026-11-25/preimages-01/`에 사본/해시로 보존한다. 원복은 검토된 app preimage로 root/static 경로를 복구하는 코드 변경이며 자동 실행하지 않는다. 기존 index.html·정적 자료·원본 실측은 삭제하지 않는다.

## 구현·후행 확인

[구현 기록](../04-deployment/EVIDENCE_CONSOLE_IMPLEMENTATION_2026-11-25.md)에서 소스, 묶음 완료 후 local 확인, 미실행한 운영 인수를 구분한다. 새 UI에서 합성 요소가 사라졌다는 사실이 현재 collector·IDS·SIEM·전체 E2E PASS를 의미하지 않는다.
