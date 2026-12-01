# 나의 작업대·통합 자산 조사 UI 실행 기록

Date: 2026-11-27 KST. [화면 설계](../03-design/INVESTIGATION_WORKSPACE_UI_2026-11-27.md).

## Phase Result

Phase: 디자인 토큰과 나의 작업대·통합 자산 조사 화면.
Status: PASS

### Completed

남색 프레임·밝은 조사면·코발트 강조와 큰 한글 제목/본문을 적용했다. 첫 화면에 실제 자료에서 도출한 작업 목록과 등록 자산의 조사 시작점을 구성했다. 기존 운영 현황·현재 조회 근거는 펼침 영역에 그대로 유지했다. `workspace.js`는 기존 API의 검증된 DTO로 목록을 그리는 순수 DOM 모듈이며 네트워크·모델·조치를 실행하지 않는다. 새 모듈만 정적 allowlist에 추가하고 CSP·과거 시연 자료 차단을 유지했다.

자산 목록/자료/근거의 세 영역을 만들었다. 실제 등록 binding이 있는 생산자만 선택 가능하다. 자료 종류 선택·12행 단위 추가 보기·원 reference inspector·A1/A2의 실제 source 참조 연결은 표시 상태만 바꾼다. 전체 자산 detail/context·AI 입력/원문·판정·승인·보고서는 바꾸지 않는다. AI 질문·로컬 검토와 운영 승인 기록을 구분하고 전체 문맥 범위를 표시했다.

### Runtime Values

검토 주소: http://127.0.0.1:8878/#overview. 소유한 이전 모델 없는 미리보기를 종료하고 새 소유 실행기로 같은 loopback 주소를 제공했다. 새 preview PID27084, 모델 실행기 시작0/모델 생성0/운영 조치0이다. 실제 native AI 초안은 이전 EV-INTEL-004에서 검토된 역사 원문이다. 모델을 새로 실행했다는 표시나 새 품질 PASS로 승격하지 않는다.

승인 Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K·VMware4VM/3zone·무L3 패시브 Sensor와 Suricata8.0.6/Snort3.12.2.0/libDAQ3.0.27/Wazuh4.14.7/ATT&CK19.2는 유지했다. 정식 gate 원장은 그대로다.

등록 자료는 별도 SOC Victim, 미확인 Debian 점검, 별도 Docker demo-web의3자산이다. SOC 보존4사례, Debian332결과(NOT_VERIFIED), 패치 대응1사례/제품2행을 자동 병합하지 않는다. 기본 실측 범위는 Debian 결과를0행으로 제외하며, 미확인 출처 선택 시332행 중 처음12행과 전체 수를 표시한다.

### Tests

구현 묶음 완료 후 JS 구문과 영향10파일을 실행했다. 최초155 PASS/1 FAIL은 기존 시험이 `console.js` 하나만 허용한 assertion 때문이었다. 새 승인 모듈을 포함한 정확한 순서 `workspace.js`→`console.js`와 두 script의 defer를 확인하도록 바꿨고 해당1개만 재실행해 PASS했다. 최초 실패 출력은 보존했다.

실제 화면에서 관측한 대비/첫 행동 위치를 보정한 뒤 작업대 DOM18개, HTTP200/unavailable 상태를 미확인으로 보존한 전송5개만 재확인했다. 모든 결과를 testcase ID별 최신 값으로 합치면 **서로 다른158개 PASS/0 FAIL/0 SKIP**이다. 실행 횟수를 합산하지 않는다. 최초 린트의 새 시험2개 import 정렬 오류만 보정했고 관련 최종 린트는 통과했다. 기존 Starlette/httpx deprecation 경고는 유지하고 패키지를 업그레이드하지 않았다.

이 시험은 합성 fixture의 DOM·출처/참조 경계·늦은 응답·기존 검토/보고서 회귀이며 실제 모델이나 전체 접근성의 인수가 아니다. 실제 브라우저 확인 결과는 아래에 따로 남긴다.

### Evidence

보호된 `runtime/workspace-ui-2026-11-27/`에 변경 전10파일·기준 pin4개, 원 시험 출력/XML·원 API 응답·실제 화면 관측을 보존했다. 새 공개 증거는 EV-UI-007에 정리한다. 이전 EV-INTEL-004의108개 artifact와 FAIL·모델 lock/catalog·정식 gate는 덮어쓰지 않는다.

### Issues

첫 실제 화면에서 짙은 범위 패널의 AI 조회 숫자 글자 대비와 첫 행동의 화면 위쪽 접근성을 보정했다. 초기 화면은 보존하고 최종 화면을 별도로 캡처했다. HTTP200이지만 브리핑 status가 unavailable인 SOC 자산을 NO_DRAFT로 확정하던 초기 표시도 수정했다. 최종 규칙은 UNAVAILABLE이며 확인된 patch 검토와 합쳐 ‘검토 대기 없음’으로 확정하지 않는다.

현재 Wazuh 읽기 조회는 미확인으로 표시하며 보존 자료를 현재 경보로 환산하지 않는다. 생산자 원 판정·과거 운영 승인·AI 로컬 채택은 서로 다른 기록이다. 로컬 검토 양식은 남아 있지만 이번 실제 확인에서 POST는 수행하지 않는다.

### 실제 브라우저

1440px 데스크톱에서 나의 작업대→미확인 Debian→332행 중12행/실제 근거 inspector→demo-web의 대응/VEX 자료→AI 인용 A1/A2→같은 보고서 흐름을 확인했다. 근거 inspector는 실제 source ID를 열고 제목으로 초점을 옮겼다. 같은 자산의 등록되지 않은 생산자는 연결 없음/비활성으로 표시됐다. 최종 작업대는 보존 실측 출처2·미확인 출처1·합성 출처0과 등록3자산을 구분하고, AI 상태는 patch의 실제 채택 기록1개만 확인된1/2자산으로 표시한다. SOC의 unavailable은 확인 불가로 남으며 초안 없음/검토 대기0으로 확정하지 않는다.

실제 AI 초안 전체가 보호된 원 V9 기록과 같고, UI/API/다운로드 보고서4,158 UTF8 bytes·SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`가 일치했다. SOURCE_FACT_SELECTION 표시와 로컬 검토/운영 승인 분리를 확인했고 새 생성은 비활성이었다.

390×844에서 가로 넘침 없이 자료와 inspector가 쌓이고, 메뉴 열기/Escape·Tab/Enter로 실제 근거 선택과 제목 초점을 확인했다. 모션 감소 설정에서 전환/애니메이션0s를 확인했다. 관측 브라우저 요청23개는 모두 GET200이며 별도 원 bytes 대조 GET4개를 구분해 기록했다. 모델/검토 POST0, 최종 콘솔 오류/경고0이다. 전용 브라우저는 닫고 검토용 HTTP 미리보기만 유지한다. 이 범위의 실제 UI 흐름만 PASS이며 전체 접근성·사용성 연구나 SOC E2E의 인수가 아니다.

[실제 브라우저 증거](../../evidence/EV-UI-007/browser-audit.json), [최종 작업대](../../evidence/EV-UI-007/01b-personal-workbench-final.png), [자산 조사](../../evidence/EV-UI-007/03c-patch-desktop-scroll-top.png), [작은 화면](../../evidence/EV-UI-007/05-mobile-evidence-inspector.png), [독립 보존 대조](../../evidence/EV-UI-007/independent-preservation-observation.json)를 연결한다.

### Changes

변경: `console.css`, `console.html`, `console.js`, 순수 `workspace.js`, 정적 파일 allowlist1항목, 관련 시험·설계/실행 문서. 원복은 보호된 preimages의 선택 파일을 검토 후 되돌리는 코드 변경이며 자동 실행하지 않는다. VM·망·제품 설정·모델·지식·생산자 DB/state·통합 이벤트 schema는 변경하지 않는다.

### Git

Branch: main. 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`와 dirty 작업을 유지한다. Stage/Commit/Push: 없음.

### Gate

Gate: 본 디자인 토큰·작업대·자산 조사 UI의 한정 회귀/실제 보존 자료 흐름. Result: PASS. 정식 gate9 PASS/5 BLOCKED·이전 실패는 유지한다. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

현재 UI 범위의 인수를 마무리했다. 다음 사용성 피드백으로 사건 조사·인텔리전스·보고서 화면의 표현을 이어서 정리할 수 있다. 새 모델 생성·공격·원문 저장/재조회 인수나 인프라 확장은 시작하지 않았다.
