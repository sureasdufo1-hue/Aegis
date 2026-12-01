# 조사 보드 재설계 실행 기록

Date: 2026-11-27 KST. 사용자의 새로운 시각 재설계 요청에 따른 표현 계층 변경이다. [설계](../03-design/EVIDENCE_FIELDBOARD_2026-11-27.md)와 [실제 화면](../../evidence/EV-UI-008/01d-fieldboard-final-desktop.png)을 연결한다. 이전 UI007의 기능 확인 이력과 사용자의 시각적 거부를 함께 보존한다.

## Phase Result

Phase: Fieldboard 디자인·탐색 구현 및 한정 UI 확인.
Status: PASS

### Completed

라일락 작업면·보라 잉크·종이색 파일·노란 조사 메모를 적용했다. 왼쪽 메뉴를 상단 폴더 탭으로 바꾸고, 첫 화면을 실제 등록 자산 파일과 다음 확인할 일 메모로 구성했다. 자산 조사는 가로 파일 목록·넓은 자료 문서·오른쪽 근거 창으로 재구성했다. 초점과 짧은 파일 반응, 모션 감소 설정을 유지한다. 외부 이미지·폰트·새 패키지는 추가하지 않았다.

데이터·모델·조치 계약을 그대로 유지했다. 표시할 작업은 기존 순수 함수가 계산하며 새 네트워크·모델 호출을 넣지 않았다. 조회 실패나 출처 누락을 결과0건으로 표현하지 않도록 파일 요약에 미확인 표시를 적용했다. AI 초안 채택과 원 판정·운영 승인은 구분한다.

### Runtime Values

검토용 주소: http://127.0.0.1:8878/#overview. 기존 모델 없는 preview(PID27084)를 재사용했으며 서비스 재시작·VM/망 변경·모델 호출·운영 조치는 수행하지 않았다. 실제 등록3자산과 보존 실측 출처2·미확인 출처1·합성 출처0을 표시한다. Debian332결과는 NOT_VERIFIED이며 별도 자산이다. SOC의 unavailable은 초안 없음으로 확정하지 않고 AI 상태 확인 범위는1/2자산으로 남긴다.

승인 VMware4VM/3zone/무L3 패시브 Sensor, Qwen2.5 7B Q4_K_M·Ollama0.33.3·8K와 고정 IDS/SIEM 버전을 유지한다. 승인 모델 lock·지식 catalog·정식 gate·이전 UI007/INTEL004 manifest pin5개가 같다.

### Tests

구현 묶음 뒤 영향7파일의 구성 fixture115개가 통과했다. 이후 가로 자산 목록의 읽기 실패 표시를 보완하고 영향 파일34개를 확인했다. 추가2개 사례의 시험 코드에 발생한 C420 린트1건은 dict.fromkeys로 수정하고 린트와 해당2개만 다시 확인했다. 최신 testcase별 **117 PASS/0 FAIL/0 SKIP**이며 실행 횟수를 더하지 않는다. 두 JavaScript 구문 검사와 수정 시험의 최종 린트가 통과했다. 기존 Starlette/httpx deprecation 경고는 유지하고 의존성을 바꾸지 않았다.

이 검사는 DOM·기존 탐색/자료/검토/보고서 경계의 합성 fixture다. 실제 모델 품질이나 SOC E2E의 PASS가 아니다. [검사 결과](../../evidence/EV-UI-008/implementation-checks.json)에 초기 린트 실패와 후속 결과를 함께 기록했다.

### Evidence

[EV-UI-008](../../evidence/EV-UI-008/metadata.md)에 초기/최종 데스크톱·실제 자산 조사·작은 화면과 브라우저 관측을 연결한다. 변경 전10파일과 원 관측은 보호된 runtime/investigation-board-2026-11-27 및 output/playwright/investigation-board-20261127에 보존했다. 원문 저장/재조회 인수나 새 검증 도구 확장은 수행하지 않았다.

### Issues

첫1440×1000 화면은 반복된 제목/상태 때문에 파일 열기 버튼이 화면 아래에 있었다. 조회 시각과 미확인 안내는 유지하고 개요의 중복 상태와 상단 여백을 압축했다. 최종 세 파일 버튼의 하단은929.1px로 첫 화면 안에 있다. 독립 시각 검토에서 이 문제의 보정을 확인했다. 이를 사용자의 디자인 만족 승인으로 해석하지 않는다.

브라우저 도구의 초기 오프라인 npx 해석 실패는 설치 없이 이미 보유한 CLI0.1.25 실행기로 우회했다. 초기 자산 캡처의 이전 프레임과 null DOM 진단은 보존했으며 성공 증거에서 제외했다. 새 snapshot과 실제 #assets/선택 자산 확인 후 최종 자산 화면을 별도로 저장했다.

초기 context와 작은 화면의 추가 재개방에서는 기존 favicon.ico404 리소스 오류가 있었다. 이를 애플리케이션 예외나 UI 성공 증거로 환산하지 않고 별도로 보존했다. 주관측의 최종 콘솔0과 추가 context의 리소스 오류를 구분한다.

### 실제 화면 흐름

1440px에서 폴더 보드와 가로3자산 목록을 확인했다. 실제 patch-demo-web의 VEX reference를 오른쪽 근거 창에 열고 제목 초점을 확인했다. 등록되지 않은 생산자 연결은 비활성이다. 기존 역사 AI 초안의 SOURCE_FACT_SELECTION/모델 작성 질문·로컬 채택·별도 원 판정/패치 승인을 유지했다. 보고서는4,158 UTF8 bytes·SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`로 기존 기록과 같다. 새 생성은 비활성이며 검토 제출을 실행하지 않았다.

390×844에서 문서 폭375px, 메뉴 열기/Escape 후 메뉴 버튼으로의 초점 복귀, 가로 자산 목록의 내부 스크롤과 근거 창의 세로 배치, 모션 감소의0s 전환을 확인했다. 보존 주목록19건은 GET이며200 17건/304 2건이다. 별도 보고서 GET1건과 닫힌 메뉴 화면을 위한 추가 재개방 목록 GET7건/2007건은 따로 기록했다. 이를 전체 세션 요청 총수로 확대하지 않는다. 주관측의 최종 콘솔 오류/경고는0이며 추가 context의 favicon404는 위 문제에 기록했다. 전용 브라우저는 종료하고 검토용 preview는 유지한다. 전체 WCAG/사용성 연구의 인수가 아니다.

### Changes

console.css·console.html·console.js·workspace.js의 표현/로컬 탐색과 관련 시험·설계/실행 문서를 바꿨다. 백엔드·CSP·정적 allowlist·통합 이벤트·API·모델/지식·원 판정/승인·VM/네트워크 설정은 바꾸지 않았다. 원복은 보호된 preimages와 제한된 diff를 검토해 선택 파일만 되돌리는 코드 변경이며 자동 실행하지 않는다.

### Git

Branch: main. Commit: 신규 없음. SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 dirty 작업을 유지하고 stage/commit/push하지 않았다.

### Gate

Gate: 본 UI 표현·탐색과 기존 보존 자료 흐름의 한정 확인. Result: PASS. 기존 정식 gate·이전 FAIL은 변경하지 않는다. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

사용자가 실제 새 화면을 검토할 수 있도록 preview와 캡처를 제공한다. 새 모델 추론·패치 실행·Core gate 인수로 범위를 확대하지 않는다.
