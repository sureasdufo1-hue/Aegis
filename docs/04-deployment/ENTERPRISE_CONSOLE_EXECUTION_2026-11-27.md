# 엔터프라이즈 관제 대시보드 실제 콘솔 적용

Date: 2026-11-27 KST. 사용자 지시에 따라 [채택된 화면 설계](../03-design/ENTERPRISE_SOC_CONSOLE_2026-11-27.md)를 기존 프로젝트 콘솔에 적용했다. 독립 시안의 JSON을 운영 자료로 사용하지 않고 기존 검증된 API와 사건·자산·AI 경로에 연결했다.

## Phase Result

Phase: 엔터프라이즈 화면·실제 API 집계·기존 조사 흐름 통합.
Status: PASS — 변경한 UI와 실제 보존 자료 탐색 범위.

### Completed

차콜 표면·파란 선택·208px 좌측 탐색·60px 헤더를 적용했다. 첫 화면은 통합 관제 대시보드이며 범위별 핵심 수치, 관측일 막대, 규칙별 막대, 등록 자산 출처 원형 그래프, 사건/자산 표와 조사 후속 항목을 표시한다. 기존 조사·인텔리전스·자산·근거·AI 초안/로컬 검토/보고서의 화면과 폼도 같은 어두운 표면으로 정리했다.

초기 범위는 시안과 같은 ‘보존된 실측’이며 선택기에 명시한다. 현재 조회를 선택하면 기존 currentInfo의 출처 검증·만료·보류 행 조건을 따른다. 미확인/만료/불완전한 현재 조회는 경보와 사례 집계를 미확인으로 남기고 과거 막대/사례로 대체하지 않는다. 등록 자산 출처는 조회 범위와 별도의 등록부 구성임을 표시한다.

사건 버튼은 원 canonical case ID, 자산 버튼은 canonical asset ID와 출처 범위를 사용한다. AI 바로가기는 동일 자산·출처·요청 epoch를 확인한 후 기존 AI 열람 영역을 연다. 검색은 로컬 표시만 바꾸고 그래프의 전체 선택 범위나 모델 입력을 바꾸지 않는다. IME 입력 중에는 필드를 다시 만들지 않는다. 기존 작업 판단/정규화 코드는 그대로다.

### Runtime Values

실제 프로젝트 콘솔: http://127.0.0.1:8878/#overview. 기존 source-only 실행(PID27084)의 API·등록 생산자·보존 AI 이력을 사용하고 정적 프론트 파일을 반영했다. 별도의8879 설계 시안과 구분한다. 서비스/VM 재시작·네트워크 변경·새 모델 추론·검토 제출·운영 조치를 실행하지 않았다.

보존 사례4, 선택 경보6, 등록 자산3, AI 상태 확인1/2자산이다. UTC11월24일5건/26일1건, SID9000020 3건/9010001 2건/9000005 1건, 자산 출처 보존 실측2/미확인1을 기존 API에서 계산한다. 누락 날짜를0건으로 채우지 않는다. 이 값은 전체 시간창의 트래픽/EPS·감염률·현재 건강 상태가 아니다.

VMware4VM/3zone/무L3 패시브 Sensor, Suricata8.0.6·Snort3.12.2.0/libDAQ3.0.27·Wazuh4.14.7·ATT&CK19.2, Qwen2.5 7B Q4_K_M/Ollama0.33.3/8K를 유지한다. 승인 lock/catalog·정식 gate·이전 증거는 변경하지 않았다.

### Tests

전체 구현 묶음 완료 후 영향11파일의 구성 fixture **170 PASS/0 FAIL/0 SKIP**를 확인했다. 최초 실행에서 통과했으며 반복 횟수를 합산하지 않는다. 새 차트 집계·UTC 공백·출처 오염·현재/보존/만료/보류 행·확인된 빈 현재 범위·미확인과0의 구분·검색·기존 사건/자산/AI/보고서 연결을 검사했다. 두 JS 구문 검사와 수정 시험의 Ruff도 통과했다. 기존 Starlette/httpx deprecation 경고1건은 보존하고 패키지를 바꾸지 않았다.

시험은 합성 fixture의 UI/전송 계약이다. 실측 모델 품질·새 공격/탐지·전체 SOC E2E의 인수가 아니다. [검사 결과](../../evidence/EV-UI-009/implementation-checks.json)와 원 JUnit을 보호된 runtime에 보존했다.

### Evidence

[EV-UI-009](../../evidence/EV-UI-009/metadata.md)에 실제 콘솔 화면·브라우저 관측·검사·독립 보존 대조를 연결한다. 1440×1000에서3차트 하단889.91px로 첫 화면에 함께 보인다. 실제 요청은 기존 console API이며 시안 스냅샷을 요청하지 않았다.

web-sql 검색으로 실제2사건을 표시하고 최신 web-sql-20261126-01의 ID·원 판정·경보·근거로 이동했다. patch-demo-web의 AI 바로가기는 해당 자산의 기존 초안 열람 영역을 자동으로 펼쳤다. A1/A2는 같은 자산의 원 대응 기록/OpenVEX reference를 열고 제목으로 초점을 이동했다. SOURCE_FACT_SELECTION와 모델 작성 질문·LOCAL_SELF_REPORTED 채택·원 판정·운영 승인은 독립된 기록이다.

UI/API/다운로드 보고서는4,158 UTF8 bytes·SHA `652739ce03ca1f372a89c401eb211d160eba8c0d1ce0ca800505354ec8c7c073`로 같았다. 원 source 응답과 실제 과거 draft도 이전 보존 bytes와 동일했다. actions0/approval_requests[]이며 새 생성/검토 제출은 수행하지 않았다. 미확인 Debian은 별도 origin에서332개 중 처음12개와 실제 근거를 표시하고 AI 생성/검토 폼은 제공하지 않았다.

현재 미확인으로 전환하면 사례/경보는 --, 일자/규칙 막대와 사건 링크는0개이며 과거 값으로 대체하지 않는다. 등록 자산의 출처2/1은 별도의 등록부로 남긴다. 보존으로 복귀하면5/1을 다시 표시했다. 390×844에서 문서375px·그래프 client/scroll345px로 넘침이 없고 메뉴 Shift-Tab/Escape·초점 복귀·모션 감소0s를 확인했다.

전용 브라우저의 보존 요청21건은 GET200이며 별도 source/report GET2건을 구분했다. 모델/검토/운영 POST0이다. 전용 브라우저는 종료하고 실제 콘솔은 유지한다. 전체 접근성/일반 사용성 연구의 인수로 확대하지 않는다.

### Issues

현재 Wazuh 읽기 조회는 미확인이다. 현재 경보가 없는 것으로 확정하거나 관제 연결 PASS로 바꾸지 않는다. 실제 admitted-current 경보의 새 실측은 없어 기존 exact binding/만료 회귀로 경계를 확인했고 현재 실측 handoff 인수를 주장하지 않는다.

브라우저에는 기존 favicon.ico404 리소스 오류1건이 있었다. 애플리케이션 JS/CSP 오류와 경고는0이며 이 둘을 구분한다. 도구의 중복 selector/인자 해석 오류는 정확한 대상 선택과 최종 관측으로 해결했고 제품 성공 증거로 세지 않았다.

### Changes

수정: console.html·console.css·console.js·workspace.js, 관련 시험/문서. 새 차트 SVG는 width/stroke 등 표현 속성을 사용하며 인라인 style·외부 라이브러리를 추가하지 않았다. 기존 CSP·정적 allowlist·backend·API 경로/검증기·검토/보고서·모델/생산자 상태·이벤트 스키마·VM/망은 그대로다.

변경 전12파일은 runtime/investigation-board-2026-11-27/enterprise-application/preimages와 manifest에 보존했다. 독립 대조에서12사본·보호 pin7개·기존 sealed artifact155개가 같고, 작업 판단/정규화 prefix9,526 bytes와 template ID75개·script/form 구성이 유지됐다. 원복은 해당 선택 파일을 검토해 복원하는 코드 변경이며 자동 실행하지 않는다.

### Git

Branch: main. Commit: 신규 없음. SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 dirty 작업 유지, stage/commit/push 없음.

### Gate

Gate: 실제 콘솔 UI 집계·탐색·기존 보존 조사/AI/보고서의 한정 경로. Result: PASS. 승인 구조·버전·기존 FAIL·정식 gate9 PASS/5 BLOCKED는 유지한다. 전체 프로젝트: IMPLEMENTATION IN PROGRESS.

### Next Phase

실제 콘솔에서 기존 사건·자산·AI 조사를 사용할 수 있다. 후속 개선도 현재 관측과 보존 자료의 범위, 판정/검토/조치 승인 구분을 유지한다.
