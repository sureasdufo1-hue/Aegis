# EV-UI-005 — Core 사례·패킷·보고서의 실제 로컬 연결

## Phase Result

Phase: 기존 Core 사례·보고서·API·관제 화면 연결. Status: **PASS — 아래 소스/로컬 회귀·보존 입력 실행 범위만**.

### Completed

- 재검증된 SourceAdmission의 첨부 패킷·PCAP 위치 정보를 같은 사례 API·Markdown·화면 카드에 연결했다. 기존 사례에는 선택 필드가 없어도 동작한다.
- 보고서 JSON에 있던 분석가·판정 basis·경보/증거 ID·원천 ATT&CK 라벨을 Markdown과 printable HTML에도 보존했다. 이 값의 독립 검증을 새로 주장하지 않는다.
- 고정147차단/99.9%/침해·차단 완료 등 legacy 보고서를 보존 실측 기반으로 바꿨다. incident는 명시적인 case ID가 필요하고, daily·audit 미확인 보고서는503이다. 감사 조회는 seed를 만들지 않고 기존 정확한 seed 행은 원본 파일 변경 없이 표시에서 제외한다. 누락 result와 가공 AI 점수/확률·차단 권고는 NOT VERIFIED/null로 남긴다.

### Runtime Values

이번 실제 실행은 Windows 호스트의 독립 loopback 미리보기·로컬 HTTP·headless 브라우저 및 보존 파일 읽기다. 승인된 Sensor/VM·IDS·SIEM의 새 실행이 아니다.

보존 `web-sql-20261125`: EVE 첨부66B/flags16/payload0, Sensor10records/#8/2026-11-25T12:53:14.710455Z, Victim ingress5records/#4/2026-11-25T12:53:14.974364Z. 원 EVE SHA는 `b92b2d069556b618ebb01c5baee57bbc0d7ccec3789b93383aed894b5a0fa804`다. 첨부와 전체 HTTP 요청을 구분하고 호스트 간 시계/지연 성능을 추정하지 않는다. 현재시각으로 source timestamp를 바꾸지 않았다.

로컬 actual HTTP의 executive4사례/6선택 경보·incident의 같은 case/evidence/packet context/Markdown과 daily503/audit503/선택 없는 incident400을 확인했다. 보존 판정 BENIGN·runtime_verified=false·global_gates=BLOCKED를 유지했다. 일반 report renderer에 실제 보존 EVE1건을 넣은 출력도 reader hash·분석가·basis·결속을 보존했으며, builder가 자체 인증하지 않은 provenance는 UNKNOWN으로 남겼다.

### Tests

관련 묶음204개 로컬 회귀 PASS, 후속 AI 점수/관련 import까지 포함한 경로17개 PASS. 중복을 합산하지 않는다. fixture 시험은 합성 입력 기반 소프트웨어 검사이며 실제 탐지 증거가 아니다. 기존 deprecation 경고1개를 보존했고 버전 변경은0이다. 새 Ruff 오류는 없으며 app.py의 기존11개와 보고서 계층의 기존 진단은 전체 lint PASS로 바꾸지 않았다.

보존 실측 입력 actual HTTP7요청과 actual EVE 보고서 출력, [실제 브라우저 카드](packet-evidence.png)·[카드 snapshot](packet-evidence.yml)은 별도 실측이다. 브라우저에는 favicon404 한 건이 있었고 기능 JS 오류는 관측되지 않았다. Markdown 다운로드 완료 이벤트를 관측했으나 다운로드 파일 전체 hash를 따로 대조한 것은 아니다. 마지막 전체 snapshot은 유휴 종료 이후라 BLOCKED로 기록했고 보존한 부분 카드 캡처를 사용한다.

첫 실제 보고서 텍스트 검사의 Markdown escaping 미반영과 첫 포트 연결 시도의10035는 인수 근거로 사용하지 않았다. 출력형식 대조를 바로잡았고 OS의 정확한 두 포트 LISTEN0건으로 종료를 확인했다. 실패·중단과 후속 근거는 private 원문으로 구분했다.

### Evidence

[선택 관측](selected-observations.json), [artifact 핀](artifact-manifest.json), [현재 완료·잔여 작업](../../docs/04-deployment/CORE_DELIVERY_EXECUTION_2026-11-26.md). `runtime/core-delivery-2026-11-26/`, `runtime/console-packet-context-2026-11-26/`와 기존 promotion 폴더의 관련 JUnit·회귀 원문을 참조한다. 실제 자료는 기존 EV-E2E-006/EV-PCAP-005/EV-ANALYSIS-005에서 연결하며 새 native 탐지로 재명명하지 않는다.

Evidence ID: EV-UI-005. Requirement: AGENTS.md §§9/16–19/23/27, 실측 전용 관제 요구. Design: EVIDENCE_CONSOLE_DESIGN_2026-11-25 및 ADR-013/015/016. Implementation Phase: Core 조사·보고서/Phase22의 로컬 연결 보완. Test: 기존 관련 회귀·LOCAL-CORE-CASE-HTTP-20261126. Scenario: 보존 web-sql-20261125. Timestamp: 실제 local HTTP receipt의 UTC 및 원천 시각은 위에 분리. Component: FastAPI·기존 registry·report renderer·vanilla console. Expected: 동일한 실측 근거와 판정 귀속을 각 출력에 보존하고 미관측 운영 수치를 생성하지 않음. Actual: 위 값·소스·출력 대조. Result: 한정 PASS. PCAP: EV-PCAP-005의 기존 Sensor/Victim hash·ordinal. Rule: Suricata9010001r3의 보존 사건; 규칙 변경0. Incident: web-sql-20261125. ATT&CK: 원천 라벨이며 새 공식 행위 매핑 없음. Git Commit: 아래 기존 HEAD.

### Issues

suricatasc/root helper·운영 인증 배포/복구, native Wazuh GUI, 전체 원문 저장, 실제 AI provider, 전체 튜닝/E2E/Release는 이번 범위에서 BLOCKED다. 기존 상시 앱 프로세스의 재배포 인수가 아니다. API·브라우저 및 소프트웨어 시험의 범위를 각각 유지한다.

### Changes

기존 case/report/audit/app/console 소스와 관련 회귀·문서만 변경했다. 새 검증 실행기·VM·CIDR·고정 버전·방화벽·서비스·원장 변경0. 새 패킷 송출·SSH/native IDS·Wazuh/ES 쓰기·모델 호출0. 검증용 loopback 서버는 종료했고 실제 LISTEN 조회0건이다.

### Git

Branch: main. Commit: 이번 stage/commit/push 없음. SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d`(기존 HEAD). 기존 dirty 변경과 sealed 증거 보존.

### Gate

Gate: 명시한 Core 소스·로컬 소프트웨어/보존 입력 실행 **PASS**. 새 탐지·운영 배포·native SIEM GUI·전체 원문 저장·공식 SIEM/ANALYSIS/TUNE/E2E/Release **BLOCKED**. 정식 원장9개 최소 PASS/5개 BLOCKED 유지.

### Next Phase

현재 완료·잔여 목록의 독립 Core 항목을 이어서 닫고, 서비스 전환은 해당 조건을 충족한 경로에서만 처리한다. 소유권 문제를 전체 Core 개발의 공통 선행조건으로 확대하지 않는다.
