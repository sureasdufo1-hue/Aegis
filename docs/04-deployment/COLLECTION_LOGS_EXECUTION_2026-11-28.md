# 실제 수집 로그 대시보드 연결 실행 기록

2026-11-28 KST. **IMPLEMENTATION IN PROGRESS**. 이번 PASS는 아래 한정 읽기·표시 경로에만 해당한다. 게스트 서비스 로그의 현재 수집, 침해 판정, 전체 SIEM/E2E/Release 인수가 아니다.

## Phase Result

Phase: 기존 관제 콘솔의 수집 운영 가시성 연결 / 기존 Phase20 화면 확장

Status: **PASS — 고정 Manager 읽기와 실제 화면 표시만**

### Completed

- [수집 로그](http://127.0.0.1:8878/#collection) 메뉴와 관제 대시보드 진입 링크, 명시 조회·새로고침·채널 필터를 연결했다.
- 실제 Docker의 정확한 Wazuh 컴포넌트3개와 Manager의 고정 경로2개·`agent_control -l`만 읽는다. HTTP로 명령·경로·컨테이너·시간창을 선택할 수 없다.
- `GET /api/console/collection-logs`는 numeric loopback·동일 출처 검사, query 거부, 동시 읽기 차단, `no-store`를 적용한다. reader 등록은 로컬 launcher에서만 하며 미등록은503이다. 기존 Indexer reader의 계정·역할·기간을 변경하지 않는 별도 Manager 로컬 읽기다.
- 마지막 파일별64KiB/20완전행·합계최대40행의 선택 metadata를 사용한다. full_log/data/payload 원문 필드는 응답에 넣지 않으며 비밀 패턴·원문 dump형 메시지는 억제한다. 임의 메시지 전체가 무조건 비민감하다는 보장은 아니다.
- 컴포넌트 Running과 서비스 건강/탐지 성공을 구분한다. Agent000 로컬과 VM Agent를 구분한다. 수집 실패·부재·정상 빈 결과를 구분한다.
- 원천 시각·조회 시각, 과거/최근/시간대 미확인, 수집 로그·승인 경보를 나눈다. 60초 만료 후 행·상태를 비우며 자동 조회·폴링·재시도는 없다. 이 행들은 기존 승인 경보/KPI/사건·AI 판정으로 승격되지 않는다.
- [rsyslog·Wazuh·ELK 연결 계획](LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md)과 [미적용 localfile 준비](../../infrastructure/logging/README.md)를 작성했다.

### Runtime Values

- 최초 호스트 조회: 실행 VMware VM0개, Agent001 Sensor·002 Victim은 Disconnected, 000 Manager는 Active/Local. VM 기동·게스트 SSH·Agent 재등록은 수행하지 않았다.
- 기존 Wazuh3개 컨테이너는4.14.7 이미지/Running. 관측 포트는 관리10.77.10.10의443/1514/1515와 loopback9200/55000이며 변경하지 않았다. Running은 health/PASS가 아니다.
- Manager 초기 파일 관측: alerts.json9,439B, ossec.log199,611,070B(약190.36MiB). 반환 bytes는 제한 읽기량이며 전체 파일 크기와 다르다.
- 현재 Manager 설정 파일 선별값은 logall=no/logall_json=no/log_alert_level=3이다. 실행 중 실효 설정의 증명이 아니다.
- 실제 게시 API 조회2026-11-28T09:03:00.193954Z: AVAILABLE25행, ALERT_METADATA5행 모두 HISTORICAL, MANAGER_OPERATIONAL20행 모두 TIME_UNVERIFIED, 억제 메시지2개. 운영 로그의 naive 시각에 UTC를 보충하지 않았다.
- 실제 browser 재조회18:07:01 KST: 컴포넌트3개/Agent3개, 채널 필터 전체25·운영20·경보5행과 과거 경보 주석을 확인했다. 초기 조회 자료는60초 후 제거됨도 직접 관측했다.
- 콘솔은 기존 로컬8878에서 제공한다. 이번 launcher PID/시작 시각은 private 실행 영수증으로 보존한다. 현재 응답 숫자는 해당 관측 snapshot이며 지속 상태가 아니다.

### Tests

- 구현 묶음 영향 검사: **91 passed, 1 warning**. 신규 고정 reader/실제 상수 child 프로그램의 tmpfile 시험·API 경계·UI·기존 콘솔/업무/피드백을 포함한다. 합성 시험은 native 공격 증거가 아니다.
- 실제 화면에서 발견한 접근성 이름을 수정하고 해당 UI11검사를 재실행: **11 passed**. Node syntax 검사와 최종 Python lint 통과.
- 실제 Docker 직접 읽기 → 게시 API → 실제 browser에서25행 표시·운영20/경보5/전체25 필터를 확인했다.
- 원천 반환의 선택 필드·고유 표시ID·model_calls/actions_created=0을 확인했다. 기존 새 웹 사건의 전체 응답은 이전 게시 사본과 같고, 업무revision8/WAITING을 유지했다.
- 최초 영향 실행89pass/1fail/2error를 보존했다. 기존 unknown POST는 SafeWriteBoundary의403인데 시험이404를 기대해 시험을 바로잡았다. oversize 매개변수 ID가 Windows 환경변수 길이를 넘어선 시험2건은 짧은 ID로 수정했다. 첫 lint5건도 수정 전 출력과 함께 보존했다.
- 첫 browser의 정확 label 선택 실패도 보존한다. label에 option 텍스트가 합쳐져 aria-label을 명시했고 실제 동일 locator로 재확인했다. 실패 이력을 PASS로 덮어쓰지 않는다.

### Evidence

- [EV-INTEL-016](../../evidence/EV-INTEL-016/metadata.md), [선별 결과](../../evidence/EV-INTEL-016/summary.json), [파일 pin](../../evidence/EV-INTEL-016/implementation-file-pins.json).
- raw 운영 응답·초기 호스트 관측·수정 전후 시험·기동/정지 영수증·복구 사본은 private `runtime/collection-logs-2026-11-28/`에 보존한다. Git에 원문 로그를 추가하지 않았다.

### Issues

- **BLOCKED — 현재 게스트 로그 전달 확인**: 이번 관측에서 VM0/Agent001·002 Disconnected. 실제 원천의 현재 경로·권한·중복·rotation과 전달을 확인하지 못했다. 이것을 로그0건/정상/공격 없음으로 판정하지 않는다.
- **BLOCKED — 별도 Elasticsearch 활성화**: 후보ADR018 DRAFT 및 라이선스/활성화 결정 미완료. ES8.19.20 검토용 준비와 legacy8.17.3을 구분하며 새 ES/Kibana/Logstash는 기동하지 않았다.
- subprocess 출력128KiB 초과 거부는 capture 이후 검사다. 프로세스 메모리의 hard cap이라고 주장하지 않는다. child 파일 읽기는 각각64KiB로 제한하며 각 고정 명령 timeout4초다.
- 일반 HTTP access의 경보 인덱스 부재만으로 미수집을 단정하지 않는다. archives 전역 활성화·신규 syslog listener·권한/데이터 범위 확대는 수행하지 않았다.

### Changes

`dashboard/collection_logs.py`, app의 고정 읽기 API, console JS/CSS/template, 관련 시험·README와 연결 계획을 추가/수정했다. VMware/네트워크/게스트/고정 버전·모델·기존 판정/검토/업무·이전 증거는 유지했다. 모델 호출·새 공격 트래픽·방화벽/Agent/Manager 설정·자동 조치0.

복구는 이번 복구 사본의 해당 파일을 검토해 선택 복원하고, 정확히 소유한8878 프로세스를 영수증/명령/리스너로 대조해 종료한 뒤 이전 launcher를 실행하는 방식이다. 기존 데이터/컨테이너/volume은 삭제하지 않는다. 앱 교체 때 이전 소유 PID16340만 대조 후 정지했으며 guest·Wazuh 컨테이너 재시작은 없었다.

### Git

Branch: main

Commit: 이번 commit/stage/push 없음. 기존 미커밋 작업을 보존했다.

SHA: 3db8b8af434e824f664f72f4a31957a8afa9f00d (기존 HEAD)

### Gate

Gate: 이번 고정 로컬 읽기/실제 수집 로그 화면

Result: **PASS — 선언 범위만**. 정식 runtime-gates 원장은 기존9개 한정 PASS/5개 BLOCKED를 유지한다. 수집 화면의 상태를 정식 GATE-SIEM/GATE-E2E PASS로 쓰지 않는다.

### Next Phase

VM이 실행된 상태에서 기존 Sensor/Victim Agent와 현재 서비스 로그의 실효 수집을 읽고 복구 사본을 확보한다. 중복 없는 서비스 한 경로를 기존1514/TCP에 연결해 발생→Agent→Manager→Indexer/화면을 확인한다. rsyslog는 필요할 때 로컬 지속 파일 역할부터 적용하며 새 원격 포트는 열지 않는다. 저장량 측정 후 비경보 로그의 좁은 규칙/보존 경계를 결정한다. ELK는 별도 활성화 ADR 조건이 충족될 때 진행한다.
