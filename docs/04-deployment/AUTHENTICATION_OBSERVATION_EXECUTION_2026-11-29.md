# 실제 SSH 인증 결과의 관제·조사 연결

2026-11-29 KST. [표준 실행](STANDARD_EXECUTION_AND_DEPLOYMENT.md)과 [인증 관측 계약](../03-design/AUTHENTICATION_OBSERVATION_INTAKE_2026-11-29.md)을 사용했다. [EV-INTEL-021](../../evidence/EV-INTEL-021/metadata.md)에 아래 한정 결과를 보존한다. 승인 VMware·모델·고정 버전·기존 FAIL과 정식9 PASS/5 BLOCKED는 유지한다.

## 구현과 실제 결과

기존 수집 로그에 auth.log/sshd의 안전한 scalar metadata를 별도로 연결했다. 원 계정은 source-local SHA로만 보존하고 journald 사본은 신규 접수에서 제외한다. 고정 Wazuh 규칙과 실제 메시지 형식이 일치할 때만 성공/실패 분류를 제공한다. 분류의 주체는 Wazuh이며 침해·정탐·브루트포스 판정과 구분한다. Sensor 전용 reader/DLS와 웹 접수는 유지했다.

현재 PAM에서 faillock/tally/외부 인증/custom 실행 잠금 모듈이 없고 Fail2ban/SSHGuard/CrowdSec이 not-found임을 읽었다. sshd의 passwordauthentication=yes/maxauthtries6/kbdinteractiveauthentication=no를 관측했다. Agent002와 Manager의 AR disabled=no, Manager loaded analysis의 AR 목록0도 verified TLS로 조회했다. AR 기능 전체가 비활성이라는 뜻은 아니다. 읽은 조건에서만 최대 잘못된 password 요청1회·자동 재시도0으로 제한했다.

Attacker10.77.20.20→Victim10.77.30.20:22의 기존 계정에 정상→단일 실패→정상 접속을 실행했다. SSH host key를 기존 pin과 대조했고 인증 요청별 keyboard fallback을 비활성화했다. 실제 결과는 true/false/true였다. 계정/암호 변경·잠금 초기화·방화벽 완화·AR 실행·서비스 변경은 없었다.

| 순서 | Manager ID | 수신 시각 UTC | 실제 분류 |
|---|---|---|---|
|정상 전|1795881832.136054|2026-11-28T16:03:52.680000Z|5715/3 SUCCESS|
|단일 실패|1795881834.139346|2026-11-28T16:03:54.684000Z|5760/5 FAILURE|
|정상 후|1795881835.141553|2026-11-28T16:03:55.434000Z|5715/3 SUCCESS|

세 canonical auth.log 원문 행이 해당 Manager full_log와 각각 정확히1회 일치했다. 원문은 private 사본에만 보존한다. UI/API의 Manager ID·IP/port·level과 source-local user_ref의 일치도 확인했다. 실제 원 발생 시각·Indexer 문서·PCAP은 이 경로에 제공하지 않았으므로 null/미수집을 유지했다.

실제 CUA 화면에서 실패1건을 업무 `2e236805-04ad-450c-94fb-2759323cb68b`, revision1로 접수했다. 맥락 SHA는 `f50417cd380a37c49f46b91611d9316bcb98b5c9eef15e6bb412997117cee162`다. 자산 후보/과거 사례·분류 주체/미확인 사항·보고서를 기존 흐름에서 읽었다. 접수 원천은 NOT_VERIFIED, accepted=false, 침해 UNRESOLVED이며 실제 모델 생성0이다. 단일 시험 활동의 조사 범위는 [별도 보고서](../07-investigation/INV-AUTH-20261129-01.md)를 따른다.

실제 TTL 만료 후 신규 접수는503으로 거부되고 업무/revision1·보고서는 보존됐다. 표준8878 재실행 후 같은 업무·5개 전체 업무를 읽었고 만료 상태 보고서8350B는 실제 브라우저 다운로드와 API bytes가 같았다. SHA는 `a7101c38d2fb3bd50b387fa6bf3dbd107aa3efb76961cb5f351787225c18c89b`다. auth의 실제 중복 POST는 이번에 실행하지 않았으며 dedup은 소프트웨어 영향 검사 범위로만 인정한다.

## 검사·문제와 보존

- 구현 묶음310 passed/0 failed(19.18초). 합성 domain/API/UI·기존 웹/관측/AI/업무 영향 검사이며 실제 인증 횟수와 합산하지 않는다. 선택 Python lint clean, JS2파일 구문 exit0, app의 기존 Ruff9개 전후 동일·신규0.
- 최초 보고서 비교는 CURRENT 다운로드8341B와 TTL 이후 UNAVAILABLE API8350B를 비교해 FAIL이었다. 실제 diff는 원천 결속/우선 조사 이유/자료 상태의 변경이었다. 같은 만료 상태로 다시 내려받아8350B 일치를 확인했고 최초 파일·FAIL을 보존했다.
- 실제 Manager ID lookup 준비의 placeholder 충돌로 첫 명령이 SyntaxError로 종료됐다. 고유 placeholder로 수정했으며 추가 인증 실패 요청은0이었다. 이 기록을 재실행하거나 성공으로 덮어쓰지 않았다.
- 미리보기에서 새 auth 원장을 작성한 뒤 직전 표준 프로세스가 고정 경로를 거부해 업무 GET503을 관측했다. 호환 코드로 전환한 뒤 같은 원장의 업무5개 GET200·원 보고서 SHA 보존을 확인했다. 이후 전환은 journal 사본 분리→코드 반영→실제 접수 순서를 표준 절차에 명시했다.
- 기존14개 records는 정확히 유지하고 신규 auth 업무1record만 추가해15개가 됐다. 기존 private 설정/AI/후보5파일과 B/C14933B·웹8105B 보고서 SHA, 모델 lock·정식 원장·이전 FAIL을 보존했다.

## Phase Result

Phase: 실제 인증 관측의 표준 관제·조사 연결  
Status: PASS — 위310개 영향 검사와 실제 정상/단일 실패/정상·한 업무의 표시/보고서/만료/재실행 범위만.

Completed: 인증 원천 분리·계정 가명·Wazuh 분류 주체 명시·기존 조사/자산/AI 입력 준비/보고서 연결.  
Runtime Values: Victim sshd PID1509/boot509f1f72-75ea-43f4-8e06-f69afdb5e762, Agent002 active/v4.14.7, Manager selected AR 목록0. 기록 시점 관측이다.  
Tests:310개 영향 검사·실제 인증3회(잘못된 password1회)·auth.log/Manager3행·CUA/API·실제 TTL·표준 재실행.  
Evidence: EV-INTEL-021, runtime/auth-investigation-2026-11-29의 접근 제한된 원본·복구 사본.  
Issues: 전체 auth catalogue/반복 실패 상관·PCAP/Indexer·실제 auth AI 품질·현재 자산 영향·Release 미인수. 새 모델/탐지 규칙/서비스 설정 변경0.  
Changes: 고정 인증 scalar adapter·cache callback·한정 auth 경로 허용·기존 UI/인텔리전스/AI 입력 분기·시험/문서.  
Git: main, HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d, stage/commit/push 없음.  
Gate:9 PASS/5 BLOCKED 유지, IMPLEMENTATION IN PROGRESS.  
Next Phase: 수집 시점 자산의 VM/SSH/boot/서비스·버전 근거를 별도 주석으로 연결하고 실제 영향과 공개 KEV를 구분한다. 이미 충족한 SIEM 차단 사유의 원장 정리는 기존 증거로 병행한다.
