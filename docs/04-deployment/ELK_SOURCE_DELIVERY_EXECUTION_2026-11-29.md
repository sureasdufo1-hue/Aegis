# ELK 소스·시험·근거의 로컬 전달

**IMPLEMENTATION IN PROGRESS.** 새 ELK 소스/시험/EV001·002를 로컬 commit `494db005e16a6dff6908125cb7b50ab12f543fa7`로 전달했다. Parent는 `fca86d07ffec3c0abfe70b59e5dcfc98230b541b`, tree는 `6f2207379e38f2a7c9a4ecc47524659b405c1e4e`다. 원격 push·서비스 기동·모델 실행은 하지 않았다.

## 전달한 범위

- 새 reader/config loader·ELK 관측 업무 어댑터, 기존 app/bootstrap/조사 인텔리전스와의 연결.
- 표준 수집 화면의 명시 조회·UTC 기간/출처·유한 캐시 접수·고정 Kibana 이동, ELK scope의 업무 복귀/시각 설명.
- 승인된3서비스 profile14파일·Trial 설정 예제·기본/overview 구성기, 신규 ELK 시험8파일과 기존 인프라 시험 정합.
- 승인 ADR024/025·후보/ISSUE019/020·역사 ADR018 후보·버전 제안 기록·운영/실행 문서와 EV-ELK-001/002.

필수 신규 import인 `dashboard/host_elk.py`·`dashboard/elk_observations.py`, 수정된 client의 `ElkReaderConfig`/설정/캐시 조회와 두 provisioner를 함께 전달했다. 새 시험의 fixture 의존은 같은 전달 묶음과 이미 등록된 업무 shell harness 안에서 닫힌다. 제외된 runtime/private 파일을 시험 fixture로 요구하지 않는다.

README의 대량 기존 변경은 포함하지 않았다. 이번 ELK 단락과 승인 VMware 제목만 HEAD에 반영했다. 업무 JS는 HEAD의 줄끝을 유지해 ELK 의미 변경만 전달했고 작업 파일은 덮어쓰지 않았다. 따라서 해당 파일의 Git bytes와 작업 당시 snapshot bytes가 다를 수 있다. 원 snapshot/manifest와 복구 사본은 보존하고 새 전달의 SHA를 별도로 기록한다.

과거 ADR018의 추가 readiness 문서/옛 후보 체인 전체를 이번 변경으로 등록하거나 실행하지 않았다. 현재 실행 경로는 승인 ADR024/025와 approved-profile이다. 전체 역사 문서·포트폴리오 재현성까지 인수했다는 의미가 아니다.

## 별도 사본에서 확인한 결과

후보 인덱스의 tree를 별도 Git 제외 디렉터리로 내보냈다. 원 작업 디렉터리·private 설정을 섞지 않은1019파일 사본에서 신규/영향 ELK9개 시험 파일을 한 묶음으로 실행했다.

- **190 PASS / 21 SKIP / 0 FAIL / 0 ERROR**. 경고1개는 기존 Starlette TestClient deprecation이다.
- 21개 SKIP는 Windows의 Ruby 미설치 때문이며 native PASS가 아니다. 이전 bundled JRuby23개 결과는 EV001의 별도 실행 이력이다.
- 원 private 자격·keystore·CA key·runtime 로그·VM 디스크는 전달하지 않았다. 추가 줄의 비밀 관련71개 매치는 코드/경로/예시를 검토했고, 설명되지 않은 리터럴 자격은 없었다. 운영 password 값 대신 환경 참조를 사용하고 합성 시험의 명시 placeholder를 구분했다. 이 검토를 프로젝트 전체 보안 인증으로 확대하지 않는다.

실제 commit의 tree가 시험한 후보 tree와 같은 것을 확인했다. 기존 수정된 tracked87파일과 이번 선택61파일의 작업 bytes가 commit 전후 같은 것을 대조했다. 원래 staging은 비어 있었고, 이번 목적의 경로만 commit했다. 무관 ECS/Hyper-V/legacy UI·기존 대량 README 변경을 포함하지 않았다.

## 실제 완료와 남은 조건

이 PASS는 소스 전달과 해당 사본의 ELK 검사 범위다. [EV001](../../evidence/EV-ELK-001/metadata.md)의 실제5행 전달과 [EV002](../../evidence/EV-ELK-002/metadata.md)의 소스 보완을 현재 연속 관제·새 overview 배포·렌더링·실제 업무 접수로 바꾸지 않는다.

실제 남은 순서는 새3객체 import/화면 → 동일 기간 패널·Discover 수치 → 새 관측 명시 접수 → 원천 hash/시각/규칙의 보고서 연결 → 중단/중복·종료 및 기본 off 복귀다. 이후 지속 운영 시간/저장 예산을 정해야 한다.

현재는 승인45분 창이 종료돼3서비스가 정지 상태이고, [후속30분 실행](ELK_SOC_NEXT_WINDOW_REVIEW_2026-11-29.md)은 응답 대기다. ADR024의 **“첫 native 인수는 최대45분”**, ADR025의 **“관측 종료 … 연장하지 않는다”** 때문에 기존 창을 임의 연장하지 않는다. 기동 승인 후 브라우저 CA 경고는 사용자 수동 처리/전용 읽기 로그인이 필요하다.

## Phase Result

Phase: ELK 소스/시험/선택 근거 전달

Status: **PASS** — 로컬 commit·사본 검사 한정

- Completed: 목적별61파일 전달, private 자료 제외, 기존 작업 bytes 보존.
- Runtime Values: 새 ELK·모델 기동0, 원격 push0. 실제 관제 인수는 BLOCKED.
- Tests: 후보 tree의 깨끗한 사본190 PASS/21 SKIP; Skip·기존 FAIL 보존.
- Evidence: EV-ELK-003과 제외된 전달/시험 영수증.
- Issues: 새 native 창 승인·수동 CA 처리, 실제 화면/업무/지속 수집 미완료.
- Changes: 승인 VMware·고정 버전·reader/판정/조치 경계·기존 원장 유지.
- Git: Branch main; commit `494db005e16a6dff6908125cb7b50ab12f543fa7`; push 없음; 작업 디렉터리는 기존 변경을 유지.
- Gate: 소스 전달 PASS / 전체 ELK 대시보드 BLOCKED / 정식10 PASS·4 BLOCKED 변경 없음.
- Next Phase: 후속30분 실행의 사용자 선택 후 native 묶음 확인.
