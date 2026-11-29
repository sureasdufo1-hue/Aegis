# HEAD 기준 표준 관제 소스 전달

2026-11-29 KST. `9bbbbd1e8486cd92d1020a37da82595722848496`의 실제 `git archive` 1022개 파일을 별도 private 디렉터리에 풀었다. 기존 누적 working tree나 private 설정을 소스에 섞지 않았다. 승인 VMware 구조·고정 버전·모델·기존 FAIL과 정식 원장 판정은 변경하지 않았다.

## 확인한 문제와 수정

기본 CLI의 필수 Python 122개와 고정 역사 자료 24개는 이미 Git에 등록돼 있었다. 시작 소스가 빠졌다고 판단해 제품 코드를 변경하지 않았다.

반면 등록된 `test_assessment_comparison_source.py`와 `test_asset_evidence_comparison_api.py`는 미등록 `test_assessment_impact_source.py`와 `test_asset_kev.py`를 import했다. 첫 파일은 다시 미등록 `test_integrated_assets.py`를 참조했다. 실제 HEAD 사본에서 두 시험의 collection이 `ModuleNotFoundError` 2건·exit2로 실패했다. 이 최초 FAIL을 보존했다.

기존 세 시험 소스 8079/21996/10526B를 수정 없이 전달 범위에 추가했다. 이들은 `tmp_path`의 합성 SQLite·JSON과 fixture catalog만 사용한다. 공개 목록 fixture는 실제 CISA 최신성이나 자산 영향의 근거가 아니다. 비밀 필드·PRIVATE 표식·외부 URL 문자열은 누출/분류 경계의 합성 입력이며 외부 조회·모델·SSH·운영 조치를 수행하지 않는다.

## 구현 묶음 후 확인

같은 HEAD 사본에 세 파일의 원 bytes만 추가한 뒤 자산 대조 unit/API/source와 추가 세 시험, 총6파일을 실행했다. **100 passed, 0 failed, 0 skipped**, 기존 TestClient deprecation 경고1건이다. 전체 시험을 실행하거나 의존성을 설치·업그레이드하지 않았다.

동일 사본의 실제 `scripts/run_soc_console.py`를 예시 설정·모델 기본 off로 loopback8881에서 실행했다. `/`, 반환 HTML에 선언된 정적 파일4개, 보존 개요·웹 사례가200이었다. private adapter/journal 없는 업무·통합 자산503은 명시적인 미구성 응답이다. 총9응답이 예상과 일치했다. 경보5·사례3은 보존 자료이고 현재 연결은 false·현재 지표는 null·수집은 NOT VERIFIED다. 기본 동작을 실시간 관제 인수로 올리지 않는다.

첫 smoke에서 추정한 `/static/css/console.css`와 `/static/js/console.js`는404였다. 반환 HTML의 실제 `/static/console.css` 등으로 조회를 바로잡았으며 제품 소스는 바꾸지 않았다. 기존 private 증거 디렉터리와 이름이 겹친 최초 준비도 변경 전에 거부하고 별도 이름을 사용했다. 두 시도의 기록을 보존했다.

시험용 Windows 자식 PID27920·28136은 각 조회 후 소유한 `Popen` handle로 종료했고8881 listener 부재를 확인했다. 의도한 Windows 종료 코드1을 정상적인 애플리케이션 graceful shutdown 증거로 주장하지 않는다. 기존8878 관제·8080 서비스·VM·Wazuh·모델은 재시작하지 않았다. 기존 승인 저장소2개·표준 설정·업무 journal·정식 원장, 총5핀은 길이/SHA가 같았다.

## Phase Result

Phase: 표준 HEAD 소스와 자산 근거 대조 회귀의 전달

Status: PASS — 위 선택 소스 전달·합성 회귀·기본 CLI 읽기 범위만.

### Completed

- 등록된 시험이 참조하던 세 기존 시험 소스의 Git 전달 누락을 수정했다.
- 별도 HEAD 사본의 기본 콘솔·보존 자료 읽기와 optional 미구성 응답을 구분했다.

### Runtime Values

- 원 HEAD1022파일, Python3.13·기존 host 의존성 사용. 새 OS 설치 재현은 미확인이다.
- 시험8881·모델 요청0·private adapter0·운영 조치0. 시험 자식/포트 종료 확인.

### Tests

- 수정 전 collection FAIL2/exit2 보존; 수정 후6파일100 PASS/skip0/경고1.
- 실제 표준 CLI9응답 예상 일치. 현재 관제·실제 자산 영향·AI 품질의 PASS가 아니다.

### Evidence

- [EV-REPO-034](../../evidence/EV-REPO-034/metadata.md), [요약](../../evidence/EV-REPO-034/summary.json), [길이/SHA](../../evidence/EV-REPO-034/artifact-manifest.json).
- 원 로그·JUnit·사본·초기 실패는 접근 제한한 `runtime/head-source-delivery-2026-11-29/`에 보존한다.

### Issues

- 빈 OS의 의존성 설치, private 조사 상태, 전체 시험·문서 링크·모든 전달 누락은 인수하지 않았다.
- 정식 원장·승인 계약 일부의 Git 전달은 별도 범위다. 이 수정으로 전체 재현성이나 Release를 선언하지 않는다.

### Changes

- 기존 시험3파일 원 bytes와 이번 한정 실행/증거 기록만 추가한다. 제품·운영 설정은 바꾸지 않는다.
- 원복이 필요하면 이 전달 commit을 별도 검토 후 되돌린다. private 상태·원 실패·원 사본은 보존한다.

### Git

Branch: main. 원 source HEAD는 상단 전체 SHA를 따른다. 전달 commit은 이 문서를 포함하는 commit이다. Push 없음. 다른 누적 변경은 범위에 넣지 않는다.

### Gate

Gate: 정식14개.

Result: 10 PASS / 4 BLOCKED 유지. ANALYSIS·TUNE·E2E·PORTFOLIO를 승격하지 않았다.

### Next Phase

기존 승인 계약과 현재 최소 gate의 한정 근거를 원 bytes로 전달한다. 새로운 원문 저장 인수·전체 실험 반복을 선행하지 않는다.
