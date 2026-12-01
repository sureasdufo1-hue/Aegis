# EV-REPO-012 — Dashboard 기본 기동과 명시 provider/model 선택 수정

Evidence ID: EV-REPO-012
Requirement: AGENTS2·3·9·16·17·18·28; Mock 개발 경계와 명시적 live 선택 분리.
Design: native Python·기존 Mock/명시 Ollama interface 유지. 모델·버전·timeout 기준선의 충돌을 이 수정으로 해결하지 않음.
Implementation Phase: 최소 AI 경계의 로컬 소스·합성 회귀 병행 작업.
Test: 실제 전체 dashboard module import와 실제 route/constructor, fake health/HTTP guard, 임시 cwd; 최종18개+기존 직접 API consumer5개.
Scenario: 기본/빈값/unknown/auto는 Mock, 명시 ollama/live/real의 입력 model·timeout 유지, 기존 qwen/llama alias·Mock 표시·503 처리.
Timestamp: 공개 2026-11-24T17:13:00.676920+00:00; 개별 시험 시각은 원본 JUnit·source-index의 private report로 구분.
Component: dashboard/app.py, 신규 test_dashboard_provider_startup.py, provider 선택 계약.
Expected: 자동 모델 탐색 없음, 명시 선택의 입력값 보존, 원본 저장소·보호 소스 변경 없음.
Actual: 최종23 PASS/0 failure/0 error. 기본 기동6실패와 명시 API2실패는 별도 revision에서 재현해 보존했다. 전체 모델/서버/API 운영 인수가 아님.
Result: PASS — 한정 로컬 소스 수정과 SYNTHETIC 회귀. global/AI runtime: BLOCKED.
PCAP / Rule / Incident / ATT&CK: 새 traffic·PCAP·탐지·침해 판정·mapping 없음.
Git Commit: 새 stage/commit/push 없음; 기존 dirty 변경을 보존함.

## Phase Result

Phase: 기본 기동의 implicit live 제거와 명시 provider/model 선택 보정

Status: PASS

### Completed

[변경 차이](task-only.patch)의2개 hunk만 제품 코드에서 수정했다. env 미지정/빈값/unknown이면 Ollama를 생성·탐색하지 않고 Mock을 선택한다. `ollama`가 `llama` 부분문자열로 모델 별칭에 오인되던 API 조건을 exact provider3개에 한해 분리했다. 요청 model과 timeout, 기존 모델 alias 및 Mock 표시를 유지한다.

기존 endpoint/model/timeout/fallback 인자는 선택·완화·승격하지 않았다. 초기 소스 전체 SHA와 기존 HEAD 대비 dirty diff/private preimage를 보존했다. rollback은 현재 소스가 이 작업의 마지막 SHA와 같을 때 task-only 역패치를 적용하는 범위다. 다른 수정 위에 전체 dirty preimage를 덮어쓰지 않는다.

### Runtime Values / Tests

실제 실행은 로컬 Python/pytest뿐이다. 입력과 health 결과는 SYNTHETIC이다. [수정 전 기동](before02.junit.xml)은14건 중7실패이며 그중6개가 자동탐색/미선택 설정 파싱,1개는 실제 API 별칭 결함이다. [API 확대 재현](api-before.junit.xml)은19건 중2실패다. 두 실행을 합쳐 독립8개 실패라고 세지 않는다.

[최종 전용 회귀](after04.junit.xml)는18 PASS, 같은 최종 app SHA에 대한 [기존 직접 consumer](consumers02.junit.xml)는5 PASS다. 합계23건이며 전체 suite를 수행한 주장이 아니다. 이전19/24건 revision은 보존했고 미결 기본 모델/timeout을 고정하는 snapshot test1개를 제거한 최종 수만 보고한다.

health check와 HTTP 연결은 fake/trap으로 분리했다. 실제 모델 health·추론·SIEM/외부 HTTP 요청은0이다. Windows TestClient의 프로세스 내부 asyncio 제어용 self-pipe는 별개이며 모든 OS socket/syscall이0이라는 주장은 하지 않는다. 첫 harness가 이를 잘못 차단한 실패/오류와 수정 중 결과도 [실패 이력](failure-history.json)에 보존했다.

### Evidence / Issues

[시험 요약](test-execution-summary.json), [보호 파일](protected-files.json), [원본 index](source-index.json), [선택 계약](../../docs/ai/DASHBOARD_PROVIDER_SELECTION_CONTRACT.md)을 함께 읽는다. 실제 기존 approval/dual/quarantine/audit4파일의 전체 SHA·길이는 전후 동일하다. 시험 저장소는 임시 cwd에 생성하고 제거했다. provider·orchestrator·models·SIEM·model-lock 및 기존 직접 consumer 소스도 보존했다.

live provider 서버 인가/API 인증, 설치 runtime/model digest lock, 실제 모델 readiness·추론, 전체 AI/RAG/정책·release는 NOT VERIFIED/BLOCKED다. 명시 live 객체 생성과 fake health 성공을 실제 readiness로 사용하지 않는다. 데이터 provenance나 합성 입력을 runtime 실측으로 바꾸지 않았다.

### Changes / Git / Gate / Next Phase

제품 코드2곳·신규 전용시험·계약과 이 증거만 변경했다. 기존 봉인 증거·registry·README를 수정하지 않았다. root가 다른 작업을 병행하므로 repository 전체 diff를 이 작업의 결과로 주장하지 않는다. main, 새 commit 없음.

Gate: 로컬 provider 선택 보안 회귀만 PASS; 실환경 AI·미완료 master gates는 BLOCKED. 다음은 별도 승인된 기준선 정합화·digest/인가 경계의 준비와 실측이며 이 시험으로 대체하지 않는다.

child 공개 검사: Wazuh 실제8값/인코딩 변형/privatekey/JWT0건. Lab 값을 포함한 부모 최종9값 검토는 별도이며 완료로 주장하지 않는다.
