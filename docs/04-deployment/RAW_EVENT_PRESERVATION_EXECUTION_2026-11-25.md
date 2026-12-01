# 원문 수집·보존 코드 실행 기록 — 2026-11-25

> **후속 결정:** 아래00:10 UTC 코드 검증 뒤 사용자 A안 승인으로 [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)를 ACCEPTED로 기록했다. keyword+manifest 타입 충돌은 결정 범위에서 해소됐고, 아래 충돌 BLOCKED는 승인 전 이력이다. 보관/resolver·실제 ECS 저장·재조회 인수와 기존 원문 UTF-8 FAIL은 별도다. 이전 시험 원문·봉인 증거를 소급 수정하지 않는다.

> **후속 구현:** [A안 보관·resolver 실행](RAW_EVENT_ARCHIVE_EXECUTION_2026-11-25.md)에서 별도43개 회귀와 역사2원문의 실제 NTFS roundtrip을 검증했다. 아래59개 reader 회귀와 서로 다른 실행이며 중복 합산하지 않는다.

승인 VMware 구조·주소·passive 센서·고정 보안 제품 버전은 유지했다. 이 차수는 repository의 기존 EVE/Snort reader를 수정하고 로컬 회귀를 실행했다. 게스트·Agent·Manager·Suricata·Snort·방화벽 설정을 변경하거나 새 탐지 트래픽을 만들지 않았다.

## Phase Result

Phase: 기존 파일 reader의 원문·관측 참조 보존과 기본 출력 노출 방지

Status: PASS

Scope: 아래 repository 코드·로컬 회귀에 한정. 승인5parser·실제 ECS 저장·재조회·Wazuh 원문 동일성 인수가 아니다.

### Completed

- 기존 EVE/Snort stream을 text `errors=ignore`·공백 제거 방식에서 binary reader로 바꿨다. Unicode, 공백, LF/CRLF와 EOF 마지막 행의 원문을 바꾸지 않는다.
- 원문 UTF-8 문자열·전체 record SHA256·길이·관측 로컬 파일의 byte offset/device/inode를 불변 envelope로 보존한다. dict-only 입력의 원문은 비워 두며 JSON 재직렬화로 만들어내지 않는다.
- 원문과 전달 dict의 값·타입 및 source_path를 대조하고 raw_data는 deepcopy로 분리한다. 원문 commitment는 생성·검증된 복사·사용/명시적 export에서 재검증한다.
- 잘못된 UTF-8·중복 JSON key·비유한 수·잘못된 최상위 타입과 정규화 오류를 거부하고 private callback 또는 내용 없는 진단으로 보낸다. 실패 뒤 다음 정상 record를 읽는다.
- 1MiB record 상한을 넘으면 bounded chunk로 나머지 행을 읽으며 전체 SHA/위치를 남긴다. oversized 원문 전체를 메모리나 기본 로그에 보관하지 않는다.
- 파일 교체·관측된 축소·symlink 치환을 거부한다. 가능한 OS의 `O_NONBLOCK`과 regular-file 검사로 FIFO 대기를 피한다.
- 새 envelope는 alert의 기본 dump/JSON/repr·기존 incident/API·AI 직렬화에서 제외한다. `export_evidence(include_original=True)`만 내부 원문을 명시적으로 반환하며 인가·DLP·마스킹 기능을 대신하지 않는다.

### Runtime Values

로컬 `.venv` 관측: Python3.13.14, Pydantic2.13.4, pytest9.1.1. 새 패키지 설치나 업그레이드는 없었다. 최종시험은2026-11-25 00:10:31–00:10:38 UTC(한국09:10)에 실행했다.

이전 [EV-E2E-005](../../evidence/EV-E2E-005/metadata.md)의 실측 EVE1301B와 Manager3435B를 읽기 전용 fixture로 대조했다. 로컬 선별 파일의 offset0·host FD identity는 원래 guest의 위치/identity가 아니다. 원문 SHA는 각각 `3d13a5d8d18a28ff0b54b30773557293fb9a599186cbf4a8d2a341e1fd94f0dc`, `c929024e639cac8c2b1fdd67ba3c7b480a1ebbcbac40fae752c65c9654424bb3`이다.

### Tests

최종 동결 소스에서 기존 parser/provenance/AI-provenance/소비자4파일과 전용 회귀1파일, **59 passed / 0 failed / 0 error / 0 skipped**. 제품5개·전용 test1개의 전체 SHA는 실행 전후 같았다. 전용 시험은25개이며 초기24개 결과와 개발 단계 사본도 따로 보존했다. 이들을 누적해84개로 세지 않는다.

회귀는 원문·줄 종료·Unicode·숫자 표기, SHA/길이/strict reference 타입, dict 결합·복사·기본 출력 제외, 거부 후 복구, 큰 행 drain, 초기 길이 이후 append 제외, 파일 변화 관측, 실제 선별 원문과 합성 사본의 출처 구분을 검사한다. FIFO·일부 symlink/identity 경계는 주입한 OS 응답의 단위시험이며 Linux guest 커널 실측으로 부르지 않는다.

기존 route 시험에는 in-process FastAPI TestClient GET5회가 포함되고 AI 경계는 mock/capturing provider로 확인했다. 새 VM/Wazuh/Indexer/Dashboard 조회·native IDS 실행·실제 모델 추론은0이다. 최종 원 receipt의 결합된 `new_native_guest_API_or_model_calls=0`은 이 외부/native 범위를 뜻하며 별도 `execution-scope-clarification.json`에 명시했다.

새 evidence/reader/model의 lint는 통과했다. 기존 EVE/Snort의 timestamp fallback 관련 lint·동작은 별도 미수정이며 이를 전체 parser lint PASS로 보고하지 않는다. Starlette/httpx deprecation 경고1건은 보존하고 자동 업그레이드하지 않았다.

### Evidence

[EV-REPO-015](../../evidence/EV-REPO-015/metadata.md)에 최종 source snapshots·JUnit·실행 분류와 제한을 연결한다. private `runtime/raw-preservation-2026-11-25/final-03-run.json`·원 stdout/stderr/XML, `execution-scope-clarification.json`과 이전34/24/25 시험 이력을 보존한다.

### Issues

- [DESIGN-ISSUE-005](../02-architecture/DESIGN-ISSUE-005-RAW-EVE-WAZUH-REPRESENTATION.md)의 EVE→Manager UTF-8 일치 FAIL은 그대로다. Python 파일 reader가 native Wazuh Agent 경로에 배포됐다고 주장하지 않는다.
- 당시 [DESIGN-ISSUE-006](../02-architecture/DESIGN-ISSUE-006-RAW-EVENT-REFERENCE-WIRE-SHAPE.md)의 타입 충돌로 wire adapter는 SOURCE-OF-TRUTH CONFLICT / BLOCKED였다. 후속 사용자 승인 [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)가 타입을 결정했고 위 파일 보관 구현이 뒤따랐다. 내부 export는 전체 ECS 문서나 실제 index 저장·조회 인수가 아니다.
- 승인된5parser·4공통 모델·Normalizer·실제 ECS writer/저장·재조회는 아직 미구현/미인수다. 현재 EVE stream은 alert만 반환한다. 오류 callback도 영속 DLQ가 아니다.
- legacy timestamp의 현재시각 fallback·누락 IP의0.0.0.0 기본값은 아직 남아 있다. native Snort의 연도 없는 timestamp에는 `seconds`와 분수초를 사용해야 하며 다음 정규화 수정 대상으로 삼는다.
- 해석용 finite float는 기존 동작이며 전체 숫자의 정확한 의미 보존을 증명하지 않는다. 원문 lexical bytes 보존과 구분한다.
- reader의 최초 길이 경계와 FD identity는 원자적 파일 snapshot·동시 in-place 변경 불가·상위 원천 attestation을 증명하지 않는다. 미반출 전체 원문·일반 workload 성능·PII 처리 완료도 주장하지 않는다.

### Changes

제품: `analyzer/evidence.py`, `analyzer/parsers/raw_json.py`, 기존 `models.py`·EVE/Snort parser. 새 전용 테스트와 문서·선별 증거를 추가했다. runtime 서비스·VM·네트워크·보안 제품 버전·정식 gate 원장·이전 봉인 증거는 변경하지 않았다.

### Git

Branch: main. 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d 유지. 새 stage/commit/push 없음. 이전 작업 변경을 보존한다.

### Gate

로컬 reader·원문 보존·기존 소비자 회귀: PASS. EVE/Manager 원문 동일성: 기존 FAIL. 당시 wire adapter와 실제 event.original 저장/재조회·전체SIEM/E2E/Release: BLOCKED. 후속 wire 결정·파일 보관 결과는 상단 실행 기록을 따르며 live 저장/재조회는 여전히 BLOCKED. 정식 원장9개 최소조건 PASS/5개 BLOCKED는 그대로다.

### Next Phase

native Snort/EVE source timestamp·필수 IP를 실제 원문에서 엄격하게 정규화하고 오류 진단·복구를 검증한다. wire는 승인 [ADR-015](../02-architecture/ADR-015-RAW-EVENT-REFERENCE.md)를 따르고, 위 후속 파일 보관·resolver 다음 실제 ECS 저장·재조회 경로의 인수가 남아 있다. 같은 실측 PCAP의 Snort HTTP 검증·GUI·조사/튜닝도 남아 있다. **IMPLEMENTATION IN PROGRESS**.
