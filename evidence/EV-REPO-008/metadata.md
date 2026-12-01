# EV-REPO-008 — AI 입력의 합성·실측·미상 출처 보존

Evidence ID: EV-REPO-008
Requirement: AGENTS.md9·17·18·28; 기존 출처 계약의 SYNTHETIC/RUNTIME/UNKNOWN 구분.
Design: native Python/Pydantic orchestrator와 기본 Mock provider 유지.
Implementation Phase: 최소 AI 안전경계의 로컬 계약 회귀. live AI 연동 인수 아님.
Test: 변경 전 fake provider 재현3실패; 변경 후 신규8·기존19, 합계27통과.
Scenario: 모든 입력은 합성 fixture. RUNTIME 표기를 시험하는 입력도 실측 자료가 아님.
Timestamp: 실제 실행 시각·명령은 test-results와 원본 JUnit에 보존. 발행 2026-11-24T15:32:57.190476+00:00.
Component: SecurityEvidence, AIOrchestrator의 provider 입력 경계.
Expected: 기존 alert 출처를 그대로 전달하고 누락은 UNKNOWN; trust/path/SHA는 출처를 승격하지 않음.
Actual: 이전 provider prompt3종에서 출처가 사라지는 결함을 재현했고, 같은3종·UNKNOWN 기본·parser 합성 우선 분류·기본 Mock 유지·기존 사건 혼합 거절을 검증.
Result: PASS — 로컬 소스 계약과 합성 입력 회귀 한정.
PCAP / Rule / Incident / ATT&CK: 해당 없음; 네트워크 탐지 성능이나 실제 사건 판정 시험 아님.
Git Commit: 새 commit 없음. 원본·변경 파일 전체 SHA로 식별.

## Phase Result

Phase: AI evidence origin 보존 수정 및 로컬 합성 회귀
Status: PASS

### Completed

- [계약](../../docs/ai/EVIDENCE_PROVENANCE_CONTRACT.md)에 따라 기존 DataProvenance를 SecurityEvidence에 UNKNOWN 기본으로 추가하고, alert 값을 그대로 복사해 brief prompt에 Origin을 표시했다.
- trust_level과 원래 이벤트 시각, 기본 Mock·Core·도구/승인/정책 경계를 유지했다. RUNTIME 선언은 검증된 runtime gate의 증거가 아니다.

### Runtime Values

실제 관측값은 로컬 pytest 실행 결과다. 실제 모델·SIEM·서비스·방화벽·트래픽은 호출하거나 변경하지 않았다. SYNTHETIC 입력과 실제 test 실행 기록을 구분한다.

### Tests

[변경 전3실패](before-reproduction.xml), [신규8통과](after-narrow.xml), [기존19통과](after-dependent.xml), [실행 요약](test-results.json).
기존 test_ai_orchestrator의 ApprovalRepository는 저장 경로만 pytest 임시 폴더로 격리했다. 원래 승인 저장소의 전후 bytes가 같음을 확인했으며 기본 경로에 새 저장소를 만들지 않았다. 별도의 파일 syscall 추적을 수행했다는 주장은 하지 않는다.

### Evidence

[Task-only diff](task-only.patch), [출처·원본 인덱스](source-index.json), [전체 artifact hash](artifact-manifest.json).
변경 전8파일의 private preimage와 SHA를 보존했다. 기존 models.py dirty40행은 편집하지 않았고 전후 SHA가 같다. 다른 dirty 파일은 이 diff에 포함하지 않았다.

### Issues

실제 provider 안전성·통합·성능과 전체 프로젝트 gate는 BLOCKED다. SIEM HTTPS/인증·정확한 원본 시각/문서 ID, TI 전송 인가/자료 출처, RAG 검토·기한·원본 byte SHA는 이 패치에서 수정하지 않았다.
이 발행은 기존 Wazuh credential8개와 인코딩 변형·private-key/JWT 패턴을 메모리에서 검사한다. Lab credential 한 값의 정확 대조는 부모의 최종9값 검토에 별도로 남긴다. 값은 출력하지 않는다.

### Changes

코드2파일·새 회귀1파일·좁은 계약 문서1개만 변경했다. 버전·아키텍처·네트워크·정책 변경, stage/commit/push 없음.

### Git

Branch: 기존 작업 환경 유지. Commit: 새 commit 없음. 기준 HEAD: 3db8b8af434e824f664f72f4a31957a8afa9f00d.

### Gate

Gate: 로컬 AI evidence origin 계약 회귀.
Result: PASS. live AI 및 GATE-E2E-01·Final Release: BLOCKED.

### Next Phase

부모의 독립 diff·9값 비밀정보 검토 후 남은 SIEM transport/정확한 이벤트 정규화와 RAG/TI 계약을 별도 단위로 수정한다.
