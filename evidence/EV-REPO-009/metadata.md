# EV-REPO-009 — SIEM 도구의 전송·원본 정규화 경계 수정

Evidence ID: EV-REPO-009
Requirement: AGENTS.md9·14·16–18·28; 정확한 원본·실측/합성 구분·비밀정보 보존.
Design: native Python·기존Wazuh4.14.7 localhost9200/단일노드 유지. 모델·서비스·계정/권한 변경 없음.
Implementation Phase: 최소 AI 안전경계의 소스 계약·오프라인 회귀. 실제 AI/SIEM 연동 인수 아님.
Test: 기존2실패 재현, review 중 projection1실패 보존, 수정 후 전용96+직접소비자18=114통과.
Scenario: 전용 응답은 SYNTHETIC_CONSTRUCTED, 나머지도 합성 단위 입력. 실제 public Manager 문서와 identity를 조합했으며 실제 full HTTP 응답이라고 주장하지 않음.
Timestamp: 각 실제 pytest 실행 시각/명령은 원본 결과와 JUnit에 보존. 발행 2026-11-24T16:17:58.592255+00:00.
Component: SiemQueryTool 및 전용 tests/계약 문서.
Expected: HTTPS/명시CA·leaf 검증 후 메모리 인증, 한정 search/window/limit, 원래시각/문서/SID/5tuple/MITRE와 출처 보존, 오류·결손 실패.
Actual: 위 경계를 fake HTTPS/합성 응답으로 검증. default 등록·기본 Mock 경로와 기존 source/approval bytes 유지.
Result: PASS — 이 소스 계약과 로컬 회귀 범위만.
PCAP / Rule / Incident / ATT&CK: 이 작업이 실제 패킷·탐지·사건 판정을 수행하지 않음. fixture의 T1046/진단 필드 부재는 정규화 시험 입력임.
Git Commit: 새 commit 없음. 전체 source SHA와 preimage/task diff로 식별.

## Phase Result

Phase: SIEM 조사 도구 보안·정규화 계약 수정
Status: PASS — 로컬 소스/합성 회귀만.

### Completed

- 정확한 local HTTPS search만 허용하고 지정 public CA·hostname·leaf 확인 뒤 Authorization을 보낸다. 자격증명은 constructor 메모리 설정이며 tool 인자/로그/오류에 넣지 않는다. redirect/proxy/자동 재연결/local fallback을 사용하지 않는다.
- 응답512KiB/event64KiB·전체I/O5초·query2초·Manager시간창24h·limit1–25를 적용했다. 실패에서는 evidence 전체를 버리고 소유 response/socket을 닫는다.
- 원본 full_log와 전체 decoded data를 key/값/정확한 Decimal로 대조한다. 원래EVE/Manager/query시각과 전체 index/docID를 분리 보존하고, 실제SID/rev/proto/5tuple/전체rule.mitre를 사용한다. 누락을 추정값으로 채우지 않는다.
- origin 기본은UNKNOWN이며 rawEVE나 TLS만으로RUNTIME을 추론하지 않는다. 독립 per-document collector 선언만 사용하되 합성 marker가 우선한다. 실제 projection에 marker가 생략되는 결함도 재현·수정했다.

### Runtime Values

실제 관측은 로컬 pytest 실행과 파일 hash다. **실제 Indexer query·모델·네트워크·서비스·계정/권한 변경은0**이다. CA/IP/leaf·server role의 live 검증을 이 자료로 대신하지 않는다.

### Tests

[기존2실패](before-reproduction.xml), [projection1실패](review-projection-before.xml), [최종96통과](after-final-boundaries.xml), [기존18통과](after-dependent.xml), [실행 요약](test-results.json).
개발 중 먼저 수행한2·84통과는 private 원문으로 보존하되 최종114개에 중복 합산하지 않았다. projection 실패 시점의 중간 source 전체 SHA는 별도로 보존하지 않았으므로 초기 preimage 또는 최종 source와 같은 것으로 가장하지 않는다.
기존 orchestrator 시험의 default ApprovalRepository 경로만 pytest tmp로 격리했고 원래 저장소 전후 bytes/SHA가 같다. 실제 default 저장소를 생성/변경하지 않았다. syscall 추적을 했다는 주장은 하지 않는다.

### Evidence

[Task-only diff](task-only.patch), [source/preimage/시험 원본](source-index.json), [계약](../../docs/ai/SIEM_QUERY_TOOL_CONTRACT.md), [manifest](artifact-manifest.json).
기존 source7개의 private 사본/SHA를 보존했다. frozen orchestrator/evidence/models와 기존 test_ai_tools는 전후 전체 bytes가 같다. 기존 다른 dirty 변경은 이 task diff에 포함하지 않았다.

### Issues

최소 search-only 계정의 실제 역할·필드 권한, 최신 CA/leaf와 liveTLS/auth, 실제 전체 응답/negative/query 동작은 **NOT VERIFIED**다. 기존 privileged 계정을 기본으로 연결하지 않았다. live tool·AI runtime·전체 gate는 BLOCKED다.
provider DLP/간접주입·RAG 승인/기한·TI 인가는 별도다. credential8값과 인코딩변형/private-key/JWT는 메모리로 검사했으며 Lab credential 한 값은 부모 최종9값 대조에 남긴다. 값은 출력하지 않는다.

### Changes

siem_tool.py와 새 전용 tests/계약, 기존 AI 도구 문서의 관련2줄만 변경했다. 실제 credentials 원본·orchestrator·모델·서비스·네트워크·정책은 변경하지 않았다.

### Git

Branch: 기존 작업 환경 유지. Commit/SHA: 새 commit 없음; 파일 전체 SHA로 식별. stage/commit/push 없음.

### Gate

Gate: 로컬 SIEM 도구 source contract.
Result: PASS. live SIEM tool/AI 및 GATE-SIEM-01·E2E·Final Release는 이 자료로 승격하지 않는다.

### Next Phase

부모의 source/secret 검토 후 별도 승인된 read-only account/role·완전한 response mapping·liveTLS와 같은 원본 결과 검증을 준비한다. 이 발행은 실제 query를 시작하지 않는다.
