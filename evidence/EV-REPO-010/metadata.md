# EV-REPO-010 — RAG 원본 문서 bytes SHA 수정

Evidence ID: EV-REPO-010  
Requirement: AGENTS.md9·17·18·28; 원본 무결성과 출처/승인 구분  
Design: [RAG byte SHA 계약](../../docs/ai/RAG_SOURCE_BYTE_HASH_CONTRACT.md), 승인 LLD38–40의 무결성·메타데이터와 현재 구현의 범위를 구분  
Implementation Phase: 최소 AI 안전경계의 로컬 원본 식별자 수정. live AI/RAG 인수 아님  
Test: 변경 전17건 중8실패9통과; 변경 후 신규17+기존 직접 소비자9=26통과  
Scenario: 신규16개 합성 byte/오류 fixture와1개 실제 저장소8문서 해시 관측. 기존9개는 실제 모델 없이 RAG/adaptive·Mock 경로 검증  
Timestamp: 실제 JUnit의 KST timestamp와 각 private 실행 명령을 test-results/source-index로 연결. 발행 UTC 2026-11-24T16:07:44.796281+00:00  
Component: KnowledgeStore / KnowledgeChunk.sha256. retriever·orchestrator·기본 승인 정책은 수정하지 않음  
Expected: 문서 전체 원본 bytes SHA가 정확하고 기존 normalized text·검색 동작과 원문 파일 contents는 동일  
Actual: PLAYBOOKS.md의 CRLF1개로 인한 old2a837077…/raw86f8c9cc… 불일치를 재현하고 수정. 현재8/8문서 SHA·36chunks의 내용/ID/제목/키워드·검색 순위/점수 보존  
Result: **PASS — 로컬 byte SHA·명시한 시험·파일 보존 검토 범위**  
PCAP / Rule / Incident / ATT&CK: 해당 없음. 네트워크 탐지·실제 사건·AI 품질 시험 아님  
Git Commit: main 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d; 새 stage/commit/push 없음

## Phase Result

Phase: 원본 문서 byte SHA 결함의 좁은 소스 수정과 회귀

Status: PASS — 위 범위. live RAG·전역 gate는 BLOCKED.

### Completed

한 번 읽은 bytes로 전체 문서 SHA를 계산한다. UTF-8 디코딩과 CRLF/CR→LF는 기존 제목·섹션·검색 텍스트의 동작에만 적용한다. sha256 필드가 전체 문서 digest이며 청크 digest가 아님을 설명했다. BOM·혼합 개행·빈 내용·invalid UTF-8·읽기 오류·없는 폴더도 검증했다.

### Runtime Values

관측 대상은 현재 저장소8개 Markdown과 로컬 pytest 실행이다. 실제 모델·VM·SIEM·네트워크를 호출하지 않았다. 실제 파일을 읽었다는 사실은 지식 승인·신뢰·만료·권한 인수를 뜻하지 않는다.

### Tests

[변경 전 실제 JUnit](before-regression.xml)의8실패와9통과를 보존했다. [신규17통과](after-regression.xml), [기존9통과](direct-consumers.xml), [실행 요약](test-results.json), [변경 전8문서 관측](before-byte-observation.json), [수정 후 원본 SHA/검색 보존](byte-inventory.json)을 대조한다. 변경 전 terminal 전체 stdout은 별도 파일로 보존하지 않았으며 이를 새로 재구성하지 않았다.

기존 Mock orchestrator consumer만 approval 저장 경로를 pytest tmp로 격리했다. 원래 승인 저장소의 전후 bytes가 같고 기본 repository/policy 코드는 그대로다. 네트워크 시도는 fixture에서 거부하고 기록 시 실패시키며, 별도 파일/네트워크 syscall 추적을 했다는 주장은 하지 않는다.

### Evidence

[task-only diff](task-only.patch), [source-index.json](source-index.json), [artifact-manifest.json](artifact-manifest.json). 대상 소스 preimage SHA4f989c6074874a644fb80541da2886e044b21baf764a6c5022fa4ec78563029b를 보존했다. 보호한 관련 코드/기존 테스트9개와 실제8개 지식 파일의 bytes는 변경하지 않았다.

### Issues

현재 field는 색인 때의 **전체 원본 문서 bytes SHA**다. 정규화한 청크·잘라낸 context·200자 takeaway의 byte 범위를 검증하지 않는다. 현재 KnowledgeCitation에는 digest/byte offset 자체가 없다. 파일을 나중에 바꾸는 경우의 재검증·수집 승인·만료·ACL·감사/citation 정책은 별도 미구현이다.

승인 LLD의 approved_by/분류/역할/tenant/서명 검증과 현재 자동 `.md` 색인의 차이, LLD에 없는 지식 만료기간의 별도 정책 결정, document/chunk/excerpt digest 구분안을 계약 문서에 제안으로만 기록했다. 기존8문서를 소급 승인하지 않았다. 전체 RAG/LLM 성능·보안·통합을 이 수정으로 인수하지 않는다.

### Changes

knowledge_store.py 한 파일과 새 전용 test·짧은 계약 문서만 변경했다. 원문·retriever·orchestrator·기본 승인 정책·버전·아키텍처는 유지했다.

### Git

Branch: main. Commit: NOT CREATED. 기존 사용자/다른 작업의 dirty 변경을 보존했다.

### Gate

Result: PASS — 원본 byte SHA와 명시한 로컬 시험. live RAG·GATE-E2E-01·Final Release: BLOCKED.

### Next Phase

승인/유효기간/권한·digest citation을 각각 검토한 뒤 별도 인수한다. 이번 SHA 일치를 승인 증거로 사용하지 않는다.
