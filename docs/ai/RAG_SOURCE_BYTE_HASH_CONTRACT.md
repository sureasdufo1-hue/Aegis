# RAG 원본 문서 byte SHA 계약

기준일: 2026-11-25, Asia/Seoul. 범위는 로컬 `KnowledgeStore`의 원본 식별자 수정이다. 실제 모델·네트워크·지식 승인 정책을 추가하거나 변경하지 않는다.

`KnowledgeChunk.sha256`은 **색인 시 읽은 원본 문서 전체 bytes의 SHA-256**이다. 청크 내용·정규화 텍스트·인용 발췌문의 해시가 아니다. 같은 파일에서 나온 청크들은 같은 문서 해시를 가진다. UTF-8 BOM, CRLF/LF/CR, 마지막 줄바꿈·공백도 원본 해시에 포함한다. 파일 경로가 같다는 이유로 이후 파일의 불변성을 보증하지 않는다.

파일은 한 번 bytes로 읽어 해시를 계산한다. 별도의 UTF-8 디코딩과 universal-newline 정규화(`CRLF→LF`, `CR→LF`)는 기존 제목·섹션·검색용 텍스트 동작을 유지한다. 기존 BOM 처리, 청크의 `strip()`, 키워드 추출·정렬 점수는 유지한다. UTF-8 오류·읽기 오류는 기존처럼 해당 문서를 건너뛰며, 빈/공백 문서는 청크를 만들지 않는다. 이 조용한 skip을 전체 지식 수집 성공으로 표시하지 않는다.

회귀는 실제 기존8문서의 원본 SHA를 대조하고, 별도의 CRLF/LF/CR/혼합·UTF-8/BOM·빈 내용·오류 fixture를 사용한다. fixture는 **SYNTHETIC**, 저장소 파일 해시 관측과 pytest 실행은 로컬 관측이다. 어느 쪽도 실환경 AI의 품질·권한·승인이나 Lab gate의 PASS를 증명하지 않는다. 관련 변경 전 재현·결과는 [EV-REPO-010](../../evidence/EV-REPO-010/metadata.md)에서 구분한다.

현재 `KnowledgeCitation`은 제목·chunk ID·경로·관련도·짧은 takeaway만 제공한다. 문서 SHA, 원본 byte offset, 청크 digest는 전달하지 않는다. `KnowledgeRetriever`가 잘라낸 컨텍스트나 takeaway가 원본 bytes와 일치한다고 이 문서 해시로 추정하면 안 된다. 이번 수정은 retriever·citation schema·orchestrator를 변경하지 않는다.

## 후속 검토안 — 아직 구현하거나 승인하지 않음

[승인 LLD38–40](../03-design/08_LOW_LEVEL_DESIGN.md), [FR-RAG-003·SR-RAG-001/003/005](../01-requirements/04_REQUIREMENTS_SPECIFICATION_V2.md)과 현재 코드를 대조한 차이다.

| 항목 | 승인 설계와 현재 차이 | 다음 검토 단위 |
|---|---|---|
| 수집 승인 | LLD는 관리자 서명 검증·`approved_by`·`ingested_at`를 요구한다. 현재는 두 폴더의 `.md`를 자동 색인하며 검토 manifest가 없다. | 문서 ID·허용 canonical 경로·원본 SHA·검토 상태·검토자/시각·승인 근거를 가진 별도 manifest 후보를 작성한다. 서명/승인된 Git 기준선의 적용 방식과 소유자를 먼저 확정한다. 파일 발견·해시 일치를 승인으로 승격하지 않는다. |
| 검토 유효기간 | LLD39 메타데이터에는 지식의 만료 기간이 명시돼 있지 않다. HITL 승인 티켓 TTL은 지식 만료 정책이 아니다. | `reviewed_at`·`valid_until`과 누락/만료 거부 규칙의 정책 결정을 요청한다. 임의30/90일 값을 구현하지 않는다. |
| 권한 | LLD는 `classification_level`·`allowed_roles`·`tenant_id` 및 검색 전 ACL 필터를 요구한다. 현재 store/search/retriever에는 요청자의 역할·tenant 계약이 없다. | 수집·검색 양쪽의 역할/tenant 입력과 거부 경계를 별도 검토한다. 관련도 점수나 디렉터리 경로로 권한을 추정하지 않는다. |
| digest 인용 | 현재 SHA는 전체 문서 bytes이고 citation에는 digest 자체가 없다. LLD의 `sha256_hash` 이름만으로 청크 범위를 추정할 수 없다. | `document_sha256`과, 필요 시 원본 byte 범위·청크 알고리즘 버전·별도의 chunk/excerpt digest를 명시한 후보를 설계한다. 원본 파일 변경·잘라낸 인용·byte 범위 경계 시험과 schema/retriever/orchestrator의 호환성 검토가 먼저다. |

현재8문서를 소급 승인하거나 검토·유효기간·권한 PASS로 표시하지 않는다. 승인 manifest·재검토·ACL·인용 검증은 별도의 구현/시험 단계이며, 기본 승인·대응 정책은 유지한다.
