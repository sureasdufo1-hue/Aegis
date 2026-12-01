# AI 조사 입력의 출처 보존

작성일: 2026-11-25, Asia/Seoul. 이 계약은 [기존 출처 계약](../05-testing/EVIDENCE_VALIDATION_CONTRACT.md)을 AI 증거 객체와 provider 입력까지 유지한다. native Python orchestrator, 기본 Mock provider, 읽기 전용 도구와 사람 승인 경계는 유지한다.

`SecurityEvidence.data_provenance`는 기존 `DataProvenance`의 `SYNTHETIC / RUNTIME / UNKNOWN`을 사용한다. 누락값은 `UNKNOWN`이다. Orchestrator는 `NormalizedAlert.data_provenance`를 그대로 전달하며, `to_brief_prompt()`는 각 증거에 `Origin: ...`를 표시한다. 원본 이벤트 시각도 그대로 전달한다.

`trust_level`은 이 출처와 별개다. `NORMALIZED`는 정규화 상태이며 `VERIFIED` 또는 SHA가 있다는 이유로 출처를 `RUNTIME`으로 바꾸지 않는다. `RUNTIME` 역시 수집 출처의 선언으로서 runtime gate나 실제 모델 평가의 통과 증거가 아니다. 파일 경로·엔진 이름·이벤트 모양으로 출처를 추정하지 않는다.

기존 parser가 합성 마커를 발견하면 명시된 `RUNTIME`보다 `SYNTHETIC`을 우선하는 규칙을 유지한다. 그 결과가 provider 입력에서 사라지지 않아야 한다. 이 수정은 임의 호출자의 거짓 선언을 독립 인증하거나 provider가 내리는 모든 판단을 보증하지 않는다.

검증은 외부 도구·지식 검색·승인 쓰기를 대신하는 격리된 test doubles와 capturing provider로 수행한다. `RUNTIME` 값이 들어간 회귀 fixture도 **합성 시험 입력**이다. 실제 모델·SIEM·서비스·방화벽을 호출하거나 변경하지 않는다. 실행 결과와 변경 전 재현은 [EV-REPO-008](../../evidence/EV-REPO-008/metadata.md)에 기록한다.

SIEM HTTPS/CA·인증·정확한 원본 시각/문서 ID, TI 자료의 출처·외부 전송 인가, RAG 승인·유효기간·원본 byte SHA 문제는 별도 후속 작업이다. 이 수정으로 live AI 연동이나 전체 프로젝트 gate를 인수하지 않는다.
