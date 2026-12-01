# EV-INTEL-060

Requirement: 웹·네트워크 대응 참고를 실제 조사 기록과 보고서에 연결하고 자료 부족을 미확인으로 보존한다.

Design: docs/03-design/APP_RECORD_INVESTIGATION_2026-12-01.md

Implementation Phase: 앱 작성 기록 참고·수동 조사 업무 연결

Timestamp: 2026-12-01 KST; 개별 관측 UTC는 JSON 참조

Component: 기존 loopback8878 표준 콘솔·WorkStore·19종 참고·보고서·고정 플레이북 다운로드

Expected: AI 채택을 만들지 않고 보존 자료에 한정한 답을 저장하고, 업무 수정/재시작 뒤 같은 근거와 이력을 유지한다.

Actual: 기존 SQL 관측의5항목을 UNKNOWN으로 명시 저장하고 다음 조사 행동과 연결했다. UI 개정2→3→4, journal80→82. 기존80행·원천 맥락·타임라인·AI 체크리스트·기존 검토25파일 유지. 보고서/플레이북 실제 다운로드와 재시작 뒤 동일 기록·보고서 SHA 확인.

Result: PASS — 실제 로컬 기록·보고서 흐름 범위. source UNAVAILABLE/NOT_VERIFIED·답변 UNKNOWN·SQL 실행/침해 미확인 유지. 실제 모델 품질·현재 수집·탐지 E2E를 인수한 결과가 아니다.

Tests: 기존 영향 범위256 PASS·1 SKIP; 최종170 PASS. 두 실행은 중복이 있어 합산하지 않는다. 합성/격리 소프트웨어 검사이며 모델 품질이나 공격 성공률 수치가 아니다.

Previous FAIL: 첫 UI HTTP403·변경0은 ui-attempt01-fail.json에 보존했다. 정확한 POST 경로 등록 후 같은 입력을 재시도했다. INTEL055/057/058/059 등 이전 모델 FAIL은 유지하며 이번 모델 호출0이다.

Evidence: actual-workflow-checks.json; restart-proof.json; ui-attempt01-fail.json; software-tests.txt; final-software-tests.txt; artifact-hashes.json. private 복구 사본·업무/보고서 원본·실행 로그는 runtime/record-investigation-2026-12-01/에 보존한다.

PCAP / Rule / Incident / ATT&CK: 새 공격·PCAP·룰 변경·침해 판정·ATT&CK 매핑 없음. 기존 SID는 보존 메타데이터의 참고 선택에만 사용.

Git Commit: 관련 소스와 함께 전달되는 로컬 커밋 이력 참조.
