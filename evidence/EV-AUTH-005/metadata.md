# EV-AUTH-005

Requirement: canonical SSH 수집에서 반복 인증 상관을 실제 조사로 연결하고 로그 빈도·요청 횟수·침해를 구분한다.

Design / Phase: [실행·범위](../../docs/04-deployment/AUTH_CANONICAL_CORRELATION_EXECUTION_2026-12-01.md). VMware·모델·고정 버전 유지.

Timestamp: UTC2026-11-30T16:11:36.365958+00:00~16:12:00.708311+00:00, 후속 조회별 시각은 private receipt.

Expected: 정상1·단일 실패1·비존재 사용자 실패8 고정 묶음의 실제 결과와 원천/Manager/Indexer 연결. 중복 제거 뒤에도 여러 원천 메시지를 실제 요청 수로 오인하지 않는다.

Actual: password10·auth_none0·재시도0·정상1허용/실패9거부. auth.log18/journal0, 고유 full_log18·각 원천 동일 행1.5715/5760 각1·5710 15·5712 1. Indexer 요청 projection18 일치. 실제 UI 신규5712→업무 개정2 WAITING→인텔리전스·보고서10353 bytes. AI 입력 준비에 새 경계 포함, 모델 생성0.

Result: **PASS — 위 고정 묶음의 관측·연결·표현 개선·144개 영향 검사만**. 요청 기반 threshold·전체 튜닝·Core/E2E·ELK 새 전달·릴리스는 미인수.

Tests: 144 PASS/0 FAIL/0 SKIP/1 deprecation warning, Ruff. 합성 시험과 실제 입력은 별도다.

Component: Victim auth.log/Agent002·Manager/Indexer4.14.7·console8878. 규칙 SHA 불변.

Rule / Incident: 5712/10, Manager1796055108.271782. Work0f4a0574-d2e1-4e45-aefd-a2b9cdf0e93b/revision2, 원천 NOT_VERIFIED·UNRESOLVED·LOCAL_SELF_REPORTED·조치/승인0.

PCAP / ATT&CK: 이번 패킷 수집·새 확정 매핑 없음. vendor 분류를 침해 판정으로 채택하지 않는다.

Evidence: [summary.json](summary.json), [artifact-manifest.json](artifact-manifest.json). 원문·계정·보호된 업무 journal·보고서는 로컬 private 보존.

Issues: 로컬 quoting/import 실패·미조회 Agent ip의 최초 비교 FAIL·이전 FAIL 보존. 요청된18문서 metadata만 같은 응답으로 정합화하며 실패를 삭제하지 않았다. 전체 무손실·임계값·침해·ELK는 미확인.

Changes: 수집 limitations·인텔리전스·AI 입력 문구와 기존 회귀 검사만 보완. 소유 콘솔 재시작 외 VM·서비스·규칙·방화벽 변경 없음.

Git: main / 기반4bd09a0, 추가 커밋 이력 참조. Gate: 제한 PASS10/BLOCKED4 불변. IMPLEMENTATION IN PROGRESS.
