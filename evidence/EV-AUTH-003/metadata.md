# EV-AUTH-003

Requirement: 정상·단일 실패·반복 실패 상관의 분류와 기존 SOC 조사 연결.

Design: [인증 상관 접수](../../docs/03-design/AUTH_CORRELATION_INTAKE_2026-12-01.md). 승인 VMware·모델·고정 버전 유지.

Phase: 반복 실패 상관의 수집·UI·인텔리전스·AI 입력 준비·보고서.

Timestamp: 2026-12-01 KST. 실제 실행 UTC `2026-11-30T15:20:27.719033+00:00`~`15:20:54.272951+00:00`; 후속 관측별 시각은 summary와 private 원본.

Expected: 실제 요청 수·수집 사본·Wazuh 분류·침해·운영 승인을 분리하고 동일 경보를 원천/Manager/Indexer와 조사에 연결.

Actual: 영향195 PASS·native 합성5712 PASS/기대5720 FAIL 보존·동일 출력의5763 정합화. 실제 정상1·유효계정 실패1·비존재 사용자 실패8회, 각 password호출1·재시도0. 정상5715·단일5760·반복5712 대표 경보3건의 원천 행/Indexer 동일 ID 대조.5712 UI접수·인텔리전스·보고서10293 bytes. 원천NOT_VERIFIED·UNRESOLVED 유지.

Result: **PASS — 구현·합성195·실제 세 분류의 원천/Manager/Indexer·반복 상관 UI/보고서만**. 전체 TC-CORE-002·튜닝·SIEM/E2E·릴리스 인수 아님.

Tests: 최종 tests05.xml/log의195·0 FAIL·0 SKIP·1 warning. Ruff·Node 구문 통과. 중간 실행을 합산하지 않음. Manager logtest는 별도 합성12행×2이며 실제 SSH·Agent 시험으로 세지 않음.

Component: Victim sshd/auth.log·Agent002·Manager4.14.7·Indexer·기존 console8878.

Rule: 정상5715/3·단일5760/5·실제 반복5712/10. 5720은5716 분기, 5763은5760 분기. 실제5720/5763 양성 미검증.

Incident: 업무 `a2a9333c-065d-4281-b041-d09a4fd135e5`, revision2 WAITING. 이전59 records 동일 prefix·이번2개 추가61 records. 조치0·승인0·모델 생성0.

PCAP: 이번 수집 없음. 패킷 가시성·IDS 경로의 새 PASS 없음.

ATT&CK: vendor native metadata는 실제 침해 판정·자동 mapping으로 채택하지 않음.

Evidence: [summary.json](summary.json), [artifact-manifest.json](artifact-manifest.json), [실행 기록](../../docs/04-deployment/AUTH_CORRELATION_EXECUTION_2026-12-01.md). 원문·계정·자격 증명은 공개하지 않음.

Issues: 실제 요청10회와36개 경보/18개 정규화 메시지는 별도. 두 수집 경로가 상관에 기여할 수 있어 실제 요청 임계값 미입증. 시계 동기화·정밀 지연·로그 누락0·ELK/Kibana·모델 생성·전체 Core 인수는 미검증. 이전5720 기대 FAIL과 실행기 상대 경로 오류 보존.

Gate: runtime-gates.json 불변, 제한 PASS10 / BLOCKED4. IMPLEMENTATION IN PROGRESS.

Git: main / 이 파일의 추가 커밋 이력 참조. 기반 `a2ded27`. source 전체 SHA는 실제 작업 트리 바이트 기준이며 깨끗한 commit 상태라는 주장이 아님.
