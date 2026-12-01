# EV-INTEL-016

Evidence ID: EV-INTEL-016

Requirement: 관제 대시보드의 실제 로그 연결과 rsyslog/ELK 연결 방법 보고

Design: [승인 VMware ADR013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [수집 연결 계획](../../docs/04-deployment/LOG_COLLECTION_AND_ELK_PLAN_2026-11-28.md), 기존 read/승인 경보·판정 분리 계약

Implementation Phase: Phase20 관제 콘솔의 수집 운영 화면 확장

Test: 영향91검사·접근성 후속11검사·실제 Docker/API/browser 제한 읽기와 채널 표시

Scenario: LOCAL_WAZUH_COLLECTION_LOGS_ONLY. 공격 재생·새 침해 시나리오 아님.

Timestamp: API2026-11-28T09:03:00.193954Z, browser18:07:01 KST. 원천 과거/naive 시각과 분리.

Component: 고정 Manager 운영/경보 metadata, 컨테이너/Agent 상태, 기존 관제 콘솔

Expected: 실제 읽힌 자료만 제한 표시하며 실패/미확인·과거·운영 로그를 현재 승인 경보/PASS와 구분

Actual:25행(과거 경보5·시간대 미확인 운영20), 컴포넌트3Running4.14.7, Agent000로컬/001·002Disconnected. 실제 채널 필터 전체25/운영20/경보5. VM0개 관측. [선별 결과](summary.json)·[실행 기록](../../docs/04-deployment/COLLECTION_LOGS_EXECUTION_2026-11-28.md).

Result: **PASS — 고정 로컬 읽기·화면만**. 게스트 현재 로그 수집/SIEM전체/침해 판정은 NOT VERIFIED/BLOCKED를 유지한다.

PCAP: 새 capture/replay/carving0

Rule: 규칙 변경·배포·튜닝0

Incident: 기존 판정 유지. 로그 행을 새 사건으로 승격하지 않음.

ATT&CK: 새 매핑 없음

Git Commit: main / 기존 HEAD3db8b8af434e824f664f72f4a31957a8afa9f00d / 이번 commit 없음

private 원문 응답·복구 사본·최초 실패를 runtime에 보존하며 공개 증거에는 집계/해시만 둔다. 승인 모델/버전·VMware구조·기존 사건/AI/업무·EV015·정식 원장9/5는 유지한다.
