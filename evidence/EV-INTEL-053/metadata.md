# EV-INTEL-053

Requirement: ELK의 실제 탐지 좌표를 기존 상관 엔진·관측 묶음·원관측 조사 흐름에 연결하고 미검토 출처/침해 판정을 유지한다.

Design: [현재 ELK 관측 묶음 설계](../../docs/03-design/ELK_CURRENT_OBSERVATION_GROUPS_2026-12-01.md)

Implementation Phase: ELK receipt → 기존900초 엔진 → 수집 화면 → 기존 조사 등록 문맥

Test: pytest186 PASS / 기존 경고1건; Ruff; JS구문; 승인 Lab HEAD1건; Manager/ES 해시 대조; 실제 콘솔 API·CUA 화면.

Scenario: 제어된 UA+SQL 문자열 HEAD. 실제 트래픽, scanner/SQL 실행 증명 아님.

Timestamp: EVE `2026-11-30T21:37:06.743298000Z`; KST 실행일2026-12-01.

Component: Suricata8.0.6 / Wazuh4.14.7 / ELK8.19.20 / 기존 CorrelationEngine / 기본 콘솔.

Expected: 원관측9000011/r3+9010001/r4를 한 묶음으로 연결하되 UA를 다른 공격 단계로 세지 않음. 원천 NOT_VERIFIED/분석 UNKNOWN/침해 UNRESOLVED 유지.

Actual: 해당 두 경보 묶음1개·후보0개. 실제 화면의 선택13문서에서는 방향별2묶음·후보0·제외10. SQL 원관측의9자리 시각·SID/rev·해시를 기존 조사 등록 화면에서 확인. 등록 제출·AI 호출·조치0.

Result: PASS — 위 음성 경계·실제 전달/표시/접수 문맥 범위. 실제 다단계 공격 양성·업무 저장·AI·전체 E2E·릴리스 PASS 아님.

PCAP: 새 PCAP 수집 없음. PCAP/동일 트래픽 gate 신규 통과로 계산하지 않음.

Rule: 기존 SID9000011 rev3 / 9010001 rev4 유지, 규칙 변경 없음.

Incident: 새 사건 판정 없음. UNRESOLVED.

ATT&CK: 신규 매핑 없음.

Git Commit: 이 근거를 포함한 변경 commit 이력 참조. 실측 당시 파일 SHA는 artifacts.json 참조.

원9자리 시각 파서 실패와 접수 UI 거부를 보존했다. [실행·실패·종료·제한](../../docs/04-deployment/ELK_CURRENT_GROUPS_EXECUTION_2026-12-01.md) / [실측 요약](live-summary.json) / [보존 자료 해시](artifacts.json). 브라우저 요약은 CUA가 반환한 실제 visible text의 선택 필드를 전사한 것이며 스크린샷/전체DOM 파일로 표시하지 않는다.
