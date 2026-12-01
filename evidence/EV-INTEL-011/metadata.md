# EV-INTEL-011 — Debian 현재 신원·수집 경로 확인

Evidence ID: EV-INTEL-011  
Requirement: 동일 Debian 자산의 수집 경로·신원·현재 loaded OpenSSL 관측  
Design: [기존 원천 대조 계약](../../docs/03-design/HEARTBLEED_SOURCE_IMPACT_2026-11-27.md)  
Implementation Phase: 읽기 전용 원천 trace와 현재 로컬 런타임 탐색  
Test: [수집 경로](source-trace-summary.json), [현재 runtime](runtime-summary.json), [보존](preservation-checks.json)  
Scenario: 등록 DEBIAN-1ec96d5f/기존 inventory·로컬 Docker/WSL/VMware; guest 조회/새 스캔 없음  
Timestamp: 2026-11-27 KST; 원 inventory 관측은2026-11-22 UTC  
Component: 원 first_collection/import/evidence link·로컬 runtime inventory  
Expected: 동일 대상이 연결될 때만 현재 OpenSSL 객체/버전/시각 수집  
Actual: 보존 데이터 내부 결속과 객체 SHA는 확인. 장비 식별·정확한 수집 endpoint·현재 동일 대상은 NOT_VERIFIED; current loaded version/time null  
Result: BLOCKED — 현재 동일 대상의 실행 위치·신원 연결 필요  
PCAP: 새 수집/카빙 없음  
Rule: 변경/배포 없음  
Incident: 현재 영향 NOT_VERIFIED·침해 NOT_EVALUATED·원 판정/AI 검토 유지  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

과거 IP나 표시명만으로 현재 VM/컨테이너에 연결하지 않았다. 역사 대상 삭제/IP 재사용을 단정하지 않는다. 실행 중인 Wazuh/다른 VM의 OpenSSL을 대신 측정하지 않았다. 쿼리 원본·다른 로컬 프로젝트 이름·상세 trace는 보호된 runtime에만 두며 공개본에는 한정된 요약과 SHA를 보존한다. [실행 기록](../../docs/04-deployment/DEBIAN_CURRENT_IDENTITY_EXECUTION_2026-11-27.md) · [artifact manifest](artifact-manifest.json).
