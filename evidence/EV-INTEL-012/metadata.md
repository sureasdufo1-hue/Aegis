# EV-INTEL-012 — 컴퓨터 유즈 Debian 검색

Evidence ID: EV-INTEL-012  
Requirement: GUI로 현재 Debian 대상 탐색·현재 OpenSSL 관측 가능 여부 확인  
Design: [기존 원천/영향 계약](../../docs/03-design/HEARTBLEED_SOURCE_IMPACT_2026-11-27.md)  
Implementation Phase: Docker Desktop·VMware Windows UI 검색  
Test: [GUI 요약](gui-observations.json)·아래 화면  
Scenario: 실행/중지 포함 컨테이너 검색·Bookworm 이미지·기존 VM 요약  
Timestamp: 2026-11-28 KST; receipt UTC 참조  
Component: 기존 Docker/VMware GUI  
Expected: 동일 대상이 식별되는 경우에만 현재 loaded OpenSSL을 수집  
Actual: debian/brief 컨테이너 검색0·Bookworm 이미지2개 Unused·soc-victim Powered off. 원 asset 신원과 current loaded version/time은 미확인  
Result: BLOCKED — 현재 동일 대상의 신원 연결 부족  
PCAP / Rule: 새 수집/카빙·변경/배포 없음  
Incident: 기존 영향 NOT_VERIFIED·침해 NOT_EVALUATED 유지  
ATT&CK: 새 mapping 없음/NOT VERIFIED  
Git Commit: 신규 없음; main HEAD 3db8b8af434e824f664f72f4a31957a8afa9f00d

[중지 포함 컨테이너 brief 검색](docker-all-containers-brief.jpg) · [Unused Bookworm 이미지](docker-bookworm-images.jpg) · [실행 중인 기존 Wazuh](docker-running-wazuh.jpg).

GUI를 열 때 Docker 엔진의 자동 기동과 기존 컨테이너 시작 시각 변화가 관측됐다. 직접적인 컨테이너/VM Start·Stop·Restart·이미지 Run·Update·삭제 작업은0건이다. 검색 필터를 복구했으며 새 모델/패키지·네트워크 설정 변경은 없다. 이 관측을 Wazuh 연동/E2E PASS나 역사 대상 삭제의 증거로 확대하지 않는다. [실행 기록](../../docs/04-deployment/DEBIAN_COMPUTER_SEARCH_2026-11-28.md) · [보존](preservation-checks.json) · [artifact manifest](artifact-manifest.json).
