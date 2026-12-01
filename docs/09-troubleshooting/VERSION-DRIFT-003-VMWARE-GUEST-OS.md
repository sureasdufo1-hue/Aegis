# VERSION-DRIFT-003 — 기존 VMware 게스트 OS 실측

Observed: 2026-11-24 09:59–10:00 KST  
Evidence: [EV-NET-006](../../evidence/EV-NET-006/metadata.md)

Baseline Version: Ubuntu Server 22.04.5 LTS / Kali 2026.2  
Detected Version: gateway/sensor/victim `/etc/os-release` = Ubuntu 24.04.4 LTS; attacker VERSION_ID = Kali 2026.2  
Current Official Stable: NOT VERIFIED — 이번 작업은 기존 설치 버전 조회이며 최신 버전 판단·업그레이드를 수행하지 않음  
Compatibility Impact: 기존 VMware Ubuntu는 설치 미디어 기준과 다르다. sensor Suricata `-V`는 8.0.6과 일치하나 Snort/libDAQ 및 전체 파이프라인 호환성은 NOT VERIFIED  
Security Impact: 배포판·패키지 출처/설정 차이를 구분해야 한다. OS 문자열만으로 패치 준수나 취약 여부를 판정하지 않음  
Decision: KEEP_BASELINE — 진단에 기존 VM을 사용하되 승인 OS 기준을 자동 변경하지 않음. 재설치·다운그레이드·업그레이드 없음  
ADR Required: YES — Ubuntu 24.04.4를 최종 배포 기준으로 채택하려면 OS 기준 변경을 명시해야 함. ADR-013은 하이퍼바이저 선택에 한정됨

sensor의 Suricata 서비스와 victim의 Wazuh Agent 4.14.7 서비스는 기존 active/running 상태를 조회했다. 이를 이번에 설치·구축한 것으로 기록하지 않으며 IDS/SIEM 통합 PASS로 사용하지 않는다. Snort/libDAQ는 이번 PATH·dpkg 조회에서 확인되지 않았고, 다른 경로의 설치 여부까지 단정하지 않는다.
