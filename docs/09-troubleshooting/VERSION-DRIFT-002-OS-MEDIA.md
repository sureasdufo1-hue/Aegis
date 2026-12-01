# VERSION-DRIFT-002 — Ubuntu 설치 미디어 파일명·내용 불일치

Baseline Version: Ubuntu Server 22.04.5 LTS / Kali 2026.2 installer  
Detected Version: 기존 Ubuntu 파일명 22.04.5, 내부 라벨 24.04.4; 실제 설치 버전 NOT VERIFIED. Kali는 공식 2026.2 installer SHA-256 일치  
Current Official Stable: NOT VERIFIED — 최신 버전 조사/업그레이드는 이번 범위가 아님  
Compatibility Impact: 파일명만 검사하면 승인되지 않은 OS 미디어를 새 VM에 연결할 수 있음. 기존 Hyper-V guest 설치/부팅/패키지 호환성 NOT VERIFIED  
Security Impact: 버전 핀과 재현성 위반 가능. 기존 Ubuntu 출처·정품 여부·서명은 NOT VERIFIED이며 악성이라고 판정하지 않음  
Decision: KEEP_BASELINE — 공식 22.04.5 ISO를 별도 I: 경로에 새로 확보하고 전체 SHA-256 대조 PASS  
ADR Required: NO — 승인 버전 유지. 24.04로 기준선을 바꾸는 경우에는 별도 승인 필요

실측·공식 출처·해시는 [EV-HOST-013](../../evidence/EV-HOST-013/metadata.md)에 기록했다. 기존 C: ISO를 보존했고 설치·VM DVD 변경·OS 업그레이드는 수행하지 않았다. checksum 일치와 서명 검증은 구분하며 서명 검증은 NOT VERIFIED다.

배포 방어는 선택된 신규 VM용 존재 ISO를 생성 작업 전에 SHA-256으로 검사하는 범위다. 기존 VM과 DVD를 변경하거나 누락 ISO를 설치 완료로 판정하지 않는다. 상세 소스 검증은 후속 EV-REPO 기록을 따른다.
