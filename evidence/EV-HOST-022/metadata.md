# EV-HOST-022 — 새 캡처 전 현재 guard와 Sensor identity 차이

Evidence ID: EV-HOST-022  
Requirement: 새 Lab traffic 전에 최신 보호 조건·무L3 센서·현재 runtime 확인  
Design: ADR-013/014, 기존 frozen mode guard, [TRB-020](../../docs/09-troubleshooting/TRB-020-SENSOR-SERVICE-IDENTITY-DRIFT.md)  
Implementation Phase: fresh source/capture readiness  
Test: 기존 pinned SSH key·sudo 읽기 전용 관측, 원 controller helper의 guard와 정확한 필드 대조  
Scenario: 현재 Gateway/Sensor·서비스·정책·기록 일치 확인  
Timestamp: 2026-11-25, 정확한 관측 시각은 [verification.json](verification.json)  
Component: Gateway/Sensor frozen controller 및 현재 service identity  
Expected: fullguard PASS, finalized/unarmed, 기록/현재 일치 후 새 capture  
Actual: Gateway6checks true/PASS, Sensor5checks true·recorded_network_equal=false/guard BLOCKED, 두 서비스4scalar 차이  
Result: **BLOCKED — FRESH CAPTURE READINESS**  
PCAP: 새 capture 없음  
Rule: 새 시험 traffic/탐지·규칙 변경 없음  
Incident: 새 사건/침해/판정 없음  
ATT&CK: 새 mapping 없음  
Git Commit: 기존 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`; 새 stage/commit/push 없음

직접 차이는 Suricata PID25207→48708/start monotonic30304822135→56080935307와 systemd-networkd PID825→39564/start13227266→55919616902다. 재시작 원인과 실행 파일/설정 lineage는 NOT VERIFIED다. Sensor monitor ens38 무L3와 ONLINE generation13/finalized/unarmed는 실제 관측값이다. actual service가 active라는 이유로 guard를 우회하거나 recorded state를 rebase하지 않았다.

최초 venv SSH import 실패는 인증 전의 로컬 의존성 문제다. 기존 system Python을 사용했고 패키지는 설치하지 않았다. 첫 전체 guard 수집의 미완결 BLOCKED를 보존한 뒤 선택 응답과 필드 비교로 실제 값들을 확인했다. 수집 transport의 PASS를 환경 guard PASS로 확대하지 않는다. SSH/sudo audit 기록과 읽기 atime 가능성은 설정/방화벽/서비스 변경0과 구분한다.

새 capture·HEAD·모드 전환·서비스 재시작·state 갱신은 하지 않았다. 다음은 두 서비스의 기동 경위·현재 binary/config identity의 독립 확인이다. 역사 gate 원장9 PASS/5 BLOCKED를 소급 수정하지 않으며 전체 SIEM/E2E/Release도 BLOCKED다. [manifest](artifact-manifest.json)는 선택한 공개 metadata만 결속한다.
