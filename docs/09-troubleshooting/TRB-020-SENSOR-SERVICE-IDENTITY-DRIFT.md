# TRB-020 — 새 캡처 전 Sensor 서비스 identity 불일치

> **후속 정합화 (2026-11-25): Status PASS — 기록된4개 측정값의 current guard 범위만.** [실행 기록](../04-deployment/SENSOR_IDENTITY_RECONCILIATION_EXECUTION_2026-11-25.md)의 실제 process/source·journal/IPC 확인과 복구 사본·검토 후보를 거쳐 정확한4개 값만 정합화했다. 별도 G/S6checks true/fullguard PASS다. 요청자 미확인·새 capture/탐지·전체 SIEM/E2E/Release 미인수는 유지한다. 아래는 처음 BLOCKED였던 관측·중단 이력이다.

Date: 2026-11-25, Asia/Seoul  
Phase: 현재 원문·PCAP·문서 결합의 fresh capture readiness  
Initial Status: BLOCKED  
Evidence: [EV-HOST-022](../../evidence/EV-HOST-022/metadata.md)

Symptom: frozen controller guard가 `Network/service state drift`로 중단된다.

Environment: 승인 VMware·MGMT10.77.10.0/24·passive 무L3 monitor. Gateway/Sensor ONLINE generation13/finalized/unarmed. 정책 변경·서비스 재시작·새 트래픽은 이번 작업에서 수행하지 않았다.

Expected: 기록된 서비스와 현재 service identity를 포함한 network 값이 정확히 일치하고 fullguard가 PASS여야 한다.

Actual: Gateway는6checks true/guard PASS다. Sensor는 owned/other nft 의미·finalized/unarmed/mode의5checks는 true지만 recorded_network_equal=false다. Suricata MainPID25207→48708/start monotonic30304822135→56080935307, systemd-networkd MainPID825→39564/start monotonic13227266→55919616902의4개 scalar 차이가 있다. monitor ens38에는 L3가 없다.

Root Cause: guard가 거부한 직접 원인은 위4개 identity 차이다. 두 서비스의 재시작 원인·누가 어떤 source로 기동했는지는 **NOT VERIFIED**다. 이를 단순한 무해 변동이나 승인 유지보수라고 추정하지 않는다.

Resolution: 현재 guard를 무시하지 않았고 state.json·PID expected 값을 갱신하지 않았다. 원래 pinned readonly observer를 사용한 두 번째 선택 수집과 세 번째 정확한 필드 대조로 원인을 한정했다. 첫 전체 응답 수집의 BLOCKED는 그대로 보존한다.

Re-test: 원인 및 현재 binary/config/rule identity를 확인하기 전 새 캡처/HEAD/VALIDATION 전환은 BLOCKED다. 기록 정합화가 필요하면 직전 state hash·소유 lock·정확한4개 필드·복구 사본·전후 fullguard를 먼저 구체화한다. 재시작 원인을 확인했다고 가정하거나 기존 helper의 approved-reboot/maintenance 이유를 임의로 적용하지 않는다.

Affected Gate: fresh capture/source admission readiness. 역사 원장9 PASS/5 BLOCKED를 소급 변경하지 않는다. 보존된 실제 사건의 OFFLINE_REPLAY 결합과 현재 guard 인수는 별도다.
