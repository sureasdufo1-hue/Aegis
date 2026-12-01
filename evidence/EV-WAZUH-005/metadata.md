# EV-WAZUH-005 — Agent CA 적용과 실제 신뢰·자동 시작 재검증

Evidence ID: EV-WAZUH-005
Requirement: AGENTS.md 14·16·17·18; 기존 Agent 식별자와 key 보존, 실측 근거와 판정 범위.
Design: 승인 ADR-013·ADR-014, Wazuh4.14.7 단일 노드와 기존 LabCA. 주소·zone·방화벽·버전 변경 없음.
Implementation Phase: 운영 검증2, Sensor 자동 시작에 한정한 운영 검증3 후속.
Test: [정확한 적용](agent-ca-applies.json), [실제 guest TLS](guest-tls-tests.json), [native loaded config](effective-agent-config.json), [자동 시작](sensor-autostart.json), [독립 native trust](native-trust-fixture.json).
Scenario: Sensor001·Victim002의 승인 Manager1515 CA 설정; 실환경 handshake에는 등록 application bytes0. 독립 loopback fixture만 고정 합성 요청42B를 사용한다.
Timestamp: 각 API 관측의 UTC는 해당 JSON에 보존. 개별 TLS timestamp는 원 수집기가 기록하지 않았으므로 만들지 않는다. Publication 2026-11-24T14:54:13.493543+00:00.
Component: 기존 Sensor001·Victim002와 canonical Manager. 이 발행은 runtime을 변경하지 않는다.
Expected: 정확한 공개 CA·설정 적용, 기존 key 유지, 실제 CA/IP와 음성 TLS, native 설정과 별도 native trust, Sensor 정상 reboot 후 자동 시작.
Actual: 두 Agent 적용·각각 한 번의 완료된 restart, 실제 guest3종 TLS·선택 native CA 경로, 별도 native3종 trust, Sensor enable와 새 boot의 live daemon/CA 보존을 확인.
Result: PASS — 아래에 명시한 CA·Agent 설정과 Sensor 자동 시작 범위.
PCAP: 이 증거는 packet visibility·IDS·EVE를 인수하지 않음. 별도 fresh-case 증거 필요.
Rule: 변경 없음.
Incident: 허가된 설정 검증; 침해 주장 없음.
ATT&CK: 해당 없음.
Git Commit: 이 작업의 commit을 만들거나 주장하지 않음.

## Phase Result

Phase: 기존 Agent CA 적용·신뢰 검증과 Sensor 자동 시작

Status: PASS

### Completed

- 기존 config/key/parent metadata와 PREPARE03 hash를 실제로 다시 확인한 뒤 공개 CA와 최소 설정을 적용했다. 기존001·002 key bytes·inode·UID/GID/mode를 유지했다. 버전·원본·적용본 parser가 모두 exit0이며, Agent별로 필요한 restart 한 번만 완료했다.
- Sensor와 Victim에서 실제 Manager1515를 향한 CA/IP/정확한 leaf 검증, wrongCA20과 wrongname62 거부를 각각 확인했다. 모든 실환경 TLS 시험의 application bytes는0이다.
- 완전한 CA·hostname·leaf 검증을 한 Manager API에서 두 Agent의 실제 loaded `server_certificate_path`가 승인 공개 CA 경로임을 확인했다. XML의 `server_ca_path`와 native API의 필드명이 다르다는 [TRB-014](../../docs/09-troubleshooting/TRB-014-AGENT-RUNTIME-OBSERVER-CONTRACT.md)의 원문 대조를 적용했다. Active1514를1515 등록 증거로 사용하지 않았다.
- Sensor에 enable 한 번을 수행한 후 부모가 소유한 별도 정상 reboot를 검증했다. 새 boot에서 enabled·실제 native daemon/cgroup과 정확한 CA/config/key가 유지됐다. Victim의 기존 enabled 상태를 유지했다.
- 별도 pinned4.14.7 native fixture는 동일 공개 leaf/CA로 세 trust case를 실행했다. [TRB-013](../../docs/09-troubleshooting/TRB-013-NATIVE-ENROLLMENT-FIXTURE-COMPATIBILITY.md)에 보존한 실제 원인과 최소 SETGID 호환성만 적용했다. 입력은 합성이지만 native 실행·판정·정리는 실측이다. loopback stub는 key를 발급하지 않았다.

### Runtime Values

- 공개 CA SHA67f651f33cdc46e013d372523bc8ca916c210e170e69f52c5eebdf66d2021b3f.
- 실서버·독립 fixture leaf DER SHAb6d9ae15587bf7ff319664ed050d8b7e4a7879693337739c3ebbb61fb22f5c75.
- 실제 native CA 경로 `/var/ossec/etc/enrollment-root-ca.pem`; Manager10.77.10.10:1515.
- systemd MainPID0은 기록값이며, 정확한 native exe·PID/start ticks·cgroup으로 liveness를 별도 확인했다.

### Tests

위 인수는 실제 원본 SHA·완료된 control·선택 API 응답·handshake·native fixture에 근거한다. [이전 실패](preserved-failures-and-observer-corrections.json)는 그대로 남긴다. SYNTHETIC 로컬 회귀 fixture를 실제 Agent나 전체 E2E의 PASS로 승격하지 않는다.

### Evidence

[Source index](source-index.json)와 artifact manifest에 전체 bytes·SHA를 기록했다. 기존 [EV-WAZUH-004](../EV-WAZUH-004/metadata.md)는 당시 서버 CA·중간 BLOCKED의 불변 기록이다. 이 새 증거가 그 이후 수행한 한정된 작업을 추가한다.

### Issues

새 Agent 등록·재등록은 수행하거나 검증하지 않았다. native fixture는 실서버 등록 시험이 아니다. 새 EVE→Manager→Indexer→Dashboard·전체 복구·E2E·Release는 각각 별도 gate이며 이 증거의 PASS를 상속하지 않는다.

### Changes

공개 CA와 최소 Agent enrollment 설정, 필요한 Agent restart 각1회, Sensor enable1회만 해당한다. Manager CA 적용은 기존004, 정상 reboot·backup·web/network 정합화는 부모의 별도 기록이다.

### Git

Branch: 기존 작업 환경 유지. Commit: 이 작업에서 생성하지 않음. SHA: 새 commit 주장 없음.

### Gate

Gate: 운영 검증2의 CA·기존 Agent trust 설정 및 한정된 Sensor 자동 시작.
Result: PASS. 전체 GATE-WAZUH-01·GATE-E2E-01·Final Release는 이 기록만으로 PASS 처리하지 않는다.

### Next Phase

최종 부팅 상태에서 새로운 packet visibility·EVE/Manager checkpoint와 실제 정찰/진단·native Snort·동일 SIEM 문서 추적을 수행한다.
