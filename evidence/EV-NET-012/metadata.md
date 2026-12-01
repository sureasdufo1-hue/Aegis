# EV-NET-012 — Gateway/Attacker 정상 재기동·설정 유지·HTTPS

- Evidence ID: EV-NET-012
- Requirement: AGENTS.md §5·9·11·17–18의 승인 주소·경계 유지, 실측 runtime 및 재검증. 네 역할 전체나 IDS 결과로 확대하지 않는다.
- Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 VMware 네 역할·구역·고정 버전 유지. 기존 ONLINE 출구 정책을 변경하지 않았다.
- Implementation Phase: 후속 운영 검증 3 중 Gateway/Attacker guest reboot와 network persistence.
- Test / Scenario: 사본·boot/config/package/lock 검증 후 `systemctl --no-block reboot`; 실제 새 boot ID·설정·패키지·서비스 정적 상태 비교, Gateway network supplement·제한된 측정값 갱신, 출발지 고정 HTTPS HEAD.
- Timestamp: Attacker POST `2026-11-24T13:10:01.252191+00:00`; Gateway POST `13:12:24.526602+00:00`; HTTPS 완료 `13:15:53.884274+00:00`까지.
- Component: `soc-attacker`, `soc-gateway`; Sensor/Victim의 새 기동 검증은 BLOCKED.
- Expected: 두 guest의 boot ID 변경, 실제 승인 network/config/package 유지, Gateway frozen guard 복구, 각각 HTTPS/TLS 성공.
- Actual: A/G strict POST 비교 PASS, Gateway supplement 8개 검사 PASS, 실제 5개 service identity 측정값 갱신 후 full frozen guard PASS, 두 HTTPS 요청 모두 curl0/HTTP200/TLS verify0.
- Result: **PASS — 위 A/G 한정 범위. 네 역할 운영·새 패킷 가시성/IDS/SIEM gate는 BLOCKED.**
- PCAP / Rule / Incident / ATT&CK: 해당 없음. 공격이나 탐지 시나리오를 실행한 증거가 아니다.
- Git Commit: 이번 작업에서 새 commit은 생성하지 않았다.

정확한 boot ID·해시·검사·시각은 [reboot-summary.json](reboot-summary.json)에 있다. 원본 report는 private runtime에 보존하며 [artifact-manifest.json](artifact-manifest.json)의 해시로 연결했다. credential·private key·원문 설정·대량 로그는 공개하지 않았다.

## 실제 확인

| 대상 | 실제 이전 → 이후 boot ID | 결과 |
|---|---|---|
| Attacker | `683cadca-000f-4c18-910d-a960c547daff` → `5b3755aa-a613-4445-8419-ca691e3736d2` | PASS |
| Gateway | `56e7f5a9-26b1-47e3-ad24-e017df672673` → `30400a86-364a-41ab-b782-9a994e8c2127` | PASS |

요청 helper의 queued PASS만으로 재기동을 판정하지 않았다. 별도 실제 POST에서 boot ID와 manifest, 설치 패키지 inventory/holds, 빈 dpkg audit, 승인 주소·MAC·route·forwarding, 정적 unit 상태/enablement를 비교했다. 두 비교 모두 file/network drift가 없었고 전체 manifest도 일치했다. 프로세스 PID/start tick은 재기동으로 달라진 실제 값으로 구분했다. 이 snapshot은 이후 package writer가 영원히 없다는 증거가 아니다.

Gateway network supplement의 persistent member 24개(일반 파일 합계 14,692 bytes)와 선택 sysctl, 생성 network unit의 bytes·owner/mode/settings도 유지됐다. 생성 `/run` 파일의 inode/time은 영속 사본과 구분했다.

Gateway의 첫 POST frozen guard는 이전 PID/start tick 때문에 BLOCKED였다. 초기 관측을 지우지 않고 `web-reboot-measurement-refresh-r03.py`의 허용 8개 field 중 실제 **5개**만 갱신했다. nftables start tick 1개, networkd PID/start 2개, SSH PID/start 2개다. Gateway Suricata는 기존 not-found 상태를 유지했다. policy bytes/hash, 주소·route·sysctl, owned/foreign nft semantic은 바꾸지 않았고 state owner/group/mode를 보존했다. ONLINE/finalized/generation9/armed=false 필드와 그 외 상태는 보존했다. 실제 full frozen guard PASS와 새 state SHA `58ed351b7b6c3e1219fe925061c6269d71256279aa6ed2b9e6ffddeac4464a5d`를 기록했다.

일반 웹 검사는 기존 ONLINE 모드에서 `https://example.com/`으로 각각 한 번 수행한 benign HEAD다. Attacker는 `eth0 / 10.77.20.20`, Gateway는 NAT `ens33 / 192.168.111.140`에 출발지를 고정했다. curl0·HTTP200·TLS verify0이며 service/config 변경은 0이다. 이는 이 두 요청의 성공만 증명하며 모든 인터넷 destination이나 VALIDATION deny 정책의 새 검증을 대신하지 않는다.

## Sensor/Victim 및 남은 gate

보존된 `sensor-victim-normal-start-01`은 Sensor의 정상 `vmrun start ... nogui`가 exit `4294967295 / Error: The file is already in use`로 끝나 sequence를 중단한 기록이다. **Victim을 별도로 기동했다가 같은 오류가 났다고 추정하지 않는다.** 이 관측 window에서 두 대상의 필요한 정상 기동·POST 증거는 확보하지 못했다. 수동 정상 Power on 확인과 실제 POST가 필요하다. 해당 오류만으로 lock owner나 원인을 확정하거나 lock 삭제를 정당화하지 않는다.

새 Sensor/Victim boot·monitor NIC·패킷 가시성·Suricata/EVE·Snort·Wazuh/Indexer/Dashboard·네 역할 E2E는 **BLOCKED / NOT VERIFIED**다. 과거 정상 탐지 증거를 이 window의 새 검증으로 재사용하지 않는다. 네트워크/CIDR/VM topology 변경, 강제 VM reset이나 lock 삭제는 이 guest reboot 절차에 포함되지 않았다.

## Phase Result

Phase: 운영 검증 3 — A/G guest reboot, Gateway persistence, source-bound HTTPS

Status: PASS

### Completed

- A/G 실제 boot ID 변경과 strict config/package/network/static-service 비교.
- Gateway supplement 유지와 제한된 service identity 측정값 갱신/full frozen guard 확인.
- 기존 ONLINE 모드의 두 출발지 고정 HTTPS/TLS 요청 성공.

### Runtime Values

위 boot ID·인터페이스·주소·검사 값과 선별 JSON 참조. Sensor/Victim 새 기동 값은 NOT VERIFIED다.

### Tests

실제 POST 비교와 supplement 검사, guest 측정값 갱신, 두 실제 HTTPS 요청. 합성 packet/fixture로 PASS를 만들지 않았다.

### Evidence

[reboot-summary.json](reboot-summary.json), [artifact-manifest.json](artifact-manifest.json), private 원본 POST·비교·refresh·HTTPS·중단 기록.

### Issues

Sensor/Victim 정상 기동·POST와 새 IDS/SIEM 검증이 BLOCKED다. A/G 성공을 전체 운영 검증으로 확대하지 않는다.

### Changes

소유한 A/G guest 정상 reboot와 Gateway 측정값 bookkeeping만 수행했다. 승인 network policy/주소·route·고정 버전을 유지했다.

### Git

Branch/HEAD: 이 증거에서 별도 새 관측하지 않았다. Commit: NOT CREATED.

### Gate

A/G 한정 reboot/persistence/HTTPS: PASS. 네 역할 운영 / 새 GATE-NET-01·GATE-SURI-01·GATE-SIEM-01·GATE-E2E-01 / 전체 release: BLOCKED.

### Next Phase

Sensor/Victim의 정상 기동과 실제 POST를 확인한 뒤 CA/Agent와 패킷 가시성부터 새 탐지/EVE/SIEM 순서로 검증한다.
