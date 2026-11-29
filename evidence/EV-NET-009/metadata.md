# EV-NET-009 — VMware 현재 프로파일 Default Deny 적용·통신 검증

Evidence ID: EV-NET-009  
Requirement: AGENTS §7/11/17/18의 Default Deny, Attack→MGMT 차단, 객관적 시험과 근거 보존  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [DESIGN-ISSUE-003](../../docs/02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md), [역할 복원 실행서](../../docs/04-deployment/VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)의 D  
Implementation Phase: VMware 방화벽 전환 D / `20261124-fw-02`  
Test: 후보 구문·격리 netns semantic 검증, 신규 관리 접속, 실제 flow12개, named counter 전후 대조, 영구 include·설정 SHA, owned timer/service/job 종료 확인  
Scenario: CURRENT_PROFILE_FIREWALL_FLOWS_ONLY / `.20.50→.30.100`  
Timestamp: 2026-11-24 UTC — stage03:12:26~32, apply03:13:06~11, flow03:13:48~52, persist03:15:31~49, disarm03:16:35~53. KST는 UTC+9  
Component: soc-gateway / soc-sensor / soc-attacker / soc-victim  
Expected: gateway·sensor의 input/forward/output 기본 차단, 필요한 현 관리·운영·Lab flow만 허용, 기존 NAT·주소·경로·서비스 보존  
Actual: 양쪽6개 hook의 policy drop·priority -10, 실제12개 시험과 관련 counter 대조, 영구 include 검증 및 양쪽 disarmed/armed=false 확인  
Result: **PASS — 현재 프로파일의 D 적용·선정 flow·설정 저장·timer 해제 단위만**. 기준 GATE-FW-01과 후속 NET/MIRROR/IDS/SIEM은 **BLOCKED**  
PCAP: 이번 단위에서 수집하지 않음. 패시브 packet visibility 증거가 아님  
Rule: [gateway-candidate.nft](gateway-candidate.nft), [sensor-candidate.nft](sensor-candidate.nft). IDS 탐지 rule 시험 없음  
Incident: 해당 없음 — 승인 Lab의 무해한 연결·운영 의존성 시험  
ATT&CK: 매핑하지 않음. 연결 ping·차단 점검만으로 공격 technique을 부여하지 않음  
Git Commit: 신규 커밋 없음. main의 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`, 작업 트리 변경 상태

## 실제 정책과 적용 경계

gateway의 `soc_fw_gateway_20261124`, sensor의 `soc_fw_sensor_20261124` 두 작업 소유 `inet` table만 추가했다. 각 table의 input/forward/output은 모두 `priority -10; policy drop`이다. 기존 다른 table·gateway MASQUERADE와 네트워크 설정은 기존 가드로 대조했다. 전역 ruleset flush·기존 NAT 교체·VM/VMnet·주소·route/sysctl 변경이나 서비스 reload는 수행하지 않았다.

- gateway는 RED/BLUE/MGMT 입력의 IPv4 source 경계를 검사하고, Attack→router MGMT 및 Attack→MGMT/NAT 전달을 established 허용보다 먼저 차단한다.
- Victim→router MGMT는 차단한다. Victim→MGMT 전달은 현 victim `.30.100`에서 기존 `.10.30:1514/TCP`와 기준 `.10.10:1514/1515/TCP` 규칙을 제외하고 차단한다. 기존 `.10.30`의1515 허용은 없다.
- 현재 Lab 허용은 attacker `.20.50`→victim `.30.100`의 ICMP echo와 지정 TCP22/80/443/3000/8080이다. 이번 실제 양성 시험은 ICMP와 TCP22에 한정한다.
- gateway DHCP, 실측 DNS/NTP와 SSH 관리·터널 경로를 제한적으로 허용한다. sensor의 실측 DNS/NTP는 sensor output과 gateway forward 양쪽에 허용한다.
- sensor는 ens37/ens38의 IP input/output과 모든 forwarding을 차단한다. ens33 관리·필요한 운영 경로만 허용하고 monitor에는 L3 주소를 부여하지 않았다.

NAT 관리 예외 `192.168.111.1/32→192.168.111.140:22`는 유일하게 확인된 bootstrap 경로다. 자동 TTL 만료를 설정한 예외가 아니며, 대체 관리 경로 검증 후 정확한 규칙을 제거해야 한다. 이 경로와 기존 victim Agent `.10.30` 예외를 최종 배치 승인으로 해석하지 않는다.

## 시험과 counter의 대조

아래12개 원문 결과는 [flow-validation.json](flow-validation.json)에 연결한다. 모두 두 guest의 정책 적용 완료 후, 후속 audit 전에 수행됐다.

| 대상 | 실제 시험 | 결과 |
|---|---|---|
| gateway | DNS `.111.2` UDP/TCP, NTP `91.189.91.157` 응답 | 3개 PASS |
| sensor | DNS `8.8.8.8` UDP/TCP, NTP `185.125.190.57` 응답 | 3개 PASS |
| attacker | victim ping3/3, 신규 TCP22, gateway MGMT ping 차단, sensor MGMT ping 차단 | 4개 PASS |
| victim | 기존 manager `.10.30:1514` 신규 TCP, gateway MGMT TCP22 차단 | 2개 PASS |

차단은 timeout만으로 인수하지 않았다. 두 attacker 음성 시험은 각각 실제1송신/0수신·exit1이며 `deny_attack_router_mgmt`, `deny_attack_forward_mgmt`가 각각 +1이다. victim의 신규 MGMT SSH는 timeout이고 `deny_victim_router_mgmt`가 +2다. 허용 Lab TCP는 +1, ICMP 허용 counter는 +1이며 나머지 왕복은 established 규칙을 거치므로 ping3/3과 모순되지 않는다.

sensor DNS counter는 sensor +2, gateway +7이다. 서로 다른 관측 창의 기존 트래픽도 포함되므로 두 값이 시험 패킷의 일대일 대응이라는 주장은 하지 않는다. DNS 응답 원문은 각4개 A응답·rcode0, NTP는 실제 mode4/stratum2·요청 timestamp 대응을 확인했다. gateway DNS +2/NTP +1, sensor 및 gateway의 sensor NTP counter +1과 신규 SSH 관련 counter 증가를 함께 확인했다. 전후 원문에서 재계산한 delta가 run02 원장과 일치한다.

1차 trial의 sensor `1.1.1.1` DNS timeout과 잘못된 `-c/-w` 고정 출력 판정은 [첫 trial 검증](first-trial-validation.json)과 [TRB-009](../../docs/09-troubleshooting/TRB-009-VMWARE-FIREWALL-TRIAL.md)에 그대로 남겼다. 원복 후 baseline에서도 `1.1.1.1` UDP/TCP는 실패했고 `8.8.8.8`은 성공했다. 2차 trial은 이미 허용된 `8.8.8.8`로 시험했으며 **DNS 설정·정책 후보 bytes는 변경하지 않았다**. 기존 `1.1.1.1` 장애나 resolver failover의 성능까지 해결한 것은 아니다.

## 구문·영구 설정·timer 확인

양쪽 stage에서 `nft -c -f candidate.nft`와 별도 network namespace의 실제 load/list가 exit0이었다. 격리 결과로 고정한 소유 table semantic을 실제 적용 후·persist 후·disarm 후 다시 대조했다. 다른 table과 주소·MAC·link·route·forwarding·Netplan SHA, nftables 서비스 상태도 같은 가드로 확인했다. sensor Suricata는 PID50025/active/running을 유지했으며, 이는 IDS 탐지 성공을 뜻하지 않는다.

실제12개 flow와 차단 counter 확인 후 `/etc/nftables.d/soc-lab-fw-20261124.nft`를 새로 만들고 기존 `/etc/nftables.conf`에 정확한 include 한 줄을 추가했다. aggregate-check의 check-only 구문검증 후 main을 교체하고 include SHA·main aggregate SHA와 실제 policy를 다시 확인했다. nftables 서비스는 기존 enabled/active/exited 상태이며 restart/reload·재부팅은 하지 않았다.

| 소유 대상 | 최종 시각 UTC | 최종 관측 |
|---|---|---|
| gateway rollback timer/service | 03:16:35.151938 | disarm exit0, disarmed, armed=false |
| sensor rollback timer/service | 03:16:53.569061 | disarm exit0, disarmed, armed=false |

각 timer/service는 `not-found/inactive/dead`, service MainPID0·ExecMainStartTimestampMonotonic0이며 해당 owned job은 없었다. sensor의 무관한 apt job은 보존했다. 600초 timer를 멈췄다는 관측이며 **실제 자동 원복 발화·복구 성공 시험은 아니다**. 저장된 설정의 재부팅·서비스 reload 후 동작도 NOT VERIFIED다.

| 실제 파일 | SHA256 |
|---|---|
| gateway 후보/영구 include | `19bf340af10638d99b240aac686495ed7b4971a80aa58cc3b62a8579272ac3b9` |
| sensor 후보/영구 include | `4677f6faeca526919fe306113fd09732b9706670f8cb7c56c91d88083a8e9a89` |
| gateway 최종 main aggregate | `1b156880434c4be2ae9ec421f08d6bcbff6528499ccf55a5a9efff3292b6340f` |
| sensor 최종 main aggregate | `d016b3165875f553e54c2b0ae076438b5fcf8574125e7051ca43d22aff8c442f` |

정책 사본은 작성 당시 주석을 포함한 실제 적용 bytes를 보존한다. 실행 여부·시각은 위 실측 원장을 따른다. [firewall-validation.json](firewall-validation.json)에 단계별 명령·서비스·semantic·unit·해시를, [artifact-manifest.json](artifact-manifest.json)에 근거 파일과 SHA를 연결한다. 큰 수집 원문은 ignored `runtime/vmware-firewall-2026-11-24/`와 `run-02/`에 보존한다.

[input-manifest.json](input-manifest.json)은 고정한 실행 입력·해시를 연결한다. 첫 trial의 실패·수동 원복·DNS baseline은 별도 [first-trial-validation.json](first-trial-validation.json)에 유지해 run02의 성공으로 덮어쓰지 않는다.

## Phase Result

Phase: VMware Default Deny 전환 D  
Status: **PASS — 현재 프로파일 한정**

### Completed

- 두 guest의6개 default-drop hook, 선정 flow12개와 counter 상관 대조.
- 정확한 영구 include 저장, 설정·다른 table·서비스 보존 재검증, owned timer 해제 확인.

### Runtime Values

- gateway ens33 NAT `.111.140`, ens37 MGMT `.10.1`, ens38 RED `.20.1`, ens39 BLUE `.30.1`.
- sensor ens33 `.10.20`, ens37 DOWN/무주소, ens38 UP/무주소, forwarding4/6=0 유지.
- 현재 attacker `.20.50`, victim `.30.100`. 기준 `.20.20/.30.20`과의 차이는 미결.

### Tests

- 양쪽 check-only·격리 semantic·apply/persist/disarm 가드 PASS; 실제 flow12/12 PASS.
- 전후 named counter delta 독립 재계산 일치. 자동 timer 복구·재부팅·reload 시험 없음.

### Evidence

- EV-NET-009의 flow/firewall 검증, 실제 정책 사본2개와 artifact manifest, TRB-009.

### Issues

- 현재 끝점과 기준 주소의 차이, Windows host `.10.10`의 VMware 관리 경로가 미결이다.
- 임시 NAT SSH 및 기존 victim Agent `.10.30` 예외는 남아 있으며 최종 관리/SIEM 결정을 대체하지 않는다.
- 무L3 monitor의 제3자 유니캐스트 수신과 양단 PCAP 대조는 아직 시험하지 않았다.

### Changes

- 소유 nft table2개·영구 include2개·각 main의 include 한 줄만 반영.
- VM/VMnet·주소·라우팅·sysctl·IDS/SIEM·DNS 구성 변경 없음.

### Git

Branch: main  
Commit: 신규 커밋 없음 / 작업 트리 변경 상태  
SHA: 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`

### Gate

| Gate | Result | 이유 |
|---|---|---|
| GATE-FW-01 | BLOCKED | 기준 주소·host 관리 경로·전환 예외의 최종 판단이 남음. 현재 D의 한정 시험 PASS와 구분 |
| GATE-NET-01 / GATE-MIRROR-01 | BLOCKED | 기준 끝점의 패시브 동일 유니캐스트·PCAP 미시험 |
| GATE-SURI-01 및 후속 탐지/Snort/Wazuh/E2E | BLOCKED | 패킷 가시성 선행 조건 미충족 |

### Next Phase

먼저 기준 주소·최종 관리/SIEM 경로와 전환 예외의 정합화를 처리한다. GATE-FW-01 인수 후 victim과 무L3 monitor의 동일 제3자 유니캐스트를 bounded tcpdump·PCAP·SHA로 대조한다. 현재 주소의 진단을 기준 NET/MIRROR 인수로 승격하지 않으며, 패킷 가시성 증거 전에는 IDS 의존 작업을 진행하지 않는다.
