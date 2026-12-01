# VMware Default Deny 변경 검토 — 2026-11-24

Scope: 기존 gateway/sensor의 current-profile 방화벽 강화. 현재 끝점 `.20.50/.30.100`, 주소·route·VMnet·서비스 실행 상태를 유지했다.  
Source: [ADR-013](../02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [역할 이전 EV-NET-008](../../evidence/EV-NET-008/metadata.md), [실제 D 검증 EV-NET-009](../../evidence/EV-NET-009/metadata.md), [역할·D 실행 원장](VMWARE_NETWORK_ROLE_RESTORE_2026-11-24.md)  
Execution: **PASS — run02 current-profile 정책·새 연결·영구 include 저장·시한 원복 해제에 한정**.  
Final gates: **GATE-FW-01 BLOCKED / GATE-NET-01 BLOCKED / GATE-MIRROR-01 BLOCKED**.

gateway/sensor에 각각 `inet soc_fw_gateway_20261124` / `inet soc_fw_sensor_20261124`을 적용했고 두 owned table 모두 input/forward/output 기본 정책은 drop이다. 기존 ip filter의 ACCEPT chain·NAT·다른 table은 보존했으며 새 chain의 drop으로 해당 정책을 집행한다. runtime 전체 flush, nftables service reload/start, IP·route·forwarding·IDS/Agent 변경은 하지 않았다.

## 실제 실행 결과와 한계

`20261124-fw-02`에서 양쪽 stage·apply·새 관리 접속·12개 flow probe·named counter 대조·persist·disarm을 검증했다. gateway persist는03:15:31 UTC, sensor는03:15:49 UTC에 PASS였고, disarm은 각각 **03:16:35 UTC / 03:16:53 UTC**에 PASS였다. 양 원장의 local_state=disarmed, armed=false이며 owned timer/service는 inactive/not-found·PID0·실행 시각0·관련 job0으로 확인했다. 원복 기한을 늘리지 않았으며 실제 자동 만료 동작은 시험하지 않았다.

| 신규 flow 시험 | 결과 범위 |
|---|---|
| gateway DNS UDP/TCP 및 NTP | `.111.2:53`의 DNS 응답2개, 현재 NTP 서버 응답 — 3/3 PASS |
| sensor DNS UDP/TCP 및 NTP | `8.8.8.8:53`의 DNS 응답2개, 현재 NTP 서버 응답 — 3/3 PASS |
| attacker→victim / 관리 경계 | ping3/3·새 TCP22 연결, gateway/sensor MGMT ping 거부 — 4/4 PASS |
| victim 기존 Agent / 관리 거부 | `.10.30:1514` 새 연결, `.10.1:22` 새 연결 거부 — 2/2 PASS |

거부 시험은 timeout/수신0만으로 판정하지 않았다. 같은 시험 창에서 gateway의 deny_attack_router_mgmt +1, deny_attack_forward_mgmt +1, deny_victim_router_mgmt +2를 대조했다. 이는 시험한 flow의 증거이며 모든 서비스·포트·장기 무손실 보장이 아니다.

ignored `runtime/vmware-firewall-2026-11-24/run-02/`의 최종 원본은 다음과 같다. 세부 명령·counter·해시는 EV-NET-009와 연결한다.

| 원본 | SHA-256 |
|---|---|
| gateway-persist-report.json | 196725ec81124c66eb6747163f8d04906348da2c7df85e12f1532a4b361a4517 |
| sensor-persist-report.json | b1d039593fae3e42e6ebdb1ba8659c071be08ac9e5b21f3c3448b268e4cc3590 |
| gateway-disarm-report.json | 286eac87c1bcfea25c0446c55d6f1eeb8eabc65423dbb7576cd70f1f670652b4 |
| sensor-disarm-report.json | 1c1661e9db02b0bbd0833708a3744cc1287b99ba82152b7e32c0e2c7c0ed01fa |

run01의 sensor `1.1.1.1` UDP/TCP timeout과 두 negative ping assertion 실패는 그대로 보존했다. 정책 원복 후에도 `1.1.1.1`은 같은 실패를 보였고 기존에 허용된 `8.8.8.8`은 응답했다. DNS 설정·방화벽 허용 대상을 넓히지 않고 run02에서 기존 `8.8.8.8`을 검증했다. 최초 ping의 `-c1 -w5`와 고정 송신수 문자열 판정 문제는 원문을 보존한 별도 계측 교정이며, 이전 FAIL을 덮어쓰지 않았다.

## 보존할 최소 통신

| 목적 | 범위 |
|---|---|
| 현재 관리 SSH | NAT ens33, `192.168.111.1/32 → 192.168.111.140:22/TCP` |
| 내부 관리 relay | gateway의 각 실제 zone 주소 → 해당 guest SSH22 |
| 기존 Agent 전달 | victim `10.77.30.100 → 10.77.10.30:1514/TCP`만. 기존 SIEM 편입·1515 추가 허용 아님 |
| 승인 Wazuh 경로 후보 | victim/sensor → host `.10.10:1514/1515`, 실제 도달성은 미검증 |
| DHCP | NAT ens33에서 실제 server `.111.254`의 UDP67↔68과 초기 취득·방송 재바인딩 |
| DNS | gateway `.111.2:53/UDP,TCP`; sensor `1.1.1.1/8.8.8.8:53/UDP,TCP`, gateway forward도 별도 허용 |
| 현재 NTP | gateway `91.189.91.157:123/UDP`, sensor `185.125.190.57:123/UDP` |
| 승인 Lab 진단 | 현재 attacker→victim의 명시한 TCP 포트·ICMP, 허용 zone 주소의 소수 진단 packet |

실제 대상·interface·source를 함께 제한한다. Attack→MGMT는 gateway input과 forward에서 established 예외보다 먼저 거부한다. sensor monitor의 input/output은 허용하지 않고 forwarding도 거부한다. source-spoof 검사는 외부 DNS/NTP 응답의 실제 원격 source를 NAT 대역이나 MGMT 대역으로 오인해 막지 않도록 구분한다.

## 전환 관리 예외의 제거 조건

기존 D 초안의 짧은 TTL은 현재 유일한 관리 경로를 검증 후 스스로 끊게 되므로 이번 실행의 조건부 유지 방식으로 대체했다. **정확한 관리 peer/32·NAT 입력 NIC·목적지·TCP22에 한정한 예외를 전환 동안 유지**한다. 고정 TTL을 최종 보안 통제로 주장하지 않는다. 승인 MGMT 경로에서 독립적인 신규 SSH 접속을 검증한 후 해당 예외만 제거하고 차단을 재시험한다. 그 검증을 다음 변경 단위의 review 지점으로 남긴다.

이 선택은 현재 ACCEPT를 축소하며 기존에 허용된 관리 접속을 보존하는 조치다. 최종 NAT 관리 아키텍처·끝점 주소·기존 `.10.30` SIEM 배치를 승인하지 않는다. 따라서 현재 프로파일 강화가 검증되더라도 최종 승인 프로파일의 **GATE-FW-01은 BLOCKED**로 구분하고 NET/MIRROR도 승격하지 않는다. 고정 `.20` 주소와 `.10.10` 관리/SIEM 경로의 미결을 별도로 유지한다.

## 적용·검증·원복

원본 main 구성·규칙·주소/route/MAC·서비스 상태와 SHA를 보호 사본으로 보존했고 후보를 host nft check-only와 격리 kernel network namespace의 compile/semantic 추출로 검사했다. 이후 host의 owned semantic과 세 drop chain, 다른 table·운영 상태의 불변을 별도로 확인했다. 격리 검사만으로 host 연결 성공을 판정하지 않았다.

검토한 후보만 host의 새 owned table로 적용하기 전에 양 guest에 독립600초 원복을 준비했다. 이 timer는 관리 예외의 TTL과 다르다. 원복 코드는 owned runtime table을 먼저 제거하고 정확한 main/include 차분만 복원하며 알 수 없는 source/소유권은 덮어쓰지 않는다. run01의 수동 runtime 원복은 검증했지만, 자동 만료나 영구 파일 변경 후 원복을 실제 시험한 것으로 확대하지 않는다.

기존 세션을 유지하며 새 SSH·허용 Lab flow·관리 경계 거부와 **정확한 deny counter 증가**를 검증했다. DNS/NTP도 제한된 새 protocol 응답으로 확인했고 NTP 요청은 시스템 시각을 바꾸지 않았다. 외부 scan·공격·Agent/IDS 재시작은 포함하지 않았다.

검증 후 `/etc/nftables.d/soc-lab-fw-20261124.nft`와 원본+정확한 include 한 줄을 영구 파일로 저장했다. 전체 aggregate를 **main 교체 전에 `nft -c`**로 검사했고 실제 main이나 service를 reload하지 않았다. persist 후 정책·다른 table·운영 상태를 재검증하고 timer/service를 해제했다. **reboot·service reload·자동 만료·영구 파일 원복 작동은 NOT VERIFIED**다. 승인 주소·host 관리/SIEM 경로와 전환 예외가 미결이므로 최종 GATE-FW-01은 BLOCKED이며, passive capture 미시험으로 NET/MIRROR도 BLOCKED다.
