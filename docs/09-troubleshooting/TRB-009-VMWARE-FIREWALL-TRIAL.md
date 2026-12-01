# TRB-009 — VMware 방화벽 1차 trial의 DNS timeout과 차단 probe 판정

Phase: Default Deny 전환 D / 1차 trial  
Environment: VMware Workstation17.5.2, gateway/sensor nftables1.0.9  
Expected: 관리 재접속·필수 DNS/NTP·허용 Lab flow를 유지하고 MGMT 접근을 차단  
Result: **BLOCKED — 1차 trial 인수 보류, 수동 원복 후 원인·재시험 확인 중**  
Scope: 현재 끝점 `.20.50/.30.100`의 방화벽 시험. D의 최종 결과·canonical NET/MIRROR·SIEM 통합 성공이 아님

## 관측과 보존

2026-11-24 02:55:28~29 UTC에 두 guest의 작업 고유 `inet` table을 적용하고 각각600초 원복 timer를 등록했다. 적용 report의 PASS는 `LOCAL_FIREWALL_STEP_ONLY`이며 통신·정책 인수 PASS가 아니다. 최초 실패 원문과 후보를 보존한다.

| 시험 | 실제 관측 |
|---|---|
| gateway DNS `.111.2` UDP/TCP, NTP `91.189.91.157` | 새 요청·응답 PASS |
| sensor DNS `1.1.1.1` UDP/TCP | 각각 약3초 후 TimeoutError / FAIL |
| sensor NTP `185.125.190.57` | 새 요청·응답 PASS |
| attacker→victim | ping3/3, 신규 TCP22 연결 PASS |
| attacker→gateway MGMT / sensor MGMT | 두 ping probe의 assertion FAIL; 최초 stdout은 실패 결과에 보존되지 않음 |
| victim→기존 manager `.10.30:1514` | 신규 TCP 연결 PASS. 최종 SIEM 승인·EVE 통합 증거가 아님 |
| victim→gateway MGMT TCP22 | TIMEOUT, 해당 deny counter +2패킷/120bytes |

probe 전후 gateway의 `deny_attack_router_mgmt`, `deny_attack_forward_mgmt`는 각각 **+5패킷/420bytes**였다. sensor와 gateway의 `allow_sensor_dns`는 각각 **+4패킷/240bytes**였고, 양쪽 input default/invalid drop counter 증가는0이었다. 이는 해당 규칙의 계수이며, 유실된 ping stdout이나 DNS 응답을 대신 만들어 주지는 않는다.

## 원인 판단과 최소 수정

**차단 probe:** `ping -c1 -W1 -w5`에 대해 송신 수가1이라는 고정 문자열을 기대했다. [iputils 공식 소스](https://github.com/iputils/iputils/blob/master/ping/ping_common.c)의 `pinger`는 deadline(`-w`)이 있으면 `-c` 송신 수에 의한 중단 조건을 적용하지 않는다. 각 약5초 실행과 counter +5는 이 동작으로 설명할 수 있다. 다만 최초 stdout이 없어 실제 출력·전송 수는 재시험 전까지 NOT VERIFIED다. 다음 probe는 `-w`를 제거해 `-c1 -W1`과 바깥 process timeout으로 제한하고, assertion 전에 argv·exit·stdout·stderr를 보존한다. 차단 판정은 무응답과 정확한 deny counter 증가를 함께 대조한다.

**DNS:** 요청은 sensor output과 gateway forward의 DNS 허용 규칙을 통과했다. NTP 왕복도 성공했으므로 현재 자료만으로 방화벽 누락을 원인으로 확정하지 않는다. 원복 상태에서 동일 DNS 요청을 `1.1.1.1/8.8.8.8`의 UDP/TCP로 비교한다. 이 baseline이 없으면 기존 상위 DNS 경로 문제와 trial 정책 영향을 분리할 수 없다. 목적지 무제한 DNS 허용이나 실패 probe의 PASS 전환으로 해결하지 않는다.

## 수동 원복 확인

- gateway: 03:04:51 UTC, rollback helper exit0 / `rolled-back` / `armed=false`.
- sensor: 03:04:56 UTC, rollback helper exit0 / `rolled-back` / `armed=false`.
- 두 rollback report는 owned table 제거·원본 main 설정 SHA·다른 table·보호 상태의 기존 가드 통과를 기록했다. 영구 include 반영·서비스 reload·재부팅 시험은 하지 않았다.
- timer/service 정리의 별도 결과 대조는 이 기록 시점에 진행 중이다. 수동 원복 성공을 자동 timer 발화·원복 작동 시험 성공으로 확대하지 않는다.

기존 ACCEPT 상태로 원복한 것이므로 Default Deny 인수 성공이 아니다. DNS baseline과 수정 probe의 재시험 결과를 별도로 기록한 뒤 D의 결과를 판단한다. 패시브 capture·IDS 의존 시험은 진행하지 않았다.

## 근거 원장

ignored runtime: `runtime/vmware-firewall-2026-11-24/`

- `*-apply-report.json`, `*-rollback-report.json` 및 대응 transport.
- `gateway-flow-probes.json`, `sensor-flow-probes.json`, `attacker-flow-probes.json`, `victim-flow-probes.json`: 원래 FAIL 포함.
- `*-pre-probe-counters.json`, `*-audit-before-rollback-report.json`: counter 전후 대조.
- 실적용 후보 SHA256: gateway `19bf340af10638d99b240aac686495ed7b4971a80aa58cc3b62a8579272ac3b9`, sensor `4677f6faeca526919fe306113fd09732b9706670f8cb7c56c91d88083a8e9a89`. 두 값은 당시 params와 일치한다.

공개 evidence `EV-NET-009`는 후속 정리 예정이며, 이 기록에서 이미 작성·검증됐다고 주장하지 않는다.

## 후속 관측 — 원복 후 DNS baseline과 timer 정리

2026-11-24 03:10:27 UTC의 `sensor-dns-baseline.json`은 trial table이 제거된 상태에서 같은 `ntp.ubuntu.com/A` 질문을 비교했다.

| DNS 대상 | UDP | TCP |
|---|---|---|
| `1.1.1.1` | FAIL / 약3.01초 timeout | FAIL / 약3.01초 timeout |
| `8.8.8.8` | PASS / A응답4개 / 약0.051초 | PASS / A응답4개 / 약0.097초 |
| `192.168.111.2` | PASS / A응답4개 / 약0.041초 | PASS / A응답4개 / 약0.087초 |

관측된 foreign `/etc/resolv.conf`의 nameserver 순서는 `1.1.1.1`, `8.8.8.8`이며 DNS 설정은 변경하지 않았다. `1.1.1.1` 경로는 후보 정책이 없는 baseline에서도 실패하는 의존성 문제로 분리한다. 1차 trial의 DNS timeout을 이번 후보가 새로 유발한 회귀로 판정하지 않으며, 더 상위의 정확한 장애 원인까지 확정한 것은 아니다. `1.1.1.1`의 원래 FAIL은 그대로 유지한다.

`gateway-cleanup.json`의03:07:03 UTC, `sensor-cleanup.json`의03:07:08 UTC 결과는 모두 `FIRST_TRIAL_OWNED_TIMER_CLEANUP_ONLY` 범위의 PASS다. 양쪽 `armed=false`, owned table 부재, 영구 반영 없음, 원본 main SHA 유지와 owned timer/service의 `not-found/inactive`, service PID0·시작 시각0·해당 job 부재를 확인했다. sensor에 관측된 별도 apt job을 포함한 모든 host job이 없었다는 뜻은 아니다. 자동 timer 원복의 실제 발화 시험은 여전히 수행하지 않았다.

## 2차 trial의 변경 범위와 인수 조건

현재 동결 후보는 sensor output과 gateway forward 양쪽에서 이미 `8.8.8.8` UDP/TCP53을 허용한다. 따라서 2차 trial은 **동일 정책 후보**로 `8.8.8.8` DNS 왕복을 재시험하며, DNS 설정 변경이나 허용 범위 확대가 필요하지 않다. probe는 `-w` 제거·실패 전 실제 command 결과 보존만 수정하고 별도 run02 결과로 남긴다.

신규 관리 인증·DNS/NTP·허용/거부 flow와 해당 counter가 모두 일치한 경우에만 영구 반영을 판단한다. 이 절은 다음 시험 계획이며 2차 실행·영구 반영·D 최종 인수 성공을 기록한 것이 아니다. 1차 trial의 실패와 원복 근거를 덮어쓰지 않는다.

## 후속 인수 — 2026-11-24 12:16 KST

[EV-NET-009](../../evidence/EV-NET-009/metadata.md)의 별도 run02에서 동일 후보를 적용하고 12개 통신 시험을 통과했다. 수정한 negative ping은 각각 실제 1회 송신·0회 수신이며 gateway의 해당 input/forward deny counter가 각각1 증가했다. victim→gateway 관리 SSH timeout도 해당 input deny counter2 증가와 대조했다. gateway DNS·sensor의 기존 대체 DNS `8.8.8.8` UDP/TCP, 양쪽 NTP, 신규 SSH, Lab ping3/3·신규 TCP22와 기존 manager 신규 TCP1514를 확인했다.

검증 후 main 교체 전 aggregate `nft -c`를 통과한 정확한 include를 저장했다. gateway03:16:35 UTC·sensor03:16:53 UTC에 양쪽 `disarmed/armed=false`, owned timer/service `not-found/inactive/dead`, service PID0·실행 시각0·해당 job0과 정책·보호 상태를 재검증했다. D의 현재 프로파일 강화만 PASS이고, 승인 주소·관리/SIEM 경로의 미결로 최종 GATE-FW-01 및 패시브 NET/MIRROR는 BLOCKED다. 자동 timer 발화·재부팅·서비스 reload 복원성은 NOT VERIFIED이며 최초 실패를 성공으로 덮어쓰지 않는다.
