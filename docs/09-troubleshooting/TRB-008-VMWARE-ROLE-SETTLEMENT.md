# TRB-008 — VMware 역할 이전의 DHCP 안정화와 transient unit 확인

Phase: gateway/sensor 역할 이전 C  
Environment: VMware Workstation17.5.2, 기존 Ubuntu24.04.4, networkd renderer  
Evidence: [EV-NET-008](../../evidence/EV-NET-008/metadata.md)  
Result: **PASS — 역할·현재 주소 라우팅의 최종 재검증**. 최초 두 BLOCKED 결과는 보존

## 증상 1 — 주소 부여 후 Protected address changed

Expected: 새 gateway NIC에 `.20.1/.30.1`을 설정하는 동안 기존 NAT 주소·관리 경로 유지.

Actual: 10:57:43 KST의 `networkctl reload/reconfigure` 구간에서 새 zone 주소와 직접 경로는 반영됐으나 NAT `ens33`의 IPv4 주소가 순간적으로 없었다. helper의 기존 보호 주소 검사가 BLOCKED로 중단됐다. sensor는 이미 무L3·forwarding0 상태였으며 gateway 단독600초 timer는 유지됐다.

Verified cause: networkd journal은 01:57:43 UTC에 ens33 재구성과 DHCP lease lost, 01:57:44 UTC에 기존 `192.168.111.140/24`와 gateway `.111.2`를 DHCP server `.111.254`에서 재취득한 것을 기록한다. 보호 생성 unit의 bytes/mode/mtime 일치가 networkd의 실제 재구성을 막았다는 뜻은 아니다. 명령 순서 내부의 정확한 재구성 트리거까지 별도 증명하지는 않았다.

Resolution: 새 NAT SSH 인증으로 접속을 확인했다. 원본 frozen helper를 같은 lock 안에서 읽고 역할·단계·해시·미발화 timer를 확인한 뒤 **기존 `verify_final` 전체를 재실행**했다. 보호 주소·경로·생성 unit·원본 파일·nft 등 같은 가드가 모두 통과한 경우에만 claim-started를 정합화했다. Netplan을 다시 적용하거나 가드를 완화하지 않았다. 원래 BLOCKED report는 별도 보존했다.

## 증상 2 — stop에서 transient service not loaded

Expected: 검증 후 owned rollback timer/service가 모두 비활성이며 남은 callback이 없음.

Actual: disarm은 lock 안에서 armed flag를 먼저 false로 기록하고 두 owned unit을 stop했다. timer는 중지됐지만 아직 실행되지 않은 transient service가 이미 unloaded여서 stop 명령은 비0, helper는 BLOCKED를 기록했다.

Resolution: 같은 lock과 원래 역할 가드로 다시 읽었다. timer/service 모두 **LoadState=not-found, ActiveState=inactive**, service PID0·실행 시각0, 해당 job0을 확인했다. 이 상태는 pending service를 성공으로 가정한 것이 아니라 실제 부재를 조회한 결과다. 기존 600초를 연장·재등록하지 않고 정합화했다. 첫 stop 오류는 보존했다.

## 재검증과 다음 작업의 조건

- 새 gateway NAT·sensor MGMT SSH 인증과 endpoint ping3/3, 양 next-hop의 새 gateway MAC 확인.
- 11:11 KST의 독립 read-only 조회에서 원래 timer 만료 시각 이후에도 역할·주소·source SHA 유지 확인.
- Sensor Suricata는 전후 PID50025 active/running. 자동 재시작 명령0.
- 기존 victim Agent는 active/1514 established이나 전후 source port가 달라 무중단을 주장하지 않음. 전체 SIEM 추적은 미실행.
- 실제 자동 원복 service는 실행하지 않았으므로 원복 작동 시험 PASS가 아님.

향후 네트워크 변경은 새 설정 구문검사와 보호 unit 보존에 더해 **bounded 안정화 관측·신규 SSH 인증·직접 경로 확인**을 수행해야 한다. 비활성 transient unit은 loaded 상태만 가정하지 않고 inactive/not-found와 PID·실행 시각·job을 확인한다. 두 guest의 독립 자동 원복으로 `.1`을 동시에 되살리지 않는다. FW FAIL 및 패시브 NET/MIRROR BLOCKED는 유지한다.
