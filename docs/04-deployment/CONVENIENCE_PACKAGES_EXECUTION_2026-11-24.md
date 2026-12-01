# 편의 패키지 설치 실행 기록 — 2026-11-24

## Phase Result

Phase: 기존4VM 편의 패키지 유지보수, [통제된 ONLINE 웹 접속](../../evidence/EV-NET-011/metadata.md) 검증 후 수행  
Status: **PASS — 요청 패키지 dpkg 설치·정확한 변경·현재 읽기 검증에 한정**  
Project: **IMPLEMENTATION IN PROGRESS**

### Completed

- `open-vm-tools`, `open-vm-tools-desktop`, curl, wget, ca-certificates, vim-tiny, jq, unzip, bash-completion, DNS 도구, net-tools의 설치 상태를4대에서 실제 재확인했다. 이미 설치된 패키지도 구분해 유지했다.
- Kali는 virtual `dnsutils`를 성공으로 추정하지 않고 실측 provider `bind9-dnsutils`를 명시한 attempt02를 사용했다. gateway/victim은 attempt01, sensor는 실패 이력을 보존한 attempt03이다.
- 별도 collector가 보호된 APPLY 결과·plan·전후 dpkg 출력과 현재 dpkg 전체 map/원문 SHA를 대조했다. 삭제0, reviewed manifest 밖의 installed-version 변경 없음, dpkg audit 빈값을 확인했다.

### Runtime Values

| 역할 | Tools/core+desktop 버전 | 실제 변경 | DNS / 현재 HTTPS source |
|---|---|---|---|
| gateway | `2:13.0.10-0ubuntu0.24.04.2` | 신규61·업데이트1 | systemd-resolved stub / `192.168.111.140` |
| victim | `2:13.0.10-0ubuntu0.24.04.2` | 신규61·업데이트4 | `8.8.8.8` / `10.77.30.20` |
| sensor | `2:13.0.10-0ubuntu0.24.04.2` | 신규8·업데이트4 | `8.8.8.8` / `10.77.10.20` |
| attacker | `2:13.0.10-1+b2` | jq 신규`1.8.2-1`, libjq1`1.8.1-7→1.8.2-1` | `8.8.8.8` / `10.77.20.20` |

Tools 서비스는4대 모두 active/enabled다. gateway/victim은 display-manager not-found, sensor/attacker는 기존 display-manager active를 관측했다. 패키지 설치나 display-manager 상태를 clipboard·drag/drop·해상도·공유폴더 기능 PASS로 해석하지 않는다. 해당 기능은 **NOT VERIFIED**다.

### Tests

각 역할의 apt simulation과 exact package/version manifest를 검토하고 보호 패키지·삭제·전체 DE 추가를 거부한 뒤 적용했다. `--force-confold`, 비대화형 설치, needrestart list-only를 사용했고 전체 OS/kernel 업그레이드·autoremove·재부팅은 실행하지 않았다. Library 의존성의 실제 신규/업데이트는 [공개 변경 목록](../../evidence/EV-HOST-015/summary.json)에 보존했다.

최종 독립 읽기 검증은05:53:24–05:53:33 UTC에 PASS였다. TLS 검증을 유지한 `https://example.com` GET이 네 canonical source에서 모두200이었고, installed map과 APPLY-after map 및 raw query SHA가 모두 일치했다. Sensor Suricata`8.0.6`와 Victim Wazuh Agent`4.14.7`의 package 버전·hold를 확인했다. 새 IDS/SIEM 설치·통합 또는 binary 실행 버전 확인을 수행한 것으로 확대하지 않는다.

### Evidence

[EV-HOST-015 metadata](../../evidence/EV-HOST-015/metadata.md) / [sanitized summary](../../evidence/EV-HOST-015/summary.json). 원문은 ignored `runtime/vmware-web-2026-11-24/{role}-packages-final-collect.json`이며 metadata에 실제 hash가 있다. Victim의 최초 APPLY console envelope가 로컬에 없었으므로 재설치하지 않고 guest의 보호된 `apply/result.json`과 dpkg 출력을 회수해 판정했다.

### Issues

Sensor 최초 plan의 오래된 apt metadata update lock과 attempt02의 unattended-upgrade frontend lock을 보존했다. 추가 회수한 첫 원문은 `apt-get -qq -y update` PID23481/경과577770.11초/metadata method 자식6개를 기록했다. 정확한 부모 PID에 SIGINT1회 후 프로세스 종료·list lock 해제, 동일한 전후 package inventory SHA와 빈 dpkg audit를 확인했다. 이 결과를 아래의 자식 없는 unattended-upgrade 분석 사례와 혼동하지 않는다.

후속 PID66173은 지원되는 SIGTERM 정지 요청 후45초 내 종료하지 않아 BLOCKED였다. 자식 없는 metadata 분석·같은 PID/start identity·기존 정지 요청·dpkg 불변을 확인한 뒤 SIGINT 종료,3개 lock 해제, inventory 불변과 빈 audit를 별도 확인했다. 두 실패를 attempt03 성공으로 덮어쓰거나 lock 삭제/SIGKILL로 처리했다고 기록하지 않는다.

Sensor APT timer는 일시 정지 전의 active/enabled와 최종 collector의 active/enabled가 일치하고, 별도 `timers-restored.json` before/after도 같다. 추가 유지보수 원문은 `runtime/vmware-web-2026-11-24/sensor-maintenance-records.json`이며 hash는 EV-HOST-015에 기록했다. 타이머 활성 복원은 관측했으며 package 작업과 무관한 새 설정을 추가하지 않았다. Desktop UI 통합·재부팅·자동 복구와 프로젝트의 전체 탐지 체인은 미검증이다.

### Changes

요청한 편의 도구와 검토된 의존성만 반영했다. 네 VM 역할·고정 주소·gateway 경계·sensor 무L3/forwarding0, pinned IDS/SIEM 정책은 유지한다. 다섯 번째 VM·전체 DE·네트워크 구조를 이 작업에 편입하지 않았다.

### Git

Branch: `main`  
Commit: 이 작업에서 생성하지 않음  
SHA: 실제 원문·공개 summary의 SHA-256을 EV-HOST-015에 기록. 새 자료는 working tree 상태다.

### Gate

Convenience package installation: **PASS**. 이 유지보수 결과로 GATE-NET-01/GATE-MIRROR-01·IDS·SIEM·E2E를 승격하지 않는다.

### Next Phase

편의 설치 뒤 VALIDATION에서 수행한 canonical ICMP3왕복·같은6개 제3자 unicast frame의 패시브 인수는 [EV-MIRROR-001](../../evidence/EV-MIRROR-001/metadata.md)의 별도 증거다. 그 뒤 [EV-NET-011](../../evidence/EV-NET-011/metadata.md)에서4대 신규 HTTPS200/TLSverify0와06:08:28 UTC 기준 양쪽 ONLINE finalized/unarmed 복귀를 확인했다. 패키지 재확인은05:53 당시 관측으로 유지하며, 패시브 PASS를 설치 결과에서 유도하지 않는다. 다음 IDS/탐지·EVE·SIEM 단계는 각각의 새 실측·gate를 통과해야 한다.
