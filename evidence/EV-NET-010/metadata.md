# EV-NET-010 — Canonical 주소·Windows 관리 경로·선정 방화벽 시험

Evidence ID: EV-NET-010  
Requirement: AGENTS §5/7/11/17/18의 고정 주소, 관리 경계, 실측 근거와 packet-before-IDS 순서  
Design: [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md), [canonical 실행서](../../docs/04-deployment/VMWARE_CANONICAL_NETWORK_CHANGE_2026-11-24.md)  
Implementation Phase: VMware canonical 주소·관리 경로 정합화 / Host05 및 canonical gateway final baseline  
Test: 끝점 실제 주소·default route·신규 SSH, Windows 양 PolicyStore 소유권·반환 경로, 임시 TCP marker, 최종 방화벽의 선정 음성 시험과 counter 대조  
Scenario: CANONICAL_ENDPOINT_HOST_MANAGEMENT_AND_SPECIFIED_FIREWALL_PROBES_ONLY  
Timestamp: 2026-11-24 KST. Host05 finalized 14:26:21.063425; canonical gateway finalized 14:29:58.521637. 끝점과 개별 시험 시각은 [summary.json](summary.json)을 따른다  
Component: soc-attacker / soc-victim / soc-gateway / soc-sensor / Windows 관리 어댑터  
Expected: attacker `.20.20`, victim `.30.20`, host `.10.10`의 VMware 관리 경로와 승인 통신·차단 경계  
Actual: 아래 작업 단위의 실제 보고서·원문·SHA를 확인했다  
Result: **PASS — 이 기록의 주소·관리 경로와 선정 canonical 방화벽 시험 단위만**. 프로젝트 완료와 패시브 가시성의 PASS가 아니다  
PCAP: 이 단위에서 없음. 기존 router 경로/합성 PCAP을 대체 증거로 사용하지 않는다  
Rule: gateway final 정책 SHA `894d80d4ad957defb3d8e227a87f6b23a56bb8cbe2dfe063f2c5900e8b9dd2ab`; IDS rule 시험 없음  
Incident: 해당 없음 — 승인 Lab의 무해한 접속·차단 시험  
ATT&CK: 매핑하지 않음  
Git Commit: 신규 커밋 없음. 기반 HEAD `3db8b8af434e824f664f72f4a31957a8afa9f00d`, 작업 트리 변경 상태

## 확인한 결과

| 대상 | 실제 결과 | 인수 범위 |
|---|---|---|
| attacker eth0 | `10.77.20.20/24`, default `.20.1`, 신규 gateway→`.20.20:22` SSH | 주소·접속 단위 PASS |
| victim ens33 | `10.77.30.20/24`, default `.30.1`, 신규 gateway→`.30.20:22` SSH | 주소·접속 단위 PASS |
| Windows VMnet10 if10 | `.10.10/24`의 유일한 인터페이스 소유자. Active/Persistent 양 store, Active Preferred | Host05 finalized PASS |
| Windows 반환 경로 | `.20.0/24`, `.30.0/24` 각각 양 store에서 if10/next hop `.10.1`/metric50 | 정확한 두 경로만 |
| Windows→gateway/sensor | 실제 source `.10.10`으로 각각 `.10.1:22`, `.10.20:22` 신규 SSH 인증, exit0 | 관리 경로 PASS |
| sensor/victim→Windows | 각각 `.10.10:1514/1515` 연결과 고정 marker 수신, 총4개 요구 시험 | 네트워크 도달만 PASS; Wazuh 연동 아님 |
| canonical gateway final | finalized/current=final/armed=false, owned timer/service inactive·PID0, 선정 차단7개와 신규 관리 SSH·Lab ping3/3·TCP22 | 해당 정책·시점의 선정 시험 PASS |

끝점 보고서의 `state.network`는 **변경 전** `.50/.100`을 보존한 snapshot이다. 현재 `.20`은 보고서 `commands`의 실제 최종 `ip -j address show` 출력과 신규 SSH 증거에서 추출했다. 이전 snapshot을 현재 값으로 바꾸거나 덮어쓰지 않았다.

음성 시험은 attacker→gateway/sensor MGMT SSH 및 host1514 세 개, victim→gateway/sensor SSH·기존 manager`.10.30:1514`·host SSH 네 개다. Timeout만으로 차단을 인수하지 않고 같은 관측 창의 named deny counter 증가와 대조했다. 재전송·기존 통신이 섞일 수 있어 counter 증가량을 각 시험의 정확한 패킷 수로 주장하지 않는다. 내부 HTTPS 등 다른 허용 포트를 모두 실제 시험했다고 확대하지 않는다.

Host05는 정확한 관리 IP·수신 인터페이스·source`.10.20/.30.20`·TCP1514/1515의 소유 Windows 수신 규칙을 보존한다. 임시 listener 종료는 helper finalization 경로의 근거이며 별도 종료 후 socket inventory 시험은 아니다. 총 accepted connection7개를 요구 시험4개와 동일시하지 않는다. Agent retarget·Wazuh 배포·이벤트 전달은 검증하지 않았다.

## 실패·복구 이력 보존

- **Attacker:** 주소 적용 뒤 route 목록 순서와 빈 `systemctl list-jobs` JSON 처리에서 검증기가 실패했다. 원본 BLOCKED와 reconciliation을 보존했다. 후속 검증 완료는 설정 재적용·기한 연장 없이 finalized/armed=false를 확인했다.
- **Victim R02:** 자동 원복은 **FAIL**이었다. native systemd-network 소유권을 반영한 metadata recovery와 이전 주소 신규 SSH 복구는 별도 **PASS**다. 이 실패를 지우지 않고 R03에서 canonical 주소와 generated unit metadata·owned unit 정리를 검증했다.
- **Host03:** 실제 쓰기 전 staged에서 중단했다. raw IP/route 차분은 모두0인데 Windows PowerShell5.1의 JSON 배열 객체 비교가 false positive를 냈다. 원본 result/first-mismatch 및 rollback BLOCKED를 그대로 보존했다.
- **Host04:** 주소 이전 후 source65에 native APIPA `169.254.154.171/16`이 생겨 보호검사가 중단했다. 실제 **rollback PASS**, rollback errors0을 별도로 기록했다.
- **Host05:** 정확히 관측한 source APIPA와 한정 Local 파생 경로만 소유한 이전 조건에서 허용했다. 최종 source65 APIPA Preferred와 target10의 단일 canonical 소유를 기록했다. 자동 구성을 끄거나 APIPA를 직접 제거하지 않았다.

## 증거 연결과 한계

[summary.json](summary.json)은 ignored 원문20개의 경로·bytes·SHA와 추출한 최소 값을 담는다. 전체 호스트 네트워크 목록, transport stdout, 사용자 경로·인증 정보는 복사하지 않는다. Host05에 기록된 두 proof SHA를 실제 원문 SHA와 대조했다.

gateway helper의 `confirmation_sha256`는 **전체 confirmation tag**의 SHA다. tag의 마지막 부분은 external proof 파일 SHA다. 전체 tag를 UTF-8로 다시 hash하여 두 역할을 각각 검증했다. 다른 문자열의 SHA를 파일 SHA와 같다고 주장하지 않는다.

이후 [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md)의 ONLINE 정책은 새 모드·정책 해시·원문으로 별도 인수한다. 여기의 canonical final snapshot을 이후 웹 모드의 현재 상태나 검증으로 승계하지 않는다. 자동 timer 만료·재부팅 후 영구성·장기 무손실도 이 단위에서 시험하지 않았다.

## Phase Result

Phase: VMware canonical 주소·관리 경로와 선정 canonical 방화벽 시험  
Status: **PASS — 위 범위 한정**

### Completed

- 끝점 canonical 주소, Windows 관리 IP 이전과 반환 경로, 신규 SSH 및 네트워크 marker 근거 연결.
- 선정 최종 방화벽 시험과 실제 counter·영구 정책 가드·owned unit 정리 근거 연결.

### Runtime Values

- attacker `.20.20`, victim `.30.20`, host `.10.10` if10; 정확한 값과 시각은 summary 참조.

### Tests / Evidence

- 기존 실제 보고서의 주소·SSH·marker4개·음성7개·ping3/3·TCP22와 원문 SHA20개를 로컬에서 검증했다.
- 이 문서 작성 중 새로운 guest/host/provider/network 시험이나 변경은 하지 않았다.

### Issues / Changes

- victim 구간의 제3자 유니캐스트를 무L3 monitor가 받는 실제 양단 PCAP은 아직 없다.
- IDS·SIEM 검증은 별도이며 기존 Agent 경로의 성공으로 승계하지 않는다.

### Git

Branch: 기존 작업 트리 유지  
Commit: 신규 없음  
SHA: `3db8b8af434e824f664f72f4a31957a8afa9f00d` (기반 HEAD)

### Gate / Next Phase

Gate: GATE-NET-01 / GATE-MIRROR-01 / GATE-WAZUH-01 / GATE-SIEM-01  
Result: **BLOCKED**  
Next Phase: 적용 모드·방화벽 선행 조건을 최신 근거로 인수한 뒤 제한된 victim/monitor 양단 ICMP PCAP·SHA·동일 unicast 대조. 성공 전 IDS 의존 작업을 진행하지 않는다.
