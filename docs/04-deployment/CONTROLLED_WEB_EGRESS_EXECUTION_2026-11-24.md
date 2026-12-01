# 통제된 웹 출구 — 실행 기록 2026-11-24

기준: [ADR-014](../02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [DESIGN-ISSUE-004](../02-architecture/DESIGN-ISSUE-004-CONTROLLED-WEB-EGRESS.md). [4대 웹 접속·VALIDATION 차단·ONLINE 복귀](../../evidence/EV-NET-011/metadata.md), [편의 패키지4대 설치·독립 재확인](../../evidence/EV-HOST-015/metadata.md)을 실제 원문으로 검증했다. 최신 모드는 **2026-11-24 06:08:28 UTC 기준 양쪽 ONLINE / finalized / armed=false**이며 프로젝트 전체 완료를 뜻하지 않는다.

| 실제 확인 단위 | 결과와 범위 |
|---|---|
| Gateway controller 교체 | **PASS** — 기존 transition/unarmed 상태의 원래 전체 가드, source/state 사본 보존, helper/state의 self SHA 교체와 신규 전체 가드 재검증. `network_policy_changed=false` |
| Sensor WEB 사전 상태 audit | **PASS** — `phase=staged`, `current=base`, `armed=false`. 기존 정책 hash·owned/other NFT semantic·주소/route/MAC/forwarding/passive NIC·보호 파일/서비스의 현재 가드 확인 |
| ONLINE 적용·일반 웹 | **PASS** — 4대 각각 `example.com` DNS·HTTP200·HTTPS200/TLSverify0, 지정 private/MGMT 거부·named counter. gateway05:34:36/sensor05:35:00 UTC finalized/unarmed |
| 편의 패키지 설치·재확인 | **PASS** — 4대 현재 dpkg map과 실제 APPLY-after map·raw SHA 일치, Tools/core+desktop 설치·서비스 active,05:53:24–33 UTC 신규 HTTPS200. UI 기능은 미검증 |
| 후속 VALIDATION 전환 | **PASS** — 신규 HTTPS4개와 기존 인증서 검증 소켓의 후속 packet 차단·named counter, 양쪽05:59:03/28 UTC finalized/unarmed. 이 시점의 웹 출구는 의도적으로 닫힘 |
| 최종 ONLINE 복귀 | **PASS** — 동일 ONLINE 정책으로 복귀 후06:07:11–14 UTC에4대 신규 HTTPS200/TLSverify0, gateway06:08:04/sensor06:08:28 UTC finalized/unarmed·owned unit 정지/미발화 확인 |

초기05:22:51 UTC controller 교체 이력: finalize는 owned timer/service의 정지·미발화 확인과 마지막 가드가 끝난 뒤 `armed=false`로 기록하도록 교정했다. 원본 controller `9fb8080fe0200030f9106cdf668817115ab7f144c07fd3b6936ab6ba36dc05b5`와 state는 root-private 사본으로 보존했고 신규 controller는 `94b49839822e6cce648955bdd4a5cd0102a25223ccaf9f8810a03f5744891e4f`다. 이 controller 교체 자체는 firewall final 전환·웹 허용을 수행하지 않았다. 후속 실제 적용과 구분한다.

Sensor audit는 **05:21:48 UTC**에 기존 base include `4677f6faeca526919fe306113fd09732b9706670f8cb7c56c91d88083a8e9a89`를 확인했다. WEB helper는 `359f4893a0c316b9c6f3dbd2a17050da8ef97dcd5c6040247651930da28cddcd`, generator는 `b278a1bcde97010e46592fa78ea64f2b2c61fe47e42f4dbff775d24d58ef86a4`다. ONLINE/VALIDATION의 격리 semantic이 staged state에 저장돼 있으며, 이 audit가 직접 입증하는 범위는 현재 base 정책의 가드다. `external_tests_verified_by_helper=false`와 `global_gates=BLOCKED`를 유지한다.

초기 stage 전송의 긴 base64 한 줄은 터미널 전송/표시 경로에서 손상돼 디코딩할 수 없었으므로 인수 근거로 사용하지 않는다. stage를 반복하지 않고 64자 행 단위 전송으로 **후속 audit 원본**을 회수했다. 전송 디코딩 성공과 네트워크 시험 성공을 구분한다.

## 원본 추적

초기 원문은 아래 ignored runtime에 보존한다. 후속 ONLINE/VALIDATION 원문·정책 hash·제한은 EV-NET-011, 패키지 전후 실제 변경·maintenance 실패/복원 이력은 EV-HOST-015에 연결했다.

| 원본 경로 | SHA-256 |
|---|---|
| `runtime/vmware-web-2026-11-24/gateway-controller-migration.json` | `59f62e5438339aa2a546573c640e526ca18ed29369009dd9906181fe41d94249` |
| `runtime/vmware-web-2026-11-24/sensor-audit.json` | `b0b34874624a029d9d6e7cb73b73a644e4e31391eb009a08d983c127bc653c5f` |

## 남은 실행과 게이트

ONLINE에서 관측한4대 HTTP/HTTPS 성공과 지정 거부 집합을 EV-NET-011에 기록했다. Timeout만으로 거부를 판정하지 않고 gateway private+6/sensor private+2/Attack→MGMT+2 counter와 대조했다. 직접 on-wire NAT 변환 capture나 모든 private 목적지·포트를 시험한 것으로 확대하지 않는다. 편의 도구는 실제 계획과 전후 dpkg delta를 검증했고, 누락된 Victim console envelope는 재설치 없이 보호 결과를 회수해 독립 확인했다.

후속 VALIDATION에서는 신규 HTTPS4개 curl exit28, 기존의 동일 인증서 검증 소켓 TimeoutError, gateway/sensor named deny 총계17/2를 확인했다. 두 모드는 정적 domain whitelist가 아니며 passive TLS payload 가시성을 보장하지 않는다. 자동 원복 만료·재부팅 복구·desktop 연동 기능은 미검증이다.

패시브 시험 뒤 **06:08:28 UTC 기준 양쪽 ONLINE finalized/unarmed로 복귀**했다. `online-restoration-proof.json` SHA `13a89c4d600ecb1e44541a0009f33d61e72278c60f49d33775c6263bcf97b186`의4대 신규 HTTPS200/TLSverify0를 대조했다. 두 finalize 원문 SHA는 [EV-NET-011](../../evidence/EV-NET-011/metadata.md)에 연결했다. 복귀한 정책 SHA는 최초 ONLINE과 동일하며, private/MGMT 거부 probe를 복귀 후 반복한 것으로 기록하지 않는다.

VALIDATION 당시 완전한6개 제3자 unicast frame을 양단 원본 PCAP으로 대조한 결과는 [EV-MIRROR-001](../../evidence/EV-MIRROR-001/metadata.md)의 별도 인수다. 그 증거의 GATE-NET-01/GATE-MIRROR-01 PASS는 canonical ICMP3왕복 범위에 한정한다. WEB/패키지 설치만으로 이 gate나 **IDS/SIEM/E2E를 승격하지 않는다**.
