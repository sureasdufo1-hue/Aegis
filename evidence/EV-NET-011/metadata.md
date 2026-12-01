# EV-NET-011 — 4 VM 통제된 ONLINE 웹 출구

- Requirement: 사용자 일반 웹 접속 요구. 인터넷 공격·공개 서비스 노출 허가가 아니다.
- Design: [ADR-014](../../docs/02-architecture/ADR-014-CONTROLLED-WEB-EGRESS.md), [DESIGN-ISSUE-004](../../docs/02-architecture/DESIGN-ISSUE-004-CONTROLLED-WEB-EGRESS.md), [ADR-013](../../docs/02-architecture/ADR-013-VMWARE-WORKSTATION-PLATFORM.md).
- Implementation Phase: 기존4VM·3zone, gateway 단일 NAT 출구의 Phase6 방화벽 확장. Capture/IDS/SIEM 진행을 대신하지 않는다.
- Test / Scenario: 네 역할 각각 `example.com` DNS 해석과 신규 HTTP/HTTPS200, HTTPS 인증서 검증, 지정 private/MGMT 거부 probe와 named counter 대조, 양쪽 owned 정책·보호 상태·timer/job 확인.
- Timestamp: 최초 ONLINE finalize는 **2026-11-24 05:34:36/05:35:00 UTC**. 후속 VALIDATION·가시성 시험 뒤 ONLINE 복귀 finalize는 gateway **06:08:04 UTC**, sensor **06:08:28 UTC**다. 복귀 후 웹 probe는06:07:11–14 UTC이며 최초 aggregate에 없는 개별 probe 시각을 이 값으로 대체하지 않는다.
- Component: soc-gateway / soc-sensor의 owned inet filter, 기존 NAT, canonical soc-attacker / soc-victim.
- Expected: ONLINE의 public IPv4 TCP80/443만 추가하고 기존 관리·내부 Lab·Wazuh 경계와 sensor 무L3/forwarding0 유지.
- Actual: 4대 각각 HTTP/HTTPS200·TLS verify0, 지정 거부 집합의 timeout과 gateway private counter+6 / sensor private+2 / Attack→MGMT+2를 관측했다. 양쪽3개 hook은 policy drop이며 current=online / phase=finalized / armed=false, owned timer/service inactive·PID0·미발화 시각0·관련 job 없음이다.
- Result: **PASS — [summary.json](summary.json)의 지정된 4대 ONLINE 웹 시험과 후속 VALIDATION 차단·정책 최종화 범위만**. 전 private 주소·포트 또는 장기 가용성을 입증하지 않는다. Timeout 단독 판정이 아니며 counter 증가는 집합 단위의 상관 근거다.
- PCAP: 이 웹 단위에서 수집하지 않음. Internet 응답이나 sensor 자체 HTTPS는 제3자 victim passive delivery 증거가 아니다. 직접 on-wire NAT 변환 관측도 이 aggregate에 없다.
- Rule: gateway ONLINE `0179a20b600a2489e30bbba8fbc76e66b610236a1a75335f1c1b9e0bf86a9412`, sensor ONLINE `a20d355e224209d4efdafe8e67842e3fa1b8f608d0101f8ec50ac347102f594e`. MAIN·기존 NAT·타 table은 가드로 보존했다.
- Incident / ATT&CK: 해당 없음. 사용자가 허용한 benign 웹 접속이며 공격 기법으로 매핑하지 않는다.
- Git Commit: 이 작업에서 commit을 생성하지 않았다. 원문은 ignored runtime에 보존하고 공개본은 필터한 metadata만 포함한다.

## 원문과 판정 경계

| ignored 원문 | SHA-256 |
|---|---|
| `runtime/vmware-web-2026-11-24/online-proof.json` | `e268f62e732b7fec7f3df9612e6f23bad5f748674a2040c204e041b7dba6caf4` |
| `runtime/vmware-web-2026-11-24/gateway-web-finalize.json` | `649e58c03070a01bcf7c198b4292e2a06fec77b4ed2923294be47f88cc09635d` |
| `runtime/vmware-web-2026-11-24/sensor-web-finalize.json` | `d701d2cab6ce98ba06c87d3a18dd6e2d6f340c549d6ba6bd45587c1cbb956100` |

양쪽 finalize는 동일 `online-proof.json` SHA를 외부 시험 참조로 사용한다. Helper는 외부 시험을 독립 수행했다고 주장하지 않으며 해당 원문을 별도로 대조했다. 주소·route·MAC·서비스·타 NFT 상태의 보존 가드와 실제 nft 출력의3 drop hook을 확인했다. 동적 DNS/CDN 주소는 관측값이며 domain whitelist가 아니다.

## 후속 VALIDATION 전환

네 역할의 신규 HTTPS가 curl exit28이었고, ONLINE에서 인증서 검증·HTTP200으로 성립한 attacker의 동일 기존 소켓도 전환 후 TimeoutError였다. 당시 named `web_deny_validation` 총계는 gateway17/sensor2다. 별도 before counter가 없는 집계이므로 이를 임의의 packet-loss 수치나 per-flow delta로 바꾸지 않는다.

| ignored 후속 원문 | SHA-256 |
|---|---|
| `runtime/vmware-web-2026-11-24/validation-proof.json` | `a029e3fa49f2eab0a83bc50b6a74b8490cfc53174f76df06a4d33ce02a29853f` |
| `runtime/vmware-web-2026-11-24/gateway-web-validation-finalize.json` | `d723799a53092f8376d9cacf1f32f8729b0bd6b50f793702c7b41d3497e4cf1e` |
| `runtime/vmware-web-2026-11-24/sensor-web-validation-finalize.json` | `82c2f30fe2b7530ed831d6822f016edb2ba9de18802c117076c25cf18dec580c` |

gateway는05:59:03 UTC, sensor는05:59:28 UTC에 current=validation/phase=finalized/armed=false와 owned unit inactive·미발화를 확인했다. 이 시점의 웹 출구는 시험을 위해 의도적으로 닫았다. 이 이력은 아래의 ONLINE 복귀와 구분한다.

## 최종 ONLINE 복귀

**최신 실측 모드는06:08:28 UTC 기준 양쪽 ONLINE / finalized / armed=false다.** 복귀 후06:07:11–14 UTC에4대 각각 canonical source의 신규 HTTPS200·TLS verify0를 확인하고, gateway06:08:04/sensor06:08:28 UTC에 owned unit 정지·미발화와 관련 job 부재를 검증했다. 복귀 정책 SHA는 최초 ONLINE과 동일하다. 지정 private/MGMT 거부 시험은 최초 ONLINE의 근거이며 복귀 뒤 반복했다고 주장하지 않는다.

| ignored 복귀 원문 | SHA-256 |
|---|---|
| `runtime/vmware-web-2026-11-24/online-restoration-proof.json` | `13a89c4d600ecb1e44541a0009f33d61e72278c60f49d33775c6263bcf97b186` |
| `runtime/vmware-web-2026-11-24/gateway-web-online-restore-finalized.json` | `b30ae1d80392b86544c0d9ca8c675c95b36b664894a0f6b7049d8f6af16f967d` |
| `runtime/vmware-web-2026-11-24/sensor-web-online-restore-finalized.json` | `3d03bf7b7afe3bc05c59851e4c532d92e32ac9a013f57b19f101d6398c069f63` |

VALIDATION 당시 수행한 canonical ICMP3왕복의 패시브 PCAP 인수는 [EV-MIRROR-001](../EV-MIRROR-001/metadata.md)의 별도 근거다. 웹 복귀 성공을 그 수집 시점이나 모드로 소급하지 않는다.

실제 자동 원복 만료·재부팅 복구·모든 기존 세션 철회는 이 증거의 PASS 범위가 아니다. **GATE-FW-01 / GATE-NET-01 / GATE-MIRROR-01 및 IDS/SIEM/E2E는 이 증거로 자동 승격하지 않는다.** 패키지 설치와 재확인은 [EV-HOST-015](../EV-HOST-015/metadata.md), 실행 이력은 [WEB 실행 기록](../../docs/04-deployment/CONTROLLED_WEB_EGRESS_EXECUTION_2026-11-24.md)을 따른다.
