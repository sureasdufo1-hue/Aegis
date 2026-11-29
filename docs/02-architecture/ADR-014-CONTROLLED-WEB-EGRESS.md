# ADR-014 — 기존 gateway를 통한 통제된 웹 출구

Date: 2026-11-24 (Asia/Seoul)  
Status: **ACCEPTED — 일반 웹 요구와 기존 단일 gateway 출구의 제한된 설계 결정**  
Decision authority: 사용자의 명시적 답변 **“일반 웹 접속도 필요”** 및 기존 gateway 라우팅·NAT 재사용 범위.  
Implementation / web connectivity / mode switching: **NOT VERIFIED**  
Issue: [DESIGN-ISSUE-004](DESIGN-ISSUE-004-CONTROLLED-WEB-EGRESS.md)

## 결정과 변경 범위

일반 웹 접속을 승인 요구에 포함하고 **기존 gateway의 NAT NIC 한 곳**을 출구로 사용한다. [ADR-013](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 VMware4VM·3zone, gateway 라우팅 경계, sensor passive/무L3/forwarding0, fixed IP와 pinned 버전은 유지한다. 추가 NIC·VM·bridge·ICS·proxy·하이퍼바이저 전환·inline IPS는 도입하지 않는다.

이 결정은 AGENTS.md의 Default Deny를 기본 정책으로 유지하면서 명시적인 일반 웹 출구 예외를 추가한다. 기존 구현계획·방화벽 문서의 DNS/NTP 전용 출구 해석은 아래 두 모드로 확장한다. 공격 활동의 외부 대상 허가는 변경하지 않는다. 구체적인 nft 후보·정책 SHA·persistent 구성·모드 동작은 실측 전 미검증이며, 이 ADR의 ACCEPTED를 runtime PASS로 사용하지 않는다. 같은 웹 요구의 확인 질문을 다시 추가하지 않는다.

## ONLINE / VALIDATION

| 대상·기능 | ONLINE | VALIDATION |
|---|---|---|
| attacker`.20.20`, victim`.30.20`, sensor`.10.20` | 각 실제 zone NIC에서 gateway NAT 출구로 public IPv4 TCP80/443만 | 일반 웹 거부. 기존 established 웹 흐름도 철회 |
| gateway 자체 | 실제 NAT NIC/source에서 public IPv4 TCP80/443만 | 동일하게 웹 거부 |
| DNS | 검증한 정확한 resolver의 UDP/TCP53만 | 시험에 필요한 동일한 최소 DNS 정책만. 웹은 계속 거부 |
| 내부 경계 | Attack→MGMT ANY 거부, Victim→Host`.10.10:1514/1515` 외 MGMT 거부 | 동일 |
| 센서 | MGMT 경로만 사용. monitor 무IPv4/IPv6·forwarding0 | 동일. 공식 탐지/PCAP 시험 모드 |

VMware 출구에서 관측된 gateway는 `ens33=192.168.111.140/24`, default via `192.168.111.2`다([EV-NET-009](../../evidence/EV-NET-009/metadata.md)). 기존 NAT를 보존하고 source NAT/반환 경로를 새로 검증한다. 이 주소·NIC와 과거 DNS/NTP 성공만으로 웹이 이미 동작한다고 주장하지 않는다. 변경 시점에는 MAC·주소·경로를 재확인한다. 미승인 다섯 번째 VM이나 과거 `.50/.100`을 웹 허용 source에 자동 추가하지 않는다.

gateway의 forward/output뿐 아니라 sensor 자체의 owned output DROP 정책도 필요한 최소 차분을 검증한다. 웹 허용을 기존의 포괄적인 zone→NAT 차단보다 앞에 두되, spoof·관리 경계·비공개 목적지 차단을 먼저 집행한다. 모든 hook의 기본 drop과 타 table/NAT를 유지한다.

## 인터넷과 내부 관리망의 경계

웹은 **public IPv4 목적지**에 한정한다. 인터넷 출구 경로에서 다음 보수적 제외 집합을 먼저 거부한다. 기존 내부 Lab/Wazuh 경로에 이 집합을 일괄 적용하지 않는다.

```text
0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24,
192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15,
198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4
```

이는 private·공유·loopback·link-local·문서화·benchmark·multicast·예약 대역을 보수적으로 제외하는 초기 정책이다. 최신 모든 미할당 주소/안전한 사이트를 완전 분류한 목록으로 주장하지 않는다. 구체 후보는 [IANA IPv4 특수 주소 등록부](https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry.xhtml)와 [멀티캐스트 등록부](https://www.iana.org/assignments/multicast-addresses/multicast-addresses.xhtml)를 대조한다.

따라서 NAT Host`192.168.111.1`, Windows/물리 private LAN, 다른 관리 서비스는 웹 예외로 열리지 않는다. DHCP와 gateway의 실제 NAT DNS`192.168.111.2:53`는 필요한 정확한 interface·peer·protocol로 별도 유지한다. guest의 외부 DNS 후보는 응답을 실측한 `8.8.8.8/32:53 UDP/TCP`이며 실제 source별 시험이 필요하다. 과거 `1.1.1.1` timeout을 성공으로 바꾸거나 미검증 resolver/대역을 추가하지 않는다. resolver 설정을 조용히 덮어쓰지 않는다.

Attack→MGMT와 Victim의 비허용 MGMT 차단은 `ct established`보다 앞에 둔다. VALIDATION 전환의 웹 차단도 NAT 출구의 해당 web tuple 양방향에서 established 허용보다 먼저 집행하여 기존 연결이 남지 않게 한다. 승인 내부 HTTPS/SSH·Agent 흐름까지 차단하는 전역 TCP443 거부나 전체 conntrack flush는 사용하지 않는다. conntrack state와 original/reply tuple의 의미는 [nftables 공식 문서](https://wiki.nftables.org/wiki-nftables/index.php/Matching_connection_tracking_stateful_metainformation)를 기준으로 검토한다.

## 범위와 가시성 한계

일반 사이트/CDN 주소는 변할 수 있다. 이 정책은 정적 domain whitelist가 아니며 TCP80/443만으로 실제 응용이 안전한 웹인지, DoH/터널이 없는지 보장하지 않는다. TLS payload를 passive Suricata가 평문으로 본다고 주장하지 않는다. flow·DNS·TLS metadata는 실제 보인 필드만 기록하며 SNI·URL·내용의 가시성을 가정하지 않는다. 복호화 proxy/인증서 인프라는 추가하지 않는다.

QUIC/UDP443, 임의 외부 포트, IPv6 웹 출구, 외부 inbound/DNAT/허니팟 공개는 포함하지 않는다. 기존 DNS/NTP/DHCP·관리 예외는 해당 필요성과 조건을 따로 검증한다. 웹이 열려도 Suricata8.0.6·Snort3.12.2.0·libDAQ3.0.27·Wazuh4.14.7 pin, 자동 업그레이드 금지와 인터넷 공격 금지를 유지한다. IDS/SIEM 배포 순서를 앞당기지 않는다.

## 수락 시험과 원복

1. 끝점 주소·관리 경로·접속 복구가 안정화된 뒤 fresh 설정/원문/SHA·mode·주소/route/MAC·owned 정책·기존 NAT를 보존한다. ONLINE/VALIDATION 후보와 전환 원복 대상의 모드·SHA·시각을 고정한다. `nft -c`, 격리 semantic 검사, persistent aggregate 검사를 통과한 후보만 사용한다. 전체 ruleset flush나 live main/service reload로 적용하지 않는다.
2. 정확한 owned 차분의 독립600초 원복을 먼저 등록하고 **실제 timer active/waiting·service 미발화**를 확인한다. 원복은 직전 검토된 정책·persistent 차분만 복구하며 broad ACCEPT·타 table/VM/IP/route 변경을 하지 않는다. 기한 연장으로 실패를 숨기지 않는다.
3. ONLINE에서 각 허용 source의 신규 benign HTTPS 요청을 알려진 공식 사이트 한 곳에 한정해 시험한다. 인증서 검증을 유지하고 credential/cookie 없는 작은 HEAD/GET, 실제 해석 IP·반환 응답·source NAT·named counter를 기록한다. 공개 scan/공격이나 무제한 다운로드를 하지 않는다. 단순 TCP 연결과 HTTPS 응답을 구분한다.
4. 소유·승인된 Lab/Host의 정확한 시험 대상에서 private/NAT 관리/MGMT 거부와 named drop counter를 대조한다. 공격망→MGMT ANY, victim→Host1514/1515 외 거부, monitor 무L3·forwarding0을 재검증한다. DNS 성공이나 응답 timeout만으로 해당 경계를 PASS로 판정하지 않는다.
5. VALIDATION으로 전환하여 새 HTTP/HTTPS 연결과 **전환 전 실제 established로 확인한 웹 세션**의 후속 패킷 차단을 검증한다. server가 먼저 닫은 세션을 철회 성공으로 세지 않는다. 모드 차단이 실패하면 공식 공격·캡처 시험을 시작하지 않는다. ONLINE으로 되돌리는 원복 timer가 armed인 동안에도 공식 시험을 시작하지 않는다. 기존 관리·허용 내부 Lab 통신은 새 연결로 재시험한다.
6. 신규 관리 SSH·허용/거부 시험·정책/타 table/보호 파일 정합성 후에만 영구 저장과 timer 해제를 완료한다. timer/service inactive·PID0·미발화 timestamp·관련 job0을 확인하고 실패 원문을 보존한다. 실제 자동 만료·영구 파일 원복·재부팅은 별도로 시험하기 전 NOT VERIFIED다.

웹 단위의 PASS는 해당 mode/source/시각/정책 해시에 한정한다. sensor의 동일 victim unicast와 PCAP·SHA를 확보하기 전 **GATE-NET-01 / GATE-MIRROR-01 BLOCKED**, canonical 정책과 관리 경계 검증 전 **GATE-FW-01 BLOCKED**다. 웹·문법·DNS 성공으로 이 gate나 Wazuh/E2E를 승격하지 않는다. 공식 탐지 증거에는 VALIDATION 모드의 SHA·시각을 연결한다.
