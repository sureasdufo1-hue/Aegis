# DESIGN-ISSUE-004 — 통제된 일반 웹 접속과 검증망 격리

Date: 2026-11-24 (Asia/Seoul)  
Status: **BLOCKED — 구현·실측 전**  
Decision: [ADR-014](ADR-014-CONTROLLED-WEB-EGRESS.md)의 제한된 요구·설계 결정은 ACCEPTED. 실제 정책·접속·모드 전환은 NOT VERIFIED.  
Authority: 접속 목적을 확인한 질문에 대한 사용자 직접 답변 **“일반 웹 접속도 필요”**.

## Original Design

[AGENTS.md](../../AGENTS.md)의 Default Deny, Attack→MGMT ANY 거부, Victim→승인 Host Wazuh1514/1515만 허용, 무L3 passive sensor와 [ADR-013](ADR-013-VMWARE-WORKSTATION-PLATFORM.md)의 기존 VMware4VM·3zone를 유지한다. [기존 D 변경 검토](../04-deployment/VMWARE_DEFAULT_DENY_CHANGE_REVIEW_2026-11-24.md)는 DNS/NTP 등 특정 의존성만 허용했다. 임의 public TCP80/443 허용은 기존 정책의 완료 조건이 아니었다.

## Observed Problem / Root Cause

사용자가 일반 웹 접속을 명시적으로 요구했다. 내부 연결과 특정 DNS/NTP 성공만으로 일반 HTTP/HTTPS 접속이 성립한다고 판정할 수 없다. [EV-NET-009](../../evidence/EV-NET-009/metadata.md)의 gateway NAT NIC `ens33=192.168.111.140/24`, default via `192.168.111.2`, 제한된 DNS/NTP 응답은 관측 사실이다. **일반 웹 접속 성공을 관측한 증거가 아니다.**

일반 웹을 위해 VM에 NAT NIC를 추가하거나 Attack/MGMT를 연결할 필요는 없다. 기존 gateway의 단일 NAT 출구를 사용하되, 현재의 인터넷 출구 거부 정책에 명시적 예외와 시험 모드가 필요하다. 진행 중인 canonical 주소·관리 경로 이전의 성공 여부를 이 문서로 확정하지 않는다. 끝점 복구·관리 접속이 안정화되기 전에 이 변경을 함께 적용하지 않는다.

## Proposed Change

| 모드 | 허용과 제한 |
|---|---|
| ONLINE | 승인 canonical attacker`10.77.20.20`, victim`10.77.30.20`, sensor`10.77.10.20`와 gateway 자체에 한해 기존 NAT 출구의 public IPv4 TCP80/443 허용. 실제 source/interface와 반환 흐름을 제한한다. |
| VALIDATION | 일반 웹 출구를 닫은 공식 공격·캡처 시험 모드. 기존 웹 established 연결도 차단하고 내부 Lab 트래픽·필수 관리·승인 Wazuh 경로는 별도 최소 정책으로 유지한다. |

인터넷 출구에서 private/link-local/loopback/CGN/multicast/reserved 목적지를 차단하여 Windows·물리 LAN·VMware NAT 관리 주소로의 우회를 막는다. 기존 gateway의 정확한 NAT DNS/DHCP 예외는 포트·상대·interface로 분리한다. 목적지 예외를 모든 private 대역 허용으로 확대하지 않는다. DNS는 실제 검증한 정확한 resolver/53 UDP·TCP만 사용하며 후보·시험·원복의 구체적 조건은 ADR-014를 따른다.

## Requirement / Security Impact

일반 웹 요구를 수용하며 격리를 폐기하지 않는다. gateway 라우팅·기존 NAT·4VM·3zone·고정 주소·센서 역할·버전 pin은 유지한다. NIC 추가, bridge/ICS, VMnet reset, 새 proxy/VM, 외부 inbound 또는 port forwarding을 도입하지 않는다. 웹 포트 허용은 외부 scan·공격·악성코드 실행·허니팟 공개 허가가 아니다.

임의 도메인/CDN을 지원하는 IP 기반 웹 출구이므로 정적 도메인 whitelist나 HTTPS 내용 검사로 주장하지 않는다. TLS 복호화 장치를 추가하지 않으며 DNS/flow/TLS metadata도 실제 관측한 필드만 기록한다. QUIC/UDP443·임의 포트·IPv6 웹 출구·자동 패키지/고정 버전 업그레이드는 추가하지 않는다.

## Test / Evidence Impact

설계 문서와 `nft -c`만으로 웹 또는 firewall gate PASS를 만들지 않는다. ONLINE의 신규 benign HTTPS·NAT/counter와 private/MGMT 거부, VALIDATION의 신규·기존 웹 연결 차단을 각각 실측해야 한다. 모드·정책 SHA·시각·source/interface·상대 IP·명령 원문·named counter·원복 대상과 owned timer/service/job 상태를 연결한다. DNS/NTP의 기존 PASS와 신규 웹 시험을 분리한다.

공식 탐지/PCAP 시험은 VALIDATION 모드가 실제 확인된 후 수행한다. 웹 성공이나 gateway PCAP만으로 sensor의 제3자 victim unicast 가시성, Suricata 탐지 또는 Wazuh 통합을 PASS로 올리지 않는다. TLS 암호문을 공격 payload 가시성으로 해석하지 않는다.

## Migration / Rollback

새 정책은 현재 안정화된 주소·경로·보호 파일·owned table·기존 NAT의 fresh 원문/해시를 바탕으로 별도 run에서 준비한다. 이전 frozen helper·실패 기록을 수정하지 않는다. 후보 문법·격리 semantic 검사와 정확한 persistent aggregate 검사 후에만 검토된 owned 차분을 적용한다. 변경 전에 독립600초 원복을 활성 검증하고, 관리 신규 접속·허용/거부 시험 후에만 해제한다.

원복은 직전 검토된 모드의 정확한 owned 정책·include 차분으로 제한한다. 전체 ruleset flush, broad ACCEPT, 전체 conntrack 삭제, VM/IP/route/IDS/Agent 변경으로 원복하지 않는다. 자동 만료·영구 저장·재부팅 복구는 각각 시험한 경우에만 PASS다.

Gate: **GATE-FW-01 / GATE-NET-01 / GATE-MIRROR-01 BLOCKED**. 현재 문서의 요구·설계 결정은 기존 gate를 해소하지 않는다. 후속 구현은 [ADR-014의 수락 시험](ADR-014-CONTROLLED-WEB-EGRESS.md#수락-시험과-원복)을 따른다.
