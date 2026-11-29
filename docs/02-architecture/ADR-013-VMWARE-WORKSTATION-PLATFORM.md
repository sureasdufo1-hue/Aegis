# ADR-013 — 기존 VMware Workstation Lab 사용

Date: 2026-11-24 (Asia/Seoul)  
Status: **ACCEPTED — 하이퍼바이저 선택에 한정**  
Decision authority: 이번 대화의 사용자 직접 지시  
Implementation / packet visibility: **NOT VERIFIED**

사용자 결정: “하이퍼 v 를 하지 말고, Vm workprostation 으로도 충분히 가능하잖아”. 이 지시에 따라 Hyper-V 구축·VM 재개 준비를 중단하고 기존 VMware Workstation 환경을 사용한다. 하이퍼바이저 선택을 다시 승인받는 절차는 추가하지 않는다. 이 결정은 주소·센서 역할·SIEM 변경까지 일괄 승인한 것으로 확대하지 않는다.

## 대체하는 기준

- AGENTS.md §1/4/5/6/8/26 및 기존 HLD/LLD/구현계획의 **Hyper-V 전용 배치·vSwitch·capture 명령과 Phase 2 구현**을 VMware 구현으로 대체한다. HLD의 ADR-005 Network Isolation 및 ADR-006 Capture Method에서 Hyper-V를 전제한 구현 부분도 이 범위에서 대체한다.
- Host platform: Windows + **VMware Workstation Pro**. 현재 설치 파일 메타데이터는 **17.5.2 build-23775571**이다. 새 설치·업그레이드를 수행하지 않는다.
- 기존 VMware `soc-attacker`, `soc-gateway`, `soc-victim`, `soc-sensor`를 재사용한다. Hyper-V GUID를 VMware VM 식별자로 재사용하지 않는다. 현재 VMX 경로·MAC·segment ID는 런타임 기록에서 발견한다.
- primary capture의 요구는 **victim 구간의 동일 트래픽을 무L3 수동 sensor NIC가 수신하는 것**이다. VMware의 구체적인 전달 방식은 tcpdump 검증 전 **NOT VERIFIED**다. Workstation을 vSphere VDS나 Hyper-V port mirroring과 같은 기능이라고 표기하지 않는다.
- Hyper-V 스크립트·VM·스위치·복구 사본·과거 실측은 역사 자료로 보존한다. Hyper-V의 기동/설치/추가 구성을 계속하지 않으며, 이 결정만으로 기존 객체 삭제·Windows 기능 해제·재부팅을 실행하지 않는다. Docker/WSL2 의존성을 임의 변경하지 않는다.

## 유지하는 설계와 게이트

3개 zone `10.77.10/20/30.0/24`, 네 역할, gateway의 라우팅·Default Deny 경계, sensor의 관리 NIC/무L3 monitor 분리, passive IDS 우선 원칙을 유지한다. Suricata8.0.6/AF_PACKET, Snort3.12.2.0/libDAQ3.0.27/offline, Wazuh4.14.7/Docker single-node, ATT&CK19.2도 유지한다. 다섯 번째로 관측된 기존 `soc-siem`은 이 결정으로 승인 배치에 편입하거나 중지·삭제하지 않는다.

Connectivity→Routing→Firewall→capture delivery→sensor tcpdump→IDS→EVE→Wazuh 순서와 객관적 증거/PASS 요건을 유지한다. Hyper-V PS flag 검사를 실행하는 대신 VMware 실제 전달을 검증한다. Guest promiscuous flag, 같은 LAN segment, 설치된 패키지, VMware Tools 주소 응답만으로 NET/MIRROR를 PASS로 만들지 않는다. ARP 이후 **sensor 자신이 목적지가 아닌 victim 유니캐스트**의 같은 흐름을 victim/monitor 양쪽에서 대조하고 PCAP·SHA를 확보해야 한다.

고정 IP의 기존 목표 attacker`.20.20`/victim`.30.20`과 사용자 제공 현재 접속 주소 `.20.50`/`.30.100`의 차이는 **미결**이다. 이번 하이퍼바이저 결정만으로 주소 기준을 변경하거나 기존 `.50→.100` 관측을 `.20→.20` gate PASS로 해석하지 않는다. 현재 주소는 진단 대상 식별에 사용하며, 실제 변경 전 별도 주소 결정을 기록한다.

## 실제 확인과 남은 차이

[EV-HOST-014](../../evidence/EV-HOST-014/metadata.md)에서 대상4VM의 실행 목록, VMX 해시·NIC 구성, 세 개의 서로 다른 private network segment(PVN) ID를 확인했다. 이 세그먼트는 VMnet10 설정과 혼동하지 않는다. 표시 이름은 VMX ID만으로 발명하지 않는다.

현재 NIC 배치는 gateway2(NAT+관리 segment), sensor3(관리/공격/피해), attacker/victim 각1이다. 목표의 gateway 라우팅 전담·sensor 수동 역할과 아직 다르다. 이전 SSH 관측의 sensor forwarding/IP·ACCEPT 정책은 재조회하고 교정해야 하며 이번 문서로 해결됐다고 표시하지 않는다. 관리 접근 경로와 host SIEM 바인딩도 VMware 기준으로 검증해야 한다.

Workstation이 다중 NIC·host-only·LAN segment를 지원한다는 근거는 [공식 Workstation17 가이드](https://techdocs2-prod.adobecqms.net/content/dam/broadcom/techdocs/us/en/pdf/vmware/desktop-hypervisors/workstation/vmware-workstation-pro-17-0.pdf)다. 이 문서는 현재 Windows 호스트에서 제3자 victim 유니캐스트가 sensor에 항상 전달된다는 시험 결과를 대신하지 않는다.

## 다음 실행과 원복 경계

기존4VM/segment를 유지하고 게스트 경로·라우팅·방화벽·monitor 상태를 읽는다. 관리 접속을 보존한 역할 교정과 실제 패킷 가시성 검증을 다음 변경 단위로 구체화한다. VMnet 일괄 초기화·전체 VM 재구축·기존 디스크 이전·sensor IP부터 즉시 제거하는 조치는 하지 않는다. 변경마다 전후 값·정확한 개별 원복을 기록하며 원복 명목의 VM/디스크/스냅샷 삭제는 금지한다.
