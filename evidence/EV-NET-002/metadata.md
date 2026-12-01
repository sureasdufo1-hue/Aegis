# EV-NET-002 — SSH 접속 확보와 승인/실행 환경 대조

Evidence ID: EV-NET-002  
Requirement: AGENTS.md 4/5/7/8/9/11/17/18/25/28  
Design: 승인 Hyper-V 4 VM, gateway 라우팅, passive sensor, Default Deny 유지  
Implementation Phase: WP-04 진입 조건 및 네트워크 구성 실사  
Test: SSH 읽기 조회 4대, root 방화벽 읽기 2대, 관리자 Hyper-V 수집, 기존 복구 사본 32쌍 재해시  
Scenario: 사용자 제공 SSH 정보를 이용한 실측 재개; VMnet 설정 변경 제외  
Timestamp: 2026-11-24 Asia/Seoul — [실측 원장](runtime-network-review.json)의 개별 시각 참조  
Component: Windows Host / VMware Lab 4 guest / 승인 Hyper-V 4 VM  
Expected: 승인 망·역할·격리·무IP monitor와 현재 상태의 일치  
Actual: SSH 경로 확보; 실행 VMware의 역할/주소/방화벽 불일치 및 Hyper-V 미연결 확인  
Result: BLOCKED — 전체 승인 프로파일 진입; 관측 수집과 구성 결과는 아래 구분  
PCAP / Rule / Incident / ATT&CK: 새 캡처·탐지 룰·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Phase Result

Phase: 승인 SOC 네트워크 실사 및 복원 조건 확인  
Status: BLOCKED

### Completed

- 직접 `10.77` 주소 접속을 먼저 확인했다. Gateway 주소가 호스트 자기주소로 선택되고 다른 대상은 물리망 기본 경로로 선택돼 인증 전 접속이 막혔다.
- 실행 중인 동일 gateway VM을 VMware Tools로 대조해 보조 주소 `192.168.111.140`을 발견했다. 해당 VM을 경유하는 임시 localhost SSH 포워딩으로 네 계정 모두 인증·읽기 수집에 성공했다.
- 네 게스트의 주소·라우트·forwarding·가상화 종류와 두 라우터의 nftables/iptables 상태를 읽었다. 규칙 적용·flush·reload는 하지 않았다.
- 기존 허용 범위의 관리자 읽기 전용 수집에 대한 Windows UAC를 사용자가 직접 허용했다. 같은 실행에서 9개 조회 성공과 `Administrator=true`를 확인했다.
- 기존 Hyper-V 복구 manifest가 EV-HOST-006 기록과 일치했고, 원본/사본 32쌍의 SHA-256·길이가 모두 일치했다. 복원·import·부팅은 하지 않았다.

### Runtime Values

| 항목 | 실제 관측 |
|---|---|
| SSH 게스트 | 4대 모두 VMware; 수집 명령 exit 0, guest uid 1000 |
| Gateway | MGMT+보조 관리 NIC만 존재; 내부 두 망의 next hop은 sensor `.10.20` |
| Sensor | ens33 `.10.20`, ens37 `.20.1`, ens38 `.30.1`, forwarding=1; 모두 L3 주소 보유 |
| Attacker / Victim | eth0 `.20.50` / ens33 `.30.100` |
| Gateway firewall | filter 3 chain ACCEPT / filter rule 0 / NAT MASQUERADE 3 |
| Sensor firewall | filter 3 chain ACCEPT / rule 0 |
| 승인 Hyper-V | 기존 ID의 Gen2 VM 4대 Saved; 승인 switch 0개; NIC 7개 SwitchName=null |
| Mirror flag | victim Source / sensor monitor Destination 존재하나 switch 미연결 |
| Host 자원 | 관리자 조회 당시 RAM free 20,205,004KiB, C: free 44,894,208,000bytes, I: free 87,879,196,672bytes |

메모리·용량은 당시 스냅샷이며 부팅·설치·체크포인트·Wazuh 수용 가능의 증명이 아니다. Route lookup은 선택 경로이며 실제 패킷 왕복 성공을 증명하지 않는다. 알려준 계정은 메모리상의 대화형 인증에만 사용하고 비밀번호를 명령 인자·파일·로그에 저장하지 않았다. Host key는 작업 전용 known_hosts의 최초 사용 기록이며 독립 fingerprint 검증을 했다고 주장하지 않는다.

[저장소 후속 계획](../../docs/04-deployment/STORAGE_REMEDIATION_2026-11-23.md)의 비교도 갱신했다. 기존 DRAFT 4VM 세션 모델에 대입하면 C: 23.439011GiB, free RAM 9.731007GiB가 부족하다. 단일 gateway 모델의 산술 여유는 C: 14.498489GiB / RAM 7.018993GiB이나 실행 승인이나 readiness PASS가 아니다. 실제 공간 회수·VM 중지/기동·저장소 이동은 수행하지 않았다.

### Tests

관측 수집: PASS. 기존 복구 파일 32쌍 무결성: PASS. Default Deny 구성: FAIL. 승인 Hyper-V mirror 연결 구성: FAIL. 같은 흐름 패킷 수신: BLOCKED. 코드 회귀 497 passed / 1 skipped는 [이전 소스 검증](../EV-REPO-004/full-regression.json)의 별도 범위다.

### Evidence

[runtime-network-review.json](runtime-network-review.json)에 명령 결과 집계·프로파일 비교·원본 SHA-256·로컬 경로를 기록했다. 원문은 ignored `runtime/ssh-readiness-2026-11-24/`에만 보존하며 원시 데이터·키·비밀번호를 새로 Git에 포함하지 않는다. Windows UAC 대기 중에는 같은 프로세스 handle을 기다렸으며 재실행하지 않았다.

### Issues

Blocker: 단순 SSH 접속 정보 부재는 해소됐으나, 현재 실행 환경과 승인 기준선이 다르며 승인 Hyper-V 네트워크는 단절돼 있다.  
Verified Cause: sensor가 실제 라우터, 주소 `.50/.100`, 양쪽 ACCEPT 정책, Hyper-V switch 부재·NIC 미연결.  
Required Action: [DESIGN-ISSUE-003의 다음 변경 단위](../../docs/02-architecture/DESIGN-ISSUE-003-RUNTIME-NETWORK-ROLE-DRIFT.md)를 따라 복구·관리 접속·주소 충돌·용량 조건을 먼저 해소하고 승인 기준선으로 복원한다. 현 VMware sensor부터 재주소화하거나 forwarding을 제거하지 않는다.

### Changes

운영 VM·VMnet·IP·경로·인터페이스·forwarding·방화벽·서비스·고정 버전 변경 없음. localhost-only 임시 SSH 포워딩은 수집 후 종료했고 listener 3개가 사라짐을 확인했다. 저장소에는 관측 메타데이터·설계 이슈와 후속 배포 안전 수정만 추가한다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 미커밋 작업 보존

### Gate

- GATE-HOST-01: BLOCKED — 수집 성공·사본 해시는 전체 readiness가 아니다.
- GATE-FW-01: FAIL — 관측된 VMware 양쪽 filter 기본거부 미충족. 승인 Hyper-V의 방화벽 검증은 별도다.
- GATE-MIRROR-01: FAIL — 승인 Hyper-V source/destination NIC가 스위치에 연결되지 않았다.
- GATE-NET-01: BLOCKED — 승인 흐름 tcpdump 시험을 아직 수행하지 않았다.
- 이후 IDS/SIEM/E2E 의존 gate: BLOCKED.

### Next Phase

승인 Hyper-V 구조의 복원 준비·배포 안전성 점검 후 Connectivity→Routing→Firewall→Mirror→tcpdump를 단계별로 검증한다. VMware 관측·합성 PCAP·정적 코드 시험을 승인 runtime PASS로 승계하지 않는다. **IMPLEMENTATION BLOCKED**.
