# EV-REPO-006 — 신규 VM 설치 미디어 SHA 검증 가드

Evidence ID: EV-REPO-006  
Requirement: AGENTS.md 6/9/15/17/28; 승인 Ubuntu Server 22.04.5 / Kali 2026.2 기준 유지  
Design: 기존 VM 보존, 신규 VM만 선택된 승인 ISO 연결  
Implementation Phase: Phase 1 / Phase 3 배포 소스 안전성  
Test: 모킹된 provisioning·orchestration·approved-profile pytest 및 PowerShell AST  
Scenario: 올바른 파일명 아래 다른 OS ISO가 있는 실제 발견의 회귀 방어  
Timestamp: 2026-11-24T08:11:02+09:00 ~ 08:12:05+09:00  
Component: infrastructure/hyper-v/03_provision_vms.ps1  
Expected: 선택 ISO SHA 불일치·조회 불능은 생성 전 중단; 기존 VM 무변경  
Actual: 관련 통합 89 passed, exit 0, 실행 전후 소스 SHA 동일  
Result: 소스 검증 PASS; runtime gate BLOCKED  
PCAP / Rule / Incident / ATT&CK: 새 실측 캡처·룰·사건 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d; 신규 커밋 없음

## Phase Result

Phase: 신규 VM 미디어 검증 방어  
Status: PASS

### Completed

- 신규로 생성할 VM이 사용하는 미디어만, 모든 생성 작업 전에 고정 공식 SHA-256으로 검증한다. SHA 불일치는 FAIL, 조회 오류나 Algorithm/Hash/Path 불완전은 BLOCKED다.
- 정확한 기존 VM만 있거나 Preview/WhatIf이면 미디어를 읽지 않는다. 필요 없는 다른 OS 미디어도 검사하지 않는다.
- 기존 VM/DVD/디스크/Saved/체크포인트를 변경하거나 새 I: 경로로 자동 재지정하지 않는다. 미디어 없는 hardware-only 구성 검사를 OS 설치·부팅 PASS로 확대하지 않는다.
- checksum 출처는 고정 공식 URL로 기록했다. 소스 자체에서 네트워크 조회·다운로드·버전 업그레이드를 하지 않는다.

### Runtime Values

이 시험의 입력은 SYNTHETIC provider/ISO hash fixture다. 실제 C: Ubuntu 불일치·Kali 일치·새 I: Ubuntu 확보의 RUNTIME 검증은 별도 [EV-HOST-013](../EV-HOST-013/metadata.md)이다. 모킹된 잘못된 Ubuntu digest 사례는 그 실제 관측 digest를 재현한다.

### Tests

| 범위 | 결과 | 제한 |
|---|---|---|
| provisioning 파일 단독 | 43 passed / 30.04s / exit 0 | 아래 89개에 포함되므로 합산하지 않음 |
| provisioning + orchestration + approved-profile | 89 passed / 61.93s / exit 0 | 실제 Hyper-V·ISO hash provider는 모킹 |
| source freeze | 실행 전후 5파일 SHA 동일 | 원문·명령·정확한 시간은 원장 참조 |

잘못된 digest, 정상 Ubuntu/Kali, 불완전 hash metadata, 미사용 media 무조회, 기존 VM 보존, Preview/WhatIf 및 orchestration의 수동 경계를 검증했다. Narrow source test는 실제 VM 생성·설치·부팅·패킷 가시성의 증거가 아니다. 이전 [EV-REPO-005](../EV-REPO-005/metadata.md)의 201개 및 EV-REPO-004의 497개 결과는 각각 당시 SHA 스냅샷 범위로 유지한다.

### Evidence

[validation-results.json](validation-results.json)에 실행 명령·결과·원문 SHA·시험 당시 소스 SHA·공식 checksum 관측의 원문 SHA를 연결했다.

### Issues

현재 Hyper-V 7NIC 미연결·HOST Storage BLOCKED·guest OS/부팅 미검증은 이 코드 수정으로 해결되지 않는다. 미디어 서명 검증은 NOT VERIFIED다. 게이트를 자동 통과시키지 않는다.

### Changes

배포 소스·해당 테스트·검증 계약/증거 문서를 보완했다. 이 시험에서 실제 ISO hash 읽기·Hyper-V mutation·권한 상승·VM 기동은 수행하지 않았다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d

### Gate

Gate: GATE-HOST-01 및 이후 runtime gate  
Result: BLOCKED

### Next Phase

HOST Storage의 단계별 실행·중단·복구 기준을 인수한 뒤 승인 스위치와 호스트 관리 주소를 적용하고 구성부터 재조회한다. 게스트 준비·라우팅·방화벽·mirror·tcpdump 순서를 유지한다.
