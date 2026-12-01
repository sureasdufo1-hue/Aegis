# EV-HOST-003 — 관리자 Hyper-V 조회·저장소·VMnet10 의존성

> 후속: [EV-HOST-004](../EV-HOST-004/metadata.md)에서20:38 KST 기준 체크포인트4개·8개 VHD 시작점의 Test-VHD=True를 확인했다. VMnet10 inventory 인코딩을 보완해11/11을 확인했고 최신 C: 여유는36.9947GiB다. 아래 내용과 validation-summary의 해시는 이 EV-HOST-003 수집/검증 당시 스냅샷이며, 이후 보완된 항목을 계속 미검증으로 재사용하지 않는다. Saved/백업 복구 및 HOST/NET 게이트는 여전히 미충족이다.

| Field | Value |
|---|---|
| Evidence ID | EV-HOST-003 |
| Requirement | AGENTS.md 4/5/7/8/9/17/18/25/27; 사용자 요청: 관리자 문맥의 읽기 전용 Hyper-V·저장소·VMnet10 확인 |
| Design | 승인 Hyper-V 4 VM / 3 vSwitch / 고정 CIDR·주소 / 무IP 센서 유지 |
| Implementation Phase | WP-03 후속 / Phase 0 Host Readiness 실사. 구성 전환 미실행 |
| Test | 일회성 관리자 조회11건, 알려진 저장소·VMware 설정 메타데이터 조회, 수집기/미러 판정 회귀검증 |
| Scenario | 비관리자 조회 제한을 보완하고 기존 상태를 보존하면서 실제 차이를 확인 |
| Timestamp | 관리자 조회 2026-11-23T19:57:23.5812898+09:00 ~ 19:57:45.2334854+09:00. 개별 관측 시각은 각 JSON 참조 |
| Component | Windows / Hyper-V / Lab 디스크 / host VMnet10 / 알려진 VMware inventory |
| Expected | 관리자 읽기 권한·실제 구성·전환 의존성을 객관적 결과로 구분 |
| Actual | Hyper-V Enabled; 승인 VM4대 Saved; 승인 vSwitch3개 없음; Lab NIC7개 모두 단절; Differencing AVHDX4개와 부모 VHDX 존재; C: free40.0911GiB; VMnet10=10.77.10.1/24 의존성 일부 미확인 |
| Result | BLOCKED — 실사 수행 성공과 호스트/네트워크 준비 게이트를 구분 |
| PCAP | 해당 없음 — 트래픽·패킷 캡처 미실행 |
| Rule | 해당 없음 — IDS·방화벽·미러링 규칙 변경 없음 |
| Incident | 해당 없음 — 공격·보안 사건 생성 없음 |
| ATT&CK | 해당 없음 — 인프라 메타데이터를 공격 기법에 매핑하지 않음 |
| Git Commit | 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d + 기존 미커밋 작업. 신규 커밋 없음 |

## 실제 조회와 판정 범위

원래 Codex PowerShell 토큰은 `Administrator=False`였다. 검토한 [읽기 전용 수집기](../../scripts/collect_hyperv_readonly.ps1)를 표준 Windows UAC의 일회성 프로세스로 실행했다. 프로세스 생성만으로 상승 성공을 가정하지 않고 `started.json`과 완료 결과의 `Administrator=True`, 실제 조회 결과11건을 확인했다. 수집기는 기능 활성화·기동·중지·마운트·스위치/주소/route 변경 명령을 포함하지 않는다. 관리자 서비스·지속 실행 작업은 만들지 않았다.

관리자 조회11건: Optional Feature, VM, Host 기본 경로, vSwitch, NIC, 승인 Lab VM 디스크 연결, 연결 디스크 Get-VHD 메타데이터, 고정 드라이브, 관련 host adapter, IPv4, route. 모두 `query_result=PASS`이며 이는 조회 성공의 의미다. readiness gate는 수집기 자체에서도 BLOCKED로 유지한다.

| Gate | Result | 직접 근거·미확인 범위 |
|---|---|---|
| 관리자 읽기 전용 수집 범위 | PASS | Administrator=True 및 조회11건 성공·완료 원문. 호스트 준비 판정과 구분 |
| GATE-HOST-01 | BLOCKED | 저장소 증가/보존 예산·Saved/체크포인트 체인·주소 의존성과 기존 설계 충돌이 미해결 |
| GATE-MIRROR-01 | FAIL | 승인 victim 스위치가 없고 victim/monitor SwitchName=null. Source/Destination 플래그만으로 미러링이 성립하지 않음 |
| GATE-NET-01 | BLOCKED | 게스트 NIC/L3·라우팅·방화벽·같은 흐름의 tcpdump 시험 미수행. 패킷 시험 FAIL을 만들어 내지 않음 |
| IDS / SIEM 의존 단계 | BLOCKED | 선행 가시성 게이트 미충족. 배포·기동·실제 통합 시험 미실행 |

Hyper-V `State=Enabled`는 관측했으나 `RestartRequired` 원시 enum 값으로 현재 pending reboot를 추론하지 않는다. Hyper-V NIC의 빈 IPAddresses 캐시는 게스트 무IP를 증명하지 않는다. 현재 Linux interface 이름·OS 설치·부팅 상태·센서 NO L3·같은 흐름의 패킷 가시성은 NOT VERIFIED다.

## 저장소와 상태 보존

- 승인 VM4대는 모두 Generation2 / Saved이며, 기본 `C:\SOC-Lab\vm` 아래의 AVHDX를 연결한다. 각 AVHDX의 Get-VHD 유형은 Differencing, 직접 부모 VHDX 경로와 파일 존재를 확인했다. 체크포인트 목록·전체 부모 체인 무결성·부모 할당 유형·Saved 상태 복구/부팅은 NOT VERIFIED다.
- 가상 용량은 gateway16 / victim30 / sensor80 / attacker40 = **166GiB**다. 직접 부모 VHDX4개와 연결 AVHDX4개의 apparent file length는 각각4MiB로 합계32MiB다. 이는 게스트 사용량·할당 블록·디스크 무결성·OS 미설치를 증명하지 않는다. 별도 상태/설정 파일24개의 길이 합계113,359,604bytes도 구분했다.
- 최신 관리자 FIXED-DRIVES 관측(19:57:40)의 C: 여유는 **43,047,538,688bytes = 40.0911GiB**, I:는81.9809GiB다. 초기 EV-HOST-002의52.51GiB는 과거 스냅샷이며 최신 용량으로 재사용하지 않는다. C:/I:는 같은 물리 Disk0의 별도 파티션이므로 I: 여유를 C: 기본 경로 예산에 더하지 않는다.
- 166GiB 전체를 즉시 할당해야 한다고 가정하지 않는다. 현재 C:는 전체 가상 용량까지의 증가를 감당할 수 없으며, 운영 증가·체크포인트·PCAP·로그·Wazuh·호스트 reserve 예산도 미확정이다. 기존 VM을 다시 생성하거나 미확인 파일을 회수 가능 공간으로 간주하지 않는다.

범위를 제한한 파일 메타데이터만 읽었다. VM 디스크 내용·게스트 파일·자격증명을 열지 않았고, 디스크 마운트·무결성 복구·삭제·이전·병합·Saved State 제거는 하지 않았다. 과거 VMware 자료의 `soc-siem` 표기는 승인된 다섯 번째 Hyper-V VM이 아니다.

## VMnet10 의존성

VMware Network Adapter VMnet10은 Up,10.77.10.1/24이며 connected route를 가진다. host10.77.10.10은 관련 IPv4 조회에서 관측되지 않았다. 현재 VMware 주소는 승인 gateway MGMT 주소와 겹치므로 그대로 승인망을 활성화해도 된다는 근거가 없다.

현재 사용자 VMware inventory의 참조11개 중 존재하는 VMX9개의 ethernet 설정을 읽었으며, 명시적 VMnet10 연결은0개였다. **나머지 참조2개, 다른 사용자/미등록 VM, 실제 NAT/DHCP 서비스 바인딩은 NOT VERIFIED**다. 알려진 ProgramData 설정4개 중 netmap.conf에서 VMnet10 이름을 확인했다. DHCP/NAT 설정의 문자열 검색 무일치와 vmware-vmx 프로세스0건은 의존성 부재의 증거가 아니다. NAT/DHCP 서비스는 관측 당시 Running이었다. 어댑터·주소·route·서비스를 변경하지 않았다.

## 증거 파일과 무결성

| 파일 | 범위 |
|---|---|
| [admin-hyperv-inventory.json](admin-hyperv-inventory.json) | 관리자 조회11건의 Lab 관련 결과·수집기/원문 SHA-256·구성 차이·gate |
| [storage-assessment.json](storage-assessment.json) | 소스 계획/실제 연결 디스크/상태 파일/파티션/용량을 구분한 평가·원문 SHA-256 |
| [vmnet10-dependencies.json](vmnet10-dependencies.json) | 알려진 설정·사용자 inventory·파일별 해시·조회 범위·미확인 의존성 |

관리자 수집기 검토/실행 SHA-256: `f578398d274e3f4a2163018f486eded664551e9f9a65213de2f090fc349187e4`. 실행한 원본은 같은 raw 디렉터리의 `collector-executed.ps1`에 보존했다. 이후 소스에 junction/reparse 조상 경로 거부·기존 report 덮어쓰기 거부와 CreateNew 쓰기를 추가했다. 최신 소스 해시는 admin-hyperv-inventory.json의 collector.current_sha256에 별도로 기록하며, 이를 과거 관리자 실행 버전으로 제시하지 않는다. 보완 후 관리자 호스트 조회는 반복하지 않았다.

관리자 원문 `runtime/wp03-admin-followup-2026-11-23/admin-20261123T195719/inventory.json`의 SHA-256: `24627f7a23bf5f7a3e8bdbc47b0197dd565948e48e0bd9b6f1c51ff7b6faabd7`.

상세 원문은 Git ignored runtime에만 두고 관계없는 VM/스위치 이름·경로는 저장소 증거에서 제외했다. Lab 디스크의 보존/복구에 필요한 경로·MAC은 해당 JSON에 기록했다. 환경변수·비밀번호·process command line·VM 디스크 내용·전체 게스트 로그는 수집하지 않았다. 최종 파일별 해시/링크 검증 결과는 [validation-summary.json](validation-summary.json)에 기록한다.

## Phase Result

Phase: WP-03 후속 관리자 읽기 전용 Hyper-V / 저장소 / VMnet10 의존성
Status: BLOCKED

### Completed

- 관리자 문맥의 조회 제한을 해소하고11개 실제 조회를 수집했다.
- 승인 VM4대·NIC7개·스위치 부재·차등 디스크 연결을 확인했다.
- 저장소 예산과 VMnet10 의존성의 미확인 범위를 구분하고 전환 전 중단 조건을 구체화했다.

### Runtime Values

위 실측 및 세 JSON 참조. Hyper-V Enabled / VM4대 Saved / 승인 vSwitch0개 / Lab NIC7개 단절 / C: free40.0911GiB / VMnet10=10.77.10.1/24.

### Tests

- 실제 관리자 수집11/11 조회 성공. 호스트 readiness와 분리.
- `tests/test_hyperv_readonly_collector.py` 및 `tests/test_hyperv_mirror_reporting.py`: 출력 안전 보완 후 **10 passed in6.79s**. 원문은 ignored `runtime/wp03-admin-followup-2026-11-23/collector-regression-output.txt`에 보존했다. privileged host query를 단위시험으로 재실행하지 않았다.
- 수집기 AST cmdlet/.NET 메서드 allowlist·비관리자 query 차단·runtime 밖/junction 경로 거부·기존 report 보존·미러 설정/게스트 검증 분리의 회귀검증이다. AST 검사는 소스 검토 보조이며 보안 sandbox가 아니다. 합성 cmdlet 검증은 실제 패킷 시험으로 승격하지 않았다.
- 저장소 artifact 정합성14개 검증 통과. 원문/수집기/파일 해시·문서 링크는 validation-summary 참조. 전체 앱 suite는 이번에 재실행하지 않았다. 이전322 passed/1 skipped는 EV-REPO-002의 별도 실행이다.

### Evidence

세 JSON, validation-summary.json, ignored runtime 원문과 SHA-256, 해당 코드/test/document diff.

### Issues

Blocker: 저장소 증가·Saved 상태/체크포인트 체인·VMnet10 의존성 미확인 및 승인 vSwitch/NIC 구성 부재.

Verified Cause: 실제 조회에서 승인 스위치3개 없음, Lab NIC7개 SwitchName=null. 관리자 권한 부족은 이번 조회의 blocker에서 해소됐다.

Required Action: [전환 전 중단 조건과 복구 준비](../../docs/04-deployment/APPROVED_PROFILE_PREDEPLOYMENT_2026-11-23.md)의 미확인 항목을 해소하고 정확한 변경 전후표·보존/복구 대상을 준비.

Affected Gate: HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED.

### Changes

읽기 전용 수집기·회귀검증·증거·문서 작성. Windows 기능/서비스/VM/디스크/vSwitch/IP/route/방화벽 상태 변경·공격·배포 없음. 기존 사용자 미커밋 작업 보존.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 이번 산출물은 미커밋 상태.

### Gate

Gate: GATE-HOST-01
Result: BLOCKED

Gate: GATE-MIRROR-01
Result: FAIL

Gate: GATE-NET-01
Result: BLOCKED

### Next Phase

Saved 상태/디스크 체인 보존과 용량·VMnet10 의존성 해소를 먼저 준비한다. 이후 승인 스위치·정확한 NIC 연결·게스트 네트워크·기본거부 방화벽·미러링·동일 흐름 tcpdump 순서로 검증한다. 이번 읽기 전용 실사는 전환 적용이나 구현 완료 선언이 아니다. **IMPLEMENTATION BLOCKED**.
