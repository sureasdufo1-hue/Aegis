# EV-HOST-002 — WP-03 호스트 읽기 전용 실사

> 후속 관측: 2026-11-23 19:57 KST의 [EV-HOST-003](../EV-HOST-003/metadata.md)에서 일회성 관리자 조회11건이 성공했다. Hyper-V Enabled, 승인 VM4대 Saved, 승인 vSwitch3개 부재와 Lab NIC7개 단절을 확인했다. 아래 권한 부족과 C: free52.51GiB는 이 최초 실사의 당시 결과로 보존하며, 최신 준비 판정과 용량은 후속 증거를 사용한다. HOST=BLOCKED / MIRROR=FAIL / NET=BLOCKED.

| Field | Value |
|---|---|
| Evidence ID | EV-HOST-002 |
| Requirement | AGENTS.md 4/5/8/9/17/18; 사용자 승인 첫 실행 묶음 WP-03 |
| Design | Hyper-V 4 VM·3 vSwitch·고정 IP·무IP 센서·Docker Desktop/WSL2 기준 유지 |
| Implementation Phase | WP-03 / Phase 0 Host Readiness의 현재값 수집. 배포 단계 아님 |
| Test | Windows/CIM/Hyper-V 권한·서비스·명령·네트워크·자원·WSL/Docker 읽기 전용 조회 21건 |
| Scenario | 과거 런타임 기록 대신 현재 호스트에서 재관측 |
| Timestamp | 2026-11-23 Asia/Seoul. 각 명령의 정확한 observed_at은 JSON 참조 |
| Component | Windows host, Hyper-V control plane, host adapters/routes, WSL, Docker |
| Expected | 현재 준비 상태와 필요한 전환/복구 조건을 실제 명령 결과로 구분 |
| Actual | vmms Running·Hyper-V module/cmdlets 존재. 현재 세션은 관리자 아님. Feature/VM/switch 조회 권한 부족. VMnet10의 10.77.10.1/24 점유와 제한된 C: 여유 공간 확인 |
| Result | BLOCKED — 호스트 준비 게이트를 통과할 증거가 부족함. 조회 성공은 준비 완료가 아님 |
| PCAP | 해당 없음 — 패킷 생성/캡처 미실행 |
| Rule | 해당 없음 — IDS/방화벽 설정·룰 변경 없음 |
| Incident | 해당 없음 — 실제 보안 사건을 생성하지 않음 |
| ATT&CK | 해당 없음 — 인프라 실사를 공격 기법으로 매핑하지 않음 |
| Git Commit | 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d + 기존 미커밋 변경, 신규 커밋 없음 |

## 현재 관측값

| 항목 | 실제값 | 검증 범위 |
|---|---|---|
| Windows | Microsoft Windows 11 Education, 10.0.26100, build 26100 | CIM OS 조회 |
| 현재 세션 | Administrator=False | 현재 프로세스 토큰 확인. elevation 시도 없음 |
| Hyper-V 제어 서비스 | vmms / vmcompute / hns = Running | Get-Service의 현재 상태 |
| Hyper-V 도구 | module 2.0.0.0; Get-VM / Get-VMSwitch / Get-VMNetworkAdapter 존재 | 도구 존재. VM/스위치 구성의 증명은 아님 |
| Optional Features | NOT VERIFIED | Get-WindowsOptionalFeature -Online 권한 부족 |
| Hyper-V VM / vSwitch | NOT VERIFIED | Get-VM/Get-VMSwitch 권한 부족. 없는 것으로 판단하지 않음 |
| CPU | Xeon E-2374G, 4 cores / 8 logical processors | WMI capability fields=False, HypervisorPresent=True도 함께 보존. BIOS 가상화 Disabled라고 추론하지 않음 |
| RAM | total 63.84 GiB / free 34.30 GiB | 수집 시점 메모리 스냅샷 |
| 고정 디스크 | C: free 52.51 GiB / total 1761.35 GiB; I: free 81.98 GiB / total 100 GiB | 스냅샷. 과거 C: free 약1.2TB 기록을 재사용하지 않음 |
| VM 설치 이미지 | 지정 Ubuntu/Kali ISO 경로의 Test-Path=True | 존재만 확인. 내용·해시·버전 진위 미검증 |
| VMnet10 | Up, 10.77.10.1/24, 해당 connected route 존재 | 승인 gateway MGMT 주소와 겹치는 현재 host 설정 |
| 승인 host MGMT | 10.77.10.10이 조회된 host IPv4 목록에 없음 | 관리 vSwitch 구성 전체는 권한 부족으로 미검증 |
| VMware 프로세스 | vmware / vmnat / vmnetdhcp 관측; vmware-vmx는 반환되지 않음 | 이름/PID만 조회. guest 전원/이름/어댑터 의존성을 확정하지 않음 |
| WSL | 2.7.12.0, kernel 6.18.33.2-2 | wsl --version의 원시 바이트를 UTF-16LE로 해석 |
| WSL 배포판 | docker-desktop Running / Version 2 | wsl --list --verbose. 배포판 실행 명령은 수행하지 않음 |
| Docker | client/server 29.9.2, server linux/amd64 | docker version. com.docker.service는 별도 Windows 서비스 조회에서 Stopped였지만 daemon 응답은 성공 |
| Compose | 5.6.1 | docker compose version --short |
| 승인 서비스 포트 | Windows TCP snapshot에서 443/8501/1514/1515/55000/9200/5601의 Listen 결과 없음 | WSL/Docker 바인딩·컨테이너 건강·Wazuh 통합 결과를 추론하지 않음 |

**현재값은 과거의 `Hyper-V Disabled / vmms NotFound` 기록과 다르다.** 현재 기능 활성화나 재부팅이 필요하다고 먼저 결론내리지 않는다. 권한이 있는 문맥에서 기능/VM/vSwitch의 읽기 전용 관측을 보완해야 한다.

## 보존된 증거와 수집 한계

- [host-readonly-inventory.json](host-readonly-inventory.json): 명령·시각·actual·query result와 gate 결과를 포함한 비식별 기록.
- 상세 원문은 Git에서 무시되는 `runtime/wp03-host-2026-11-23/host-readonly-raw.json`에만 보존했다. 해시는 비식별 JSON에 기록했다. 관계없는 host IP/route/adapter·MAC은 저장소 증거에서 제외했다.
- 환경변수, 자격증명, process command line, 전체 Docker inspect/config, VM 디스크·게스트 로그는 수집하지 않았다.
- 첫 WSL 출력 정규화에서 collector의 .NET Replace overload 오류가 있었다. 이 오류는 ignored `collector-normalization-error.json`에 남기고 네이티브 stdout/stderr 바이트를 재수집·해석했다. WSL 미설치/오프라인으로 오판하지 않았다.
- 실사 중 읽은 **수정 전** Test-SocPortMirroring.ps1은 SensorNoIPCompliant를 기본 true로 두고 guest L3를 검증하지 않아 모니터 무IP 증거로 사용하지 않았다. 이후 WP-02에서 unknown/null·configuration-only 결과와 runtime BLOCKED를 분리하도록 수정하고 합성 cmdlet 회귀검증을 수행했다. 실제 확인/배포 스크립트는 호스트 대상으로 실행하지 않았다. 수정 검증은 [EV-REPO-002](../EV-REPO-002/metadata.md) 참조.

## 전환 전 필요한 확인과 복구 준비

1. 현재 허용된 권한 문맥에서 Optional Features와 Hyper-V VM/vSwitch/adapter를 읽기 전용으로 조회한다. 이 결과 전에는 enable/reboot 여부를 확정하지 않는다.
2. VMnet10 주소·route·상태의 소유자와 guest 의존성을 확인한다. 변경 전 정확한 adapter/IP/route, 연결된 workload, 재접속 경로와 되돌릴 값을 보존한다. 현재 실행 중인 NAT/DHCP/UI process만으로 guest 의존성을 추정하지 않는다.
3. 기존 VM 디스크의 위치·실제 사용량·증가 여유와 설치 위치를 확인한다. 기존 가이드의 총 가상디스크 166GiB 대비 C: free 52.51GiB이므로 과거 넉넉한 여유 공간을 근거로 프로비저닝하지 않는다. 동적 디스크가 지금 모두 166GiB를 점유한다거나 VM 디스크가 없다고 단정하지도 않는다.
4. 실제 guest NIC/MAC·monitor NO L3 IP, 라우팅·기본거부 방화벽·미러링을 확인한 다음 같은 시험 흐름의 tcpdump 가시성을 검증한다. 실패/미수행 중에는 IDS 의존 단계로 넘어가지 않는다.

## VERSION-DRIFT-DOCKER-001

Baseline Version: Docker Desktop/WSL2는 AGENTS.md의 배치 기준이고 Docker Engine의 고정 숫자는 없음. 과거 runtime-baseline.md는 Server 29.5.3을 기록한다.

Detected Version: Client/Server 29.9.2, Compose 5.6.1.

Current Official Stable: NOT VERIFIED — 이번 실사는 공식 최신판 조사/업그레이드 작업이 아님.

Compatibility Impact: 기존 정적 Compose의 실제 Docker 모델 검증과 향후 MGMT/localhost 바인딩 실증이 필요. 이번에는 서버 version 응답만 확인.

Security Impact: NOT VERIFIED — 패키지 취약점 평가를 수행하지 않음.

Decision: KEEP_BASELINE — 승인 IDS/SIEM/배치 기준 유지. 호스트 Docker 변경·다운그레이드·업그레이드 미실행.

ADR Required: NO for this observation record. 배치/포트/동작을 바꾸는 제안은 별도 변경 통제 대상.

## Phase Result

Phase: WP-03 읽기 전용 실사 / Host Readiness 관측
Status: BLOCKED

### Completed

- 현재 명령 결과 21건을 수집하고 상세 원문과 비식별 저장소 증거를 분리했다.
- 과거 Hyper-V 상태를 현재 원인으로 재사용하지 않고 권한/주소/저장공간 제약을 기록했다.

### Runtime Values

위 현재 관측값 표와 JSON 참조. VM/vSwitch/guest NIC·packet visibility는 NOT VERIFIED.

### Tests

- 조회 21건 중 18건 성공, 3건은 조회 권한 부족으로 BLOCKED. 개별 query PASS는 readiness gate PASS가 아님.
- JSON 구조·비식별 범위·상세 원문 해시 대조를 수행한다. 공격/PCAP/IDS/SIEM 실환경 시험은 미실행.

### Evidence

host-readonly-inventory.json, ignored 원문 및 그 SHA-256.

### Issues

- 현재 세션 권한으로 Hyper-V feature/VM/vSwitch를 검증할 수 없음.
- VMnet10의 10.77.10.1/24 점유, 기존 VM 저장소·전환 의존성 미검증.
- guest monitor L3와 같은 흐름의 tcpdump를 확인하지 않음.

### Changes

증거 파일만 생성. Windows feature/서비스/VM/vSwitch/IP/route/방화벽 변경·중단·재시작·게스트 실행·공격 없음. UAC/elevation 요청 없음.

### Git

Branch: main
Commit: 신규 커밋 없음
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 증거는 미커밋 상태.

### Gate

Gate: GATE-HOST-01
Result: BLOCKED — 필수 Hyper-V 인벤토리 조회 권한과 전환/용량 확인 부족.

Gate: GATE-NET-01
Result: BLOCKED — 시험 흐름·guest monitor 상태·tcpdump 미검증.

### Next Phase

위 전환 전 확인을 보완한 후 승인망 구성·검증 순서로 진행한다. 현재 결과는 배포 성공/최종 구현 완료의 증거가 아니다.
