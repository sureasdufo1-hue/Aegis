# EV-HOST-011 — HOST 여섯 항목과 다음 단계 진입 판단

> **후속 2026-11-24:** 이 원장의 최초 Storage/HOST BLOCKED는 해당 시각의 기록으로 유지한다. 이후 [EV-NET-004](../EV-NET-004/metadata.md)에서 실제 HOST 여섯 항목과64.425036초의14개 진입 전 자원 표본으로 비guest쓰기 Phase 2 범위를 인수했다. 그 범위 HOST=PASS이며 미래 VM 설치·기동·4VM 운영 예산의 PASS는 아니다.

Evidence ID: EV-HOST-011  
Requirement: AGENTS.md 7/8/9/17/28, 승인 구현계획 v1.0 PDF p4~7  
Design: 승인 Hyper-V·WSL2·Docker Desktop 기준 유지  
Implementation Phase: Phase 0 / GATE-HOST-01 재검증  
Test: 관리자 getter·현재 WSL/Git/Docker CLI·local pipe ping·실행 목록·Phase2 read-only preview  
Scenario: 주소 충돌 정리 후 전체 HOST 인수 조건 확인  
Timestamp: 2026-11-24, 개별 실제 시각은 [원장](host-readiness-review.json) 참조  
Component: Windows Host / Hyper-V / WSL2 / Docker / Git / 저장소  
Expected: Hyper-V·Virtualization·WSL2·Docker·Git·Storage 모두 PASS  
Actual: 5항목의 기능 관측 PASS, Storage 계획/게스트 준비 미확정 BLOCKED  
Result: BLOCKED  
PCAP / Rule / Incident / ATT&CK: 새 실측 캡처·룰·사건·매핑 없음  
Git Commit: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 신규 커밋 없음

## Phase Result

Phase: Phase 0 Host Readiness  
Status: BLOCKED

### Completed

승인 계획의 HOST 조건을 여섯 항목으로 대조했다. 32GB RAM과 200GB free는 문서의 권장값이고 별도 Storage byte 합격선은 없다. DRAFT 세션 모델의 65.25GiB/29GiB를 보편적 필수값으로 승격하지 않았다. 반대로 HOST를 Hyper-V와 주소 정리만으로 축소하지 않았다.

### Runtime Values

| 항목 | 관측·판정 |
|---|---|
| Hyper-V | 기능 Enabled, Get-VMHost 성공, VMMS Running — PASS |
| Virtualization | HypervisorPresent=true와 WSL2 Docker server 실제 동작으로 활성 기능 관측 PASS. 아래 원시 CPU 값 제한 유지 |
| WSL2 | 2.7.12.0, docker-desktop Running / VERSION2 — PASS |
| Docker | Desktop 4.96.3, client/server 29.9.2, Linux, compose 5.6.1, desktop-linux context — 기본 HOST 기능 PASS |
| Git | 2.55.0.windows.2 — PASS |
| Storage | C:/I: NTFS Healthy / 같은 Disk0. 볼륨별 배치·증가/중단/복구 예산과 게스트 준비 상태 미확정 — BLOCKED |

07:16 표본은 C: 44,817,403,904bytes, I: 87,879,196,672bytes, FreePhysicalMemory 18,579,648KiB다. 원장의 GiB 변환과 DRAFT 비교는 그 시각의 제안 산술이며 전체 4VM 부팅/설치 수용 가능의 증명이 아니다.

CPU의 VirtualizationFirmwareEnabled/SLAT/VMMonitorMode 세 WMI 값은 실제 false 그대로 보존했다. 활성 Hyper-V 환경에서는 일부 개별 기능 조회를 그대로 미지원/BIOS 실패로 해석할 수 없고, 관리 cmdlet 설치만으로도 SLAT를 입증할 수 없다. 현재는 hypervisor 존재·WSL2 server 동작을 기능 활성의 대체 근거로 사용했다. 물리 CPU 세 필드의 독립 true 검증·정확한 false 원인·Lab guest 부팅은 NOT VERIFIED다. [Microsoft 하드웨어 요건](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/host-hardware-requirements?pivots=windows), [활성 Hyper-V의 기능 조회 한계](https://devblogs.microsoft.com/oldnewthing/20201216-00/?p=104550/), [HypervisorPresent 정의](https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/win32-computersystem)

### Tests

Docker의 최초 version/info/df는 12초 timeout이었다. 이후 local `/_ping`의 HTTP200/OK를 확인하고 재조회했다. version은 0.443초, info는 약 17.493초에 exit0으로 완료됐다. 최초 기록을 보존했으며 원인·영구 회복을 단정하지 않는다. 재시작·업데이트 없이 현재 API 기능을 확인했다. 실행 컨테이너는 실제 `docker ps` 결과 0개다. 보관된 컨테이너는 별도 프로젝트가 포함돼 있으므로 raw 목록은 로컬에만 보존했다.

테스트된 01 스크립트의 실제 `-Preview`는 주소 충돌 없는 PreflightResult=PASS, 필수 3 switch와 host `.10.10` 생성 계획, ConfigurationResult/OverallResult=BLOCKED, AppliedChanges=[]였다. 실제 스위치를 생성하거나 NIC를 연결하지 않았다.

### Evidence

[host-readiness-review.json](host-readiness-review.json)의 실제 명령·집계·원문 SHA-256·승인 계획 PDF 연결. Docker UI는 Engine running/실행 컨테이너 없음으로 표시됐으나 그 화면만으로 daemon 또는 SIEM PASS를 선언하지 않았다. 실제 version/info와 실행 목록을 별도로 확인했다.

### Issues

Blocker: Storage의 실행 범위별 배치·자원·중단/복구 계획이 아직 확정되지 않았다. 기존 게스트는 설치·부팅이 미확인이라 짧은 관측 예산과 설치 예산 중 무엇이 필요한지도 미확정이다. 게스트 설치 완료를 HOST의 순환 선행 조건으로 요구하는 것은 아니다. I: 저장소 이동은 Windows 11의 현재 Saved+checkpoint 조합에서 실행 지원/복구를 확인하지 못한 조건부 후보다. 권장값이나 DRAFT 숫자만으로 합격 또는 불합격을 단정하지 않는다.

### Changes

이 구간은 읽기 전용 수집·preview·문서화다. BIOS·Hyper-V 설정·Windows 재부팅·Docker 재시작/업데이트·컨테이너 기동·prune·VM 저장소 이동·부팅·Saved/체크포인트 변경은 수행하지 않았다. 앞선 주소 변경은 [EV-NET-003](../EV-NET-003/metadata.md)의 별도 승인/범위다.

### Git

Branch: main  
Commit: 신규 커밋 없음  
SHA: 기반 3db8b8af434e824f664f72f4a31957a8afa9f00d, 기존 작업 보존

### Gate

GATE-HOST-01: BLOCKED. Phase2/3의 switch 부재·NIC 미연결을 HOST의 순환 선행 조건으로 삼지 않는다. 다만 HOST 여섯 항목이 충족되기 전에 Phase2 switch 생성·기존 NIC 변경·guest 부팅으로 넘어가지 않는다.

### Next Phase

검증된 사본을 이용한 제한된 디스크 메타데이터 확인과 볼륨별 실행 계획을 검토한다. Guest OS/부팅을 파일 크기나 RAW/GPT만으로 판정하지 않는다. HOST 인수 후 Phase2 구성→재조회→별도 NIC 연결→부팅·라우팅·방화벽·mirror·tcpdump 순서를 유지한다. **IMPLEMENTATION BLOCKED**.
