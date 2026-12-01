# 실제 저장소 사용 후보와 보존 후 조치 검토

작성일: 2026-11-23 (Asia/Seoul). 조사 상태: **BLOCKED — 안전하게 회수할 수 있는 용량과 운영 증가 예산은 아직 확정되지 않았다.** 후보 조치는 미선택·미실행이다. 승인 Hyper-V 4 VM·이름·네트워크·디스크 가상 용량·IDS/SIEM 기준은 유지한다.

현재 확인한 큰 대상은 알려진 VMware 경로의 약 **462.56GiB**와 Docker 데이터 VHDX 약 **123.07GiB**다. 승인 VM의 기존 보존 파일은 약 **0.137GiB**이고, 이번에 I:에 원본을 보존하는 사본을 만들었다. 사본 생성은 C: 공간을 회수하지 않는다. 다음 조치는 소유자가 확인한 파일 그룹과 목적지를 대상으로 구체화한다.

**166GiB 가상 최대치나 이전 예산안의 194/772GiB 시나리오는 즉시 할당량·P0 진입의 일률적 최소 공간·구매 기준이 아니다.** 실제 P0 작업의 시작/체크포인트/로그 증가, 허용 시험량, 동시 Docker 증가와 host reserve를 확인해 작업 단위별로 예산을 정한다. 이 문서는 삭제·이전·압축·확장·trim·prune·서비스/VM 변경을 승인하지 않는다.

산출물: [storage-remediation.json](../../evidence/EV-HOST-005/storage-remediation.json). 선행 자료: [보존 예산 초안](STORAGE_PRESERVATION_BUDGET_2026-11-23.md), [EV-HOST-004](../../evidence/EV-HOST-004/metadata.md), [전환 전 확인 절차](HYPERV_TRANSITION_PRECHECK_2026-11-23.md).

## 2026-11-24 후속 실측과 실행 범위

[EV-NET-002](../../evidence/EV-NET-002/metadata.md)의 06:28 KST 관리자 조회에서 C: free **41.810989GiB**, I: free **81.843880GiB**, free RAM **19.268993GiB**를 확인했다. 현재 VMware Lab은 5대가 실행 중이고 승인 Hyper-V 4대는 Saved다. 아래 본문의 11월23일 프로세스/용량 관측은 당시 기록이며 현재 상태로 재사용하지 않는다.

기존 [한정 P0 예산 초안](BOUNDED_P0_EXECUTION_BUDGET_2026-11-23.md)의 가정을 바꾸지 않고 신선한 값만 대입하면 다음과 같다. 이 모델은 짧은 관측 세션 제안이며 공식 최소 용량·OS/IDS 설치·Wazuh 운영 예산 또는 기동 승인이 아니다.

| 제안 세션 | C: 엄격 초과 비교값 | 현재 C: 여유/부족 | RAM 엄격 초과 비교값 | 현재 RAM 여유/부족 |
|---|---:|---:|---:|---:|
| 단일 gateway 관측 | >27.312500GiB | +14.498489GiB | >12.250000GiB | +7.018993GiB |
| 4VM 동시 가시성 | >65.250000GiB | -23.439011GiB | >29.000000GiB | -9.731007GiB |

실행 순서는 **단일 VM 관측의 부팅·복구·관리 경로부터 별도 검증 → VMware와 Hyper-V의 불필요한 동시 구동을 피하는 전환 계획 → 4VM 진입 직전 다시 측정**이다. 숫자 비교가 양수라는 이유로 Saved VM을 기동하거나 기존 VMware를 중지하지 않았다.

4VM 제안 모델을 그대로 사용할 경우 C: 추가 **24GiB 확보를 검토할 규모**다. 기존 후보의 소유·실행 의존성·완전한 파일 집합과 목적지를 재확인하고, 복사·해시·복구 검증 후 원본 보존 종료가 명시적으로 허용된 경우에만 공간 회수를 실행한다. 현재 안전 회수 확정량은 여전히 0bytes다. 실행 중인 VM 파일·체크포인트·복구 사본·Docker VHDX를 임의 삭제·압축·prune하지 않는다. I:와 C:는 합산하지 않으며 기존 I: 복구 사본은 보존한다. 실제 감시·쓰기 상한으로 더 작은 세션 모델을 검토할 수 있지만 부족량을 숨기기 위해 reserve를 임의로 낮추지 않는다.

이번 재확인에서는 기존 Hyper-V 원본/사본 32쌍의 SHA-256·길이가 모두 유지됐다. 실제 복원·부팅은 NOT VERIFIED다. 원문·산술·해시는 [runtime-network-review.json](../../evidence/EV-NET-002/runtime-network-review.json)에 연결했다.

## 1. 최신 볼륨과 실제 보존 사본

| 항목 | 관측 값 | 시각·범위 |
|---|---|---|
| 최신 C: free | **54,119,903,232bytes = 50.403088GiB** | 20:58:28.9475456+09:00; 사본 완료 후 재조회 |
| 최신 I: free | **87,879,286,784bytes = 81.843964GiB** | 같은 관측. 사본을 이미 포함한 잔여 공간 |
| 물리 배치 | C:는 Disk0 partition3, I:는 Disk0 partition5 | 별도 파티션. 동일 SATA 물리 디스크이며 여유를 합산하지 않음 |
| 볼륨 상태 | C:/I: 모두 Healthy/OK | 20:51:25의 Get-Volume 메타데이터. 장기 내구성·복구 성공의 증거는 아님 |
| 별도 디스크 | 이번 Get-Disk에서 Disk1은 USB, size0, offline | 이전 대상으로 검증된 저장소가 아님 |

C: 여유는 이전 EV-HOST-004의 36.994732GiB와 이번 조사 중의 50.436287GiB 이후에도 달라졌다. 이 조사에서는 변화 원인을 추정하지 않았고, 공간 회수를 수행하지 않았다. 숫자는 각 관측 시각의 스냅샷이다.

사용자 요청에 따른 root 작업에서 다음 사본을 만들었다. 저장소 조사 worker는 사본의 결과 메타데이터를 읽어 이 문서에 연결했다.

| 실제 사본 항목 | 확인 결과 |
|---|---|
| 목적지 | `I:\SOC-Lab-Recovery\backup-20261123T205641-48ffa516` |
| 파일·크기 | 32개 / **146,914,036bytes**, 원본·사본의 전후 SHA-256 모두 일치 |
| 체인 | 사본의 8개 head에서 부모 경로가 사본 payload 안에 있고 Test-VHD 사용 가능성 검사 성공 |
| 원본 상태 | VM4대 Saved, 체크포인트 ID·NIC·원본 디스크 경로·자동 체크포인트 값의 전후 메타데이터 동일 |
| 접근 제한 | current user / SYSTEM / Administrators로 제한했다는 root 결과. 원본 SDDL·사용자 SID는 ignored 원문에만 유지 |
| I: 사본 전/후 free | 20:56:49의 88,026,324,992bytes → 20:57:01의 87,879,356,416bytes. 관측 감소 146,968,576bytes |
| 남은 한계 | import·Saved 복원·게스트 파일시스템·부팅·독립 장애 복구는 **NOT VERIFIED**. I:는 같은 Disk0이며 독립 DR 사본이 아님 |

원문과 SHA-256은 계산 JSON의 root_preservation_copy_observed/source_artifacts에 있다. 사본 검증 PASS를 GATE-HOST-01·부팅·복구 PASS로 확대하지 않는다. 원본은 C:에 그대로 남았으므로 이 사본은 C: 부족분을 해결한 조치가 아니다.

## 2. 조사한 범위와 큰 대상

전체 드라이브를 재귀 검색하지 않았다. 알려진 C:\SOC-Lab, 사용자 Documents/Virtual Machines, Local/Roaming Docker, ProgramData Docker/Desktop, 프로젝트 경로와 WSL 등록 경로 메타데이터만 확인했다. 범위별 depth·entry·timeout·제외 목록은 JSON에 기록했고 reparse point를 따라가지 않았다. 디스크·게스트·VMX·로그 내용은 읽지 않았다. Docker 설정에서는 저장소 관련 허용 키, WSL 등록에서는 배포 이름·BasePath·VHD 파일명·version만 추출했다.

| 알려진 범위 | 관측 크기 | 의미 |
|---|---:|---|
| 사용자 VMware 경로 | 20그룹 / 1188파일 / apparent **462.558703GiB** | 843개 파일에서 Win32 저장소 크기 조회 성공, 그 합계 447.805244GiB. 다른 작은 파일·하드링크/파일시스템 부가 공간은 별도 |
| Docker `wsl/disk/docker_data.vhdx` | **123.067383GiB** | apparent와 Win32 reported storage 값이 모두 132,142,596,096bytes |
| Docker `wsl/main/ext4.vhdx` | 0.101562GiB | 등록된 docker-desktop WSL 경로와 연결되는 파일 |
| C:\SOC-Lab 전체 | apparent 7.782984GiB | 대부분 ISO2개 7.644297GiB. VM 보존 32파일은 0.136824GiB |
| 프로젝트 한정 범위 | 655파일 / apparent **0.039619GiB** | 최대 파일 약 2.49MiB. .git/.venv/node_modules/캐시 제외. 전체 프로젝트 할당량이라고 주장하지 않음 |
| Roaming/ProgramData Docker | 각각 약 0.001GiB 미만 | 이 범위의 메타데이터로 큰 회수 효과를 기대할 근거가 없음 |

파일 길이는 sparse/압축 영역을 포함할 수 있어 큰 파일과 가상디스크에는 읽기 전용 GetCompressedFileSizeW도 사용했다. 이는 해당 파일의 sparse/압축 저장 크기를 반환하는 메타데이터 API다. 파일 경로별 관측이며 하드링크 식별·디렉터리/MFT/ADS 비용·삭제 안전성을 판정하지 않는다. [Microsoft API 설명](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-getcompressedfilesizew), [sparse 파일 크기 설명](https://learn.microsoft.com/en-us/windows/win32/fileio/obtaining-the-size-of-a-sparse-file).

이 범위만으로 C: 전체 사용량을 설명하지 않는다. 숫자를 합쳐 전체 사용 원인 또는 최근 free 변동 원인으로 단정하지 않는다. 관련 없는 프로젝트 이름·경로는 저장소 JSON/문서에서 익명 ID로 바꾸고, 실제 경로 대응표는 ignored 원문에 둔다.

## 3. 우선 검토할 회수·이전 후보

**지금 검증된 안전 회수 가능량은 0bytes다.** 아래는 용량·의존성 검토 후보이며 선택·원본 폐기 승인이 아니다. 사본 생성만으로 C: free가 늘지 않는다. 소유자가 완전한 사본·체인·Saved 상태·참조/복구 결과를 확인하고 원본 보존 종료를 별도로 승인한 경우에만 C: 여유 증가를 검토한다.

### VMware의 완전한 그룹 보존 이전

현재 vmware-vmx 프로세스는 관측되지 않았다. 일부 그룹에는 lock 이름의 파일이 있고 여러 그룹에 VMEM/VMSS/VMSN 등이 있다. 프로세스 부재·오래된 수정 시각·lock 존재만으로 실행/불필요/삭제 가능을 확정하지 않는다. VMDK descriptor·분할 extent·delta·Saved/스냅샷 의존성은 이 조사에서 읽거나 검증하지 않았다. 개별 VMDK/VMEM/VMSS/VMSN/lock 파일을 삭제 대상으로 고르지 않는다.

| 후보 ID | 전체 그룹 apparent | 조회 성공 파일의 reported storage 합 | I:에 전체 그룹 사본을 둔다는 가정의 잔여 | 원본 보존 종료까지 별도 승인됐다는 가정의 C: free 산술 예시 |
|---|---:|---:|---:|---:|
| **VMWARE-GROUP-011** | **56.369058GiB** | 53.695125GiB | **25.474905GiB** | 104.098213GiB |
| VMWARE-GROUP-012 | 70.049603GiB | 70.005367GiB | 11.794360GiB | 120.408455GiB |
| VMWARE-GROUP-013 | 72.648518GiB | 72.604610GiB | 9.195446GiB | 123.007698GiB |

위 3개는 각각 약 56~73GiB인 큰 그룹이다. GROUP-011은 I: 사본 피크 여유를 상대적으로 더 남기는 **검토 예시**이며 실제 선택하지 않았다. VMnet10 담당의 최신 알려진 VMX20개/현재 사용자 inventory9개 관측과 경로를 대조하면 GROUP-011은 현재 사용자 inventory 밖, GROUP-012/013은 참조 안에 있다. inventory 밖이라는 사실은 미사용·미등록·폐기 가능을 증명하지 않는다. 대상 사용처·소유자·다른 사용자 참조·backing chain·복원 경로가 미확인이다. 실제 경로는 JSON에 연결된 ignored vmware-group-map.json의 해당 ID로 확인한다. 사본을 만들 때 sparse 효과가 사라질 수 있어 목적지 비교에는 전체 apparent 길이를 사용했다. 여유 예시는 파일시스템 부가 공간·추가 기록·필요 reserve를 제외한 산술이며 실현 또는 안전 회수를 보장하지 않는다.

나머지 그룹도 JSON에 크기·파일 유형·최근 수정 시각·lock 이름 메타데이터와 함께 기록했다. `soc-attacker/gateway/sensor/victim/siem`이라는 역사 VMware 라벨 5그룹 전체는 100.580701GiB로 현재 I: 여유보다 18.736737GiB 크다. 이 라벨은 승인된 Hyper-V 4대의 동일 디스크가 아니며 `soc-siem`을 승인된 다섯 번째 VM으로 만들지 않는다. 전체를 I:로 옮길 수 있다고 판단하지 않는다.

### Docker 이미지·공유 데이터

Docker Desktop/backend/vmmemWSL은 관측됐다. 로컬 named pipe를 확인한 뒤 조회한 컨테이너40개는 모두 exited였다. 그중 `soc-wazuh-manager/indexer/dashboard`는4.14.7 이미지였고 기존 Elasticsearch/Kibana/Logstash도 있었다. 이는 현재 서비스 정상·승인 프로파일 통합 완료의 증거가 아니다.

정확한 SOC 컨테이너 mount 메타데이터에서 Wazuh indexer-data와 Manager etc/logs/queue/API 등 기존 named volume을 확인했다. 기존 Logstash도 Wazuh Manager logs 볼륨을 읽는다. **중지된 컨테이너와 그 데이터를 삭제 가능한 대상으로 취급하지 않는다.** 이 VHDX에는 다른 프로젝트도 있으므로 전체 파일·named volume을 일괄 정리/압축하지 않는다.

- `docker system df`는 30초 내 끝나지 않아 조회용 CLI만 종료했다. daemon·WSL·서비스를 중단하지 않았다. 실제 reclaimable 총량은 **NOT VERIFIED**다.
- dangling 이미지24개는 검토 후보 `DOCKER-IMAGE-001..024`로 기록했다. 표시 크기 합계7974MB(약7.426GiB)는 중복 layer 등을 분리하지 않은 **비가산 표시값**이며 host C: 회수량이 아니다. 컨테이너/다른 태그·빌드·재현성 의존성 확인과 소유자 판단 전에는 제거하지 않는다.
- 현재 Docker data VHDX123.067383GiB는 I:81.843964GiB에 들어가지 않으며 apparent 기준만으로도 **41.223419GiB 부족**하다. 내부 파일 일부를 Windows에서 임의 이동하지 않는다. host backing 파일 크기와 엔진 내부 free도 혼동하지 않는다.

### ISO와 작은 파일

Ubuntu/Kali ISO2개는 C:\SOC-Lab\iso에 총7.644297GiB다. 이전 후보로 검토하려면 미디어 출처·보존 사본 무결성·현재 VM DVD 참조와 정확한 변경/복구 경로를 확인해야 한다. 이 조사에서는 ISO 내용·전체 해시를 읽거나 DVD 참조를 바꾸지 않았다. VM 보존 파일과 프로젝트 자료를 지우는 방식은 큰 공간 문제에 대한 근거 있는 우선 조치가 아니다.

## 4. P0 진행을 구체화할 두 선택지

| 선택지 | 다음에 승인·검증할 구체 단위 | 현재 결과 |
|---|---|---|
| **기본 C: 유지** | 완료한 I: 보존 사본을 보존하고, VM별 실제 시작 메모리/상태 파일·자동 체크포인트 증가·계획 시험 쓰기량·동시 Docker 증가·host reserve를 기록한 한정 P0 실행 단위를 만든다. 추가 여유가 필요하면 위 후보 중 소유자가 확인한 전체 그룹 하나의 보존 이전을 검토한다 | C: 현재50.403088GiB. 특정 시험의 충분성은 아직 검증되지 않음. 공간 확보를 위해 임의 삭제하지 않음 |
| **검증된 별도 볼륨으로 보존 이전** | 정확한 목적지·ACL·건강·현재 free·복사 피크·전체 chain/config/Saved manifest·원본 유지·무결성/복원·참조 변경 전후표·롤백을 작성한 뒤 이전을 승인한다. 승인 VM 이름/역할/주소는 유지한다 | 경로/이전 대상 미선택. I:의 작은 사본 성공은 운영 이전 또는 추가 성장 여유 확보와 다름 |

현재 I:는 이미 보존 사본을 포함한81.843964GiB가 남아 있다. **전체 VM의166GiB 최대 성장에는84.156036GiB 부족**하므로 I:를 연결해 전체 문제를 해결했다고 판단하지 않는다. C:와 I: free를 더하지 않는다. 작은 현재 VM 파일만 I:로 옮기는 것도 향후 전체 증가·Saved·체크포인트·로그 예산을 해결하지 않는다.

P0의 검토 순서는 실제 사본 결과 보존 → VMnet10 영향/주소 충돌 및 소스 적용 범위 확인 → 정확한 전환 단위와 중단 조건 → 볼륨별 예산/대상 결정이다. 그 뒤 필요한 승인된 호스트·연결·라우팅·기본거부 방화벽·미러링·동일 흐름 tcpdump 순서를 따른다. 현재 STORAGE/HOST=BLOCKED이며 패킷·IDS/SIEM 선행 게이트를 건너뛰지 않는다.

## Phase Result

Phase: Phase 0 / WP-04 실제 저장소 후보·보존 후 조치 조사

Status: BLOCKED

### Completed

- 알려진 경로를 제한해 대용량 파일·실행/서비스 이름·Docker/WSL 경로·SOC mount 메타데이터를 확인했다.
- root가 수행한 I: 사본의 전후 hash·사본 체인 사용성·원본 메타데이터 동일성을 결과 원문으로 확인했다.
- 큰 후보별 크기·사용/의존성 한계·복사 피크와 조건부 여유 예시를 구분했다.

### Runtime Values

20:58:28 C:free50.403088GiB / I:free81.843964GiB. VMware20그룹 apparent462.558703GiB, Docker data VHDX123.067383GiB. 사본32파일146,914,036bytes, hash일치 및 copied head8개 사용 가능. import/부팅/복원은 미시험.

### Tests

범위 제한·메타데이터·단위/산술·원문 해시·비식별·문서 링크 검증. Docker system df timeout은 BLOCKED로 기록했다. 후보 정리나 운영 시험은 수행하지 않았다.

### Evidence

[storage-remediation.json](../../evidence/EV-HOST-005/storage-remediation.json), ignored runtime/wp04-recovery-2026-11-23/storage의 원문·ID 대응표·검증 기록 및 root의 backup-report 참조/SHA-256.

### Issues

Blocker: 소유자·의존성·안전한 원본 보존 종료/정리 대상 미확정, 실제 운영 증가·host reserve 미확정, Docker 회수량 미확인, Saved/백업 복원·게스트 부팅 미검증.

Required Action: 사본을 유지하고 실제 후보 소유자·참조·보존 조건을 확인해 구체적 조치 또는 한정 P0 계획을 결정한다. 이 조사만으로 회수량을 승인하거나 자동 삭제하지 않는다.

### Changes

이 worker는 문서·비식별 메타데이터만 작성했다. 실제 사본은 root가 사용자 요청 범위에서 별도로 만들었으며, 원본 이동·삭제·압축·resize/trim·prune·VM/서비스 변경은 수행하지 않았다.

### Git

Branch: main

Commit: 신규 커밋 없음

SHA: 기반3db8b8af434e824f664f72f4a31957a8afa9f00d. 기존 미커밋 작업 보존.

### Gate

Gate: GATE-HOST-01

Result: BLOCKED

### Next Phase

실제 사본 결과와 VMnet10 영향 확인을 통합해 저장소 조치/한정 전환의 정확한 대상·쓰기 예산·복구·중단 조건을 검토한다. 안전하게 회수할 수 있는 공간이 확인되기 전 정리나 이전을 실행하지 않는다.
# 2026-11-24 08:08 후속 — 설치 미디어·검사 사본 반영

> **후속 실행 08:24~08:29:** [EV-NET-004](../../evidence/EV-NET-004/metadata.md)에서 C: 위치를 유지한 비guest쓰기 Phase 2 예산을 실제 HOST 6항목과 진입 전14개/64.425036초 표본으로 인수했다. 해당 진입 HOST=PASS, 후속 호스트 구성 재조회=PASS다. 기존 4VM 설치/기동의 Storage 인수는 별도 BLOCKED이며 아래 과거 미인수 기록을 유지한다. 원본 정리·VM 저장소 이전·Docker prune·메모리 회수는 하지 않았다.

최신 읽기 전용 표본은 C: 44,527,325,184bytes (**41.469303GiB**), I: 85,733,879,808bytes (**79.845898GiB**), free RAM 18,612,916KiB (**17.750660GiB**)다. 이 표본은 이후 실행의 진입 승인이나 용량 보장이 아니다. 원문 SHA는 [EV-HOST-013](../../evidence/EV-HOST-013/media-integrity-review.json)에 연결했다.

별도 gateway 검사 사본 8MiB와 공식 Ubuntu 22.04.5 미디어 2,136,926,208bytes를 새 I: 경로에 확보했다. [검사 사본 결과](../../evidence/EV-HOST-012/metadata.md)는 원본·백업·Saved 보존과 소유 attach 정리 PASS, OS/부팅 NOT VERIFIED다. [미디어 결과](../../evidence/EV-HOST-013/metadata.md)는 기존 C: Ubuntu 오표기 FAIL, 새 I: Ubuntu 및 기존 Kali의 공식 SHA 일치 PASS다. 기존 C: ISO·VM 파일은 보존했으며 이번 추가로 C:를 회수했다고 계산하지 않는다.

현재 우선안은 **C: 작업 위치 유지와 단계별 실행 예산 확정**이다. 네트워크 구성 단계에는 VM 기동·guest VHD 쓰기를 포함하지 않고, 설치·Saved 복구·4VM 시험은 각각 별도 예산으로 인수해야 한다. 이는 전체 4VM DRAFT 65.25GiB 기준을 줄여 PASS를 만드는 조치가 아니다. Phase2만의 정확한 변경·진입·중단·원복 검토는 [실행 패키지](PHASE2_CHANGE_PACKAGE_2026-11-24.md)에 기록한다. 현 HOST/Storage BLOCKED를 승인 없이 예외 처리하지 않는다.

I: 작업 저장소 이전은 여전히 조건부 후보다. 현재 약0.137GiB의 작은 파일을 옮기는 즉시 효과, 미래 VHD 증가 분리, Saved/체크포인트 이동 호환성은 서로 다르다. Docker VHDX 전체 이전은 기존 관측 크기가 I: 여유보다 커 대안으로 실행하지 않는다. 안전하게 삭제 가능한 데이터나 실제 회수량은 확인되지 않았으므로 cleanup/prune/압축·VM 삭제·Saved/체크포인트 제거를 하지 않는다.

